// 后台命令（POST /v1/jobs）的一路输出：开头留给输出留存（和 exec 一样每路最多 2 MiB），
// 最近一段留给调用方按字节偏移来取。最近一段超过上限时丢掉最早的，取的时候告诉调用方跳过了多少字节。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。

/** 默认超时 30 分钟，最长 4 小时（和任务的最长时间一样） */
export const JOB_TIMEOUT_DEFAULT = 30 * 60_000;
export const JOB_TIMEOUT_MAX = 4 * 3_600_000;
/** 取输出时最多等多久有新输出（长轮询） */
export const JOB_WAIT_MAX = 25_000;
/** 每路最近一段最多留多少字节 */
export const JOB_WINDOW = 1024 * 1024;
/** 一次每路最多取多少字节，剩下的下次再取 */
export const JOB_READ_MAX = 128 * 1024;
/** 后台命令的 id：24 位十六进制 */
export const JOB_ID_RE = /^[0-9a-f]{24}$/;

export type JobState = 'running' | 'exited' | 'timeout' | 'stopped' | 'abnormal';

export interface JobRead {
  /** 取到的文字（UTF-8 解码，不会把一个字符切成两半） */
  text: string;
  /** 下次从哪个偏移接着取 */
  next: number;
  /** 要的那一段有多少字节已经丢掉了（超出最近一段） */
  skipped: number;
  /** 到现在一共输出了多少字节 */
  total: number;
}

const isCont = (b: number | undefined) => b !== undefined && (b & 0xc0) === 0x80;

/** bytes[s, e) 的结尾要是停在一个字符中间，退到这个字符开头 */
function wholeChars(bytes: Uint8Array, s: number, e: number): number {
  let k = e - 1;
  while (k >= s && isCont(bytes[k])) k--;
  if (k < s) return e;
  const lead = bytes[k];
  const need = lead >= 0xf0 ? 4 : lead >= 0xe0 ? 3 : lead >= 0xc0 ? 2 : 1;
  return e - k < need ? k : e;
}

const decoder = new TextDecoder('utf-8');

export class JobStream {
  private head: Uint8Array[] = [];
  private headSize = 0;
  private chunks: Uint8Array[] = [];
  private size = 0;
  /** chunks[0] 在整路输出里的偏移 */
  private start = 0;
  /** 到现在一共输出了多少字节 */
  total = 0;
  /** 开头超过 headMax 被截断过（和 exec 的 truncated 同义） */
  truncated = false;

  private readonly headMax: number;
  private readonly onPush: () => void;
  private readonly windowMax: number;

  /** headMax：开头留多少字节给输出留存；onPush：每收到一块就调一次；windowMax：最近一段留多少字节 */
  constructor(headMax: number, onPush: () => void = () => {}, windowMax: number = JOB_WINDOW) {
    this.headMax = headMax;
    this.onPush = onPush;
    this.windowMax = windowMax;
  }

  push(b: Uint8Array): void {
    if (!b.length) return;
    // 都拷一份：传进来的可能是 Buffer，它的 slice 不拷贝，底层内存还会被复用
    if (this.headSize < this.headMax) {
      const room = this.headMax - this.headSize;
      const c = new Uint8Array(b.subarray(0, Math.min(room, b.length)));
      if (c.length < b.length) this.truncated = true;
      this.head.push(c);
      this.headSize += c.length;
    } else this.truncated = true;
    this.chunks.push(new Uint8Array(b));
    this.size += b.length;
    this.total += b.length;
    // 丢掉最早的块，但留下的至少有 windowMax 字节
    while (this.chunks.length > 1 && this.size - this.chunks[0].length >= this.windowMax) {
      this.size -= this.chunks[0].length;
      this.start += this.chunks[0].length;
      this.chunks.shift();
    }
    // 单独一块就超过两倍上限：只留它的结尾
    if (this.chunks.length === 1 && this.size > 2 * this.windowMax) {
      const cut = this.size - this.windowMax;
      this.chunks[0] = this.chunks[0].slice(cut);
      this.start += cut;
      this.size -= cut;
    }
    this.onPush();
  }

  /** 命令结束、开头那段已经交给输出留存以后调：不再占着这最多 headMax 字节 */
  release(): void {
    this.head = [];
    this.headSize = 0;
  }

  /**
   * 命令还在跑时，从 offset 开始现在取不取得到东西。只剩半个字符（等后面的字节）时取不到：
   * 长轮询据此决定要不要等，免得客户端拿着同一个偏移空转
   */
  readable(offset: number): boolean {
    const from = Math.min(Math.max(0, Math.floor(offset) || 0), this.total);
    return this.read(from, 8, false).next > from;
  }

  /** 开头那段的文字：命令结束后交给输出留存 */
  text(): string {
    const all = new Uint8Array(this.headSize);
    let off = 0;
    for (const c of this.head) {
      all.set(c, off);
      off += c.length;
    }
    return decoder.decode(all);
  }

  /** 最近一段里 [from, to) 的字节 */
  private slice(from: number, to: number): Uint8Array {
    const out = new Uint8Array(Math.max(0, to - from));
    let pos = this.start;
    let off = 0;
    for (const c of this.chunks) {
      const end = pos + c.length;
      if (end > from && pos < to) {
        const a = Math.max(from, pos) - pos;
        const z = Math.min(to, end) - pos;
        out.set(c.subarray(a, z), off);
        off += z - a;
      }
      pos = end;
      if (pos >= to) break;
    }
    return out;
  }

  /**
   * 从 offset 开始最多取 max 字节。final 表示这一路不会再有输出（命令结束了）：
   * 没结束时结尾停在半个字符上就先不给，下次和后面的字节一起取
   */
  read(offset: number, max: number, final: boolean): JobRead {
    const total = this.total;
    let from = Math.min(Math.max(0, Math.floor(offset) || 0), total);
    let skipped = 0;
    if (from < this.start) {
      skipped = this.start - from;
      from = this.start;
    }
    const bytes = this.slice(from, Math.min(total, from + max));
    // 最近一段的开头可能落在一个字符中间（丢块时切开的）：跳过半截
    let s = 0;
    if (skipped > 0) while (s < bytes.length && isCont(bytes[s])) s++;
    let e = bytes.length;
    if (!(final && from + e === total)) e = wholeChars(bytes, s, e);
    return { text: decoder.decode(bytes.subarray(s, e)), next: from + e, skipped: skipped + s, total };
  }
}
