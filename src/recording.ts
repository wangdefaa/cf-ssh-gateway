// 网页终端录像的纯逻辑：R2 对象 key、事件和分块、上限、加解密、定时清理。
// 只录输出、窗口大小变化和退出，不录输入（命令已经在审计里，按键里有密码）。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。

/** R2 里的 key 前缀。审计归档用 audit/，exec 输出用 exec/，互不相干 */
export const RECORDING_PREFIX = 'rec/';
/** 单个终端会话最多存这么多字节（各块压缩、加密后的对象大小之和）。超过就停止录，终端照常 */
export const RECORDING_MAX_BYTES = 8 * 1024 * 1024;
/** 还没写出去的事件在内存里最多攒这么多（写不过来时）。超过同样停止录 */
export const RECORDING_BUFFER_MAX = 4 * 1024 * 1024;
/** 攒够这么久就打一块 */
export const RECORDING_CHUNK_MS = 60_000;
/**
 * 估计压缩后够这么多字节也打一块。按压缩后的大小算：终端输出压缩比差别很大，按压缩前算的话，
 * 压得很小的快速输出会切出一大堆几百字节的对象
 */
export const RECORDING_CHUNK_PACKED = 64 * 1024;
/** 压缩前满这么多字节一定打一块；上一块还在写、后面攒得多时，一块也最多装这么多 */
export const RECORDING_CHUNK_MAX_BYTES = 1024 * 1024;
/**
 * 估计压缩后大小用的压缩比（压缩后 / 压缩前）：用上一块的实际值。第一块没有参考，先按 4:1 算。
 * 往「压得动」的方向估：估错了只是第一块比 64 KiB 大一些（最多到压缩前 256 KiB），不会切碎
 */
export const RECORDING_RATIO_INITIAL = 0.25;
/** 一段录像最多这么多块，到了就按超上限处理 */
export const RECORDING_MAX_CHUNKS = 2048;
/** 存一块（加密、写 R2）最多等这么久，超时按写失败算：卡住的写入不能一直占着已经关掉的终端的录制器 */
export const RECORDING_STORE_TIMEOUT = 30_000;
/** 网关自己写的对象不会比这大；读的时候大得多的不读进内存 */
export const RECORDING_OBJECT_MAX = 4 * 1024 * 1024;
/** 每次清理一批处理多少个对象（一次 list 加一次 delete），以及单次清理的上限 */
export const RECORDING_PRUNE_BATCH = 1000;
export const RECORDING_PRUNE_MAX = 20_000;
/** 查看票据的有效期 */
export const RECORDING_TICKET_TTL = 600_000;

/**
 * 审计行上的标记（audit.recording）：
 * recording 正在录（第一块写成功时标上；网关中途重启会停在这个值）；saved 录好了；
 * truncated 超过上限，后面没录；failed 写失败（一块都没写上，或者中途写失败）。
 */
export type RecordingMark = 'recording' | 'saved' | 'truncated' | 'failed';

export function isRecordingMark(mark: unknown): mark is RecordingMark {
  return mark === 'recording' || mark === 'saved' || mark === 'truncated' || mark === 'failed';
}

/** 过了保留期限要在列表里换成 expired 的标记（failed 不换） */
export function hasStoredRecording(mark: unknown): mark is 'recording' | 'saved' | 'truncated' {
  return mark === 'recording' || mark === 'saved' || mark === 'truncated';
}

const enc = new TextEncoder();

function errMsg(e: unknown): string {
  if (e instanceof Error && e.message) return e.message;
  return String(e);
}

// ---------- 对象 key ----------

const TS_MAX = 9_999_999_999_999;
const ID_MAX = 999_999_999_999;
const SEQ_MAX = 999_999;
const KEY_RE = /^rec\/(\d{4})\/(\d{2})\/(\d{2})\/(\d{13})-(\d{12})\/(\d{6})\.bin$/;

function datePath(ts: number): string {
  const d = new Date(ts);
  const yyyy = String(d.getUTCFullYear()).padStart(4, '0');
  const mm = String(d.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(d.getUTCDate()).padStart(2, '0');
  return `${yyyy}/${mm}/${dd}`;
}

/**
 * 一个终端会话的全部块都在这个前缀下：rec/<审计行 ts 的 UTC 日期 YYYY/MM/DD>/<13 位 ts>-<12 位审计行 id>/。
 * ts 和 id 取自那条 shell 审计行。ts 定长，key 的字典序就是时间顺序，清理时从头列到期限为止。
 */
export function recordingPrefix(ts: number, id: number): string {
  if (!Number.isSafeInteger(ts) || ts < 0 || ts > TS_MAX) throw new Error(`录像的时间戳不合法: ${ts}`); // i18n-skip
  if (!Number.isSafeInteger(id) || id < 1 || id > ID_MAX) throw new Error(`录像的审计 id 不合法: ${id}`); // i18n-skip
  return `${RECORDING_PREFIX}${datePath(ts)}/${String(ts).padStart(13, '0')}-${String(id).padStart(12, '0')}/`;
}

/** 第 seq 块的对象 key：前缀后面跟 6 位序号，从 0 开始连续编号 */
export function recordingKey(ts: number, id: number, seq: number): string {
  if (!Number.isSafeInteger(seq) || seq < 0 || seq > SEQ_MAX) throw new Error(`录像的块序号不合法: ${seq}`); // i18n-skip
  return `${recordingPrefix(ts, id)}${String(seq).padStart(6, '0')}.bin`;
}

/** 认不出的 key（不是网关写的）返回 null */
export function parseRecordingKey(key: string): { ts: number; id: number; seq: number } | null {
  const m = KEY_RE.exec(key);
  if (!m) return null;
  const ts = Number(m[4]);
  const id = Number(m[5]);
  if (id < 1 || `${m[1]}/${m[2]}/${m[3]}` !== datePath(ts)) return null;
  return { ts, id, seq: Number(m[6]) };
}

// ---------- 事件和分块 ----------

/** 停止录的原因：truncated 超上限，failed 写失败 */
export type RecordingStopReason = 'truncated' | 'failed';

/** 第 0 块的第一行（asciicast v3 的头）。timestamp 是终端开始时间（unix 秒） */
export function recordingHeader(cols: number, rows: number, startedAt: number): string {
  return JSON.stringify({ version: 3, term: { cols, rows, type: 'xterm-256color' }, timestamp: Math.floor(startedAt / 1000) });
}

async function transformBytes(
  input: Uint8Array,
  stream: TransformStream<ArrayBuffer | ArrayBufferView, Uint8Array>,
): Promise<Uint8Array> {
  const readable = new ReadableStream<Uint8Array>({
    start(controller) {
      if (input.byteLength > 0) controller.enqueue(input);
      controller.close();
    },
  }).pipeThrough(stream);
  return new Uint8Array(await new Response(readable).arrayBuffer());
}

const gzip = (raw: Uint8Array) => transformBytes(raw, new CompressionStream('gzip'));

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

const line = (ev: [number, string, string]) => enc.encode(JSON.stringify(ev) + '\n');

/** 超过 ms 还没结果就当失败（原来的 Promise 后面再有结果也不管了） */
function withTimeout<T>(p: Promise<T>, ms: number, what: string): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(what)), ms);
    p.then(
      (v) => {
        clearTimeout(timer);
        resolve(v);
      },
      (e) => {
        clearTimeout(timer);
        reject(e);
      },
    );
  });
}

/** 同一毫秒的输出并成一个事件，但一个事件最多并到这么多字符 */
const MERGE_MAX = 32 * 1024;
/** 不是最后一块时给结束标记留的位置：只有一个 m 事件的块压缩加密后不到这么大 */
const MARK_RESERVE = 128;
/** 压缩前不到这么多字节的块不拿来估压缩比：太小的块 gzip 的固定开销占比大，不准 */
const RATIO_SAMPLE_MIN = 4096;
const RATIO_MIN = 0.01;

const truncatedMarker = () => line([0, 'm', 'truncated']);

/**
 * 压缩后放不下的一块：只留放得下的前一段事件，后面跟一个 m truncated。
 * 先按压缩比估一个放得下的条数，还放不下就减半，最后只剩标记。
 */
async function fitChunk(
  head: Uint8Array[],
  lines: Uint8Array[],
  room: number,
  packed: number,
): Promise<{ raw: Uint8Array; body: Uint8Array }> {
  const marker = truncatedMarker();
  let keep = Math.min(lines.length - 1, Math.floor(((lines.length * room) / packed) * 0.85));
  for (let i = 0; i < 4 && keep > 0; i++) {
    const raw = concat([...head, ...lines.slice(0, keep), marker]);
    const body = await gzip(raw);
    if (body.length <= room) return { raw, body };
    keep = Math.floor(keep / 2);
  }
  const raw = concat([...head, marker]);
  const body = await gzip(raw);
  if (body.length > room) throw new Error(`录像的上限太小，放不下结束标记`); // i18n-skip
  return { raw, body };
}

export interface RecorderOptions {
  cols: number;
  rows: number;
  /** 终端开始的时间（毫秒，取 shell 审计行的 ts）。事件的间隔从这里起算，头里的 timestamp 是它的秒数 */
  startedAt: number;
  maxBytes?: number;
  bufferMax?: number;
  chunkMs?: number;
  chunkPacked?: number;
  chunkMaxBytes?: number;
  /** 第一块用的压缩比估计 */
  ratio?: number;
  maxChunks?: number;
  storeTimeoutMs?: number;
}

export interface RecorderDeps {
  /** 存一块（已经 gzip 过，rawBytes 是压缩前的字节数）：加密和写 R2 由调用方做，失败就抛异常 */
  store(seq: number, body: Uint8Array, rawBytes: number): Promise<void>;
  /** 审计行上的标记变了。失败只影响标记 */
  mark(mark: RecordingMark): Promise<void>;
  /** 终端还开着，录像中途停了（超上限或写失败）。最多叫一次 */
  stopped?(reason: RecordingStopReason): void;
  /** 录像收尾了：块都写完、标记也写完之后叫一次，chunks 是写成功了几块（一块都没写时不叫）。失败只记日志 */
  finished?(chunks: number): Promise<void>;
  now?(): number;
  /** 出错时记一笔（只有说明和异常，不带录像内容） */
  log?(what: string, err: unknown): void;
}

/**
 * 一个终端会话的录制器。事件先攒在内存里，满 60 秒、估计压缩后够 64 KiB、压缩前满 1 MiB 或终端结束时打一块：gzip 之后交给 store。
 * 一次只有一块在写，写的时候终端的输出照常往里攒，不等它；攒下的回头合成一块写。
 *
 * 任何方法都不抛异常：出错只让录像停下（failed），终端不受影响。
 * 一个字节的输出都没有就结束的会话什么都不写，也不打标记。
 */
export class Recorder {
  private readonly deps: RecorderDeps;
  private readonly header: string;
  private readonly maxBytes: number;
  private readonly bufferMax: number;
  private readonly chunkMs: number;
  private readonly chunkPacked: number;
  private readonly chunkMaxBytes: number;
  private readonly maxChunks: number;
  private readonly storeTimeoutMs: number;
  /** 压缩比的估计（压缩后 / 压缩前）：每写完一块够大的，换成它的实际值 */
  private ratio: number;

  /** on 在录；draining 不再收新事件，把攒着的写完；off 结束了 */
  private state: 'on' | 'draining' | 'off' = 'on';
  private reason: RecordingStopReason | null = null;
  /** 攒着还没写的事件，一行一个（已经编码成 UTF-8），以及它们的总字节数 */
  private lines: Uint8Array[] = [];
  private bytes = 0;
  /** 最后一个输出事件先不编码：同一毫秒里后面来的输出并进去 */
  private open: { delta: number; text: string } | null = null;
  private openAt = 0;
  /** 上一个事件的时间。块与块之间接着算 */
  private lastAt: number;
  private cols: number;
  private rows: number;
  private sawOutput = false;
  /** 下一块的序号（也就是已经写成功了几块） */
  private seq = 0;
  /** 已经存下的字节数（压缩、加密后） */
  private stored = 0;
  private due = false;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private busy = false;
  private marks: Promise<void> = Promise.resolve();
  private lastMark: RecordingMark | null = null;
  /** 输出按 UTF-8 解码，坏字节变成 U+FFFD；同一个流式解码器，切在字符中间的字节下一次接上 */
  private readonly dec = new TextDecoder();
  private readonly settled: Promise<void>;
  private settle: () => void = () => {};

  constructor(opts: RecorderOptions, deps: RecorderDeps) {
    this.deps = deps;
    this.header = recordingHeader(opts.cols, opts.rows, opts.startedAt);
    this.cols = opts.cols;
    this.rows = opts.rows;
    this.lastAt = opts.startedAt;
    this.maxBytes = opts.maxBytes ?? RECORDING_MAX_BYTES;
    this.bufferMax = opts.bufferMax ?? RECORDING_BUFFER_MAX;
    this.chunkMs = opts.chunkMs ?? RECORDING_CHUNK_MS;
    this.chunkPacked = opts.chunkPacked ?? RECORDING_CHUNK_PACKED;
    this.chunkMaxBytes = opts.chunkMaxBytes ?? RECORDING_CHUNK_MAX_BYTES;
    this.ratio = Math.min(1, Math.max(RATIO_MIN, opts.ratio ?? RECORDING_RATIO_INITIAL));
    this.maxChunks = Math.max(1, opts.maxChunks ?? RECORDING_MAX_CHUNKS);
    this.storeTimeoutMs = opts.storeTimeoutMs ?? RECORDING_STORE_TIMEOUT;
    this.settled = new Promise<void>((resolve) => (this.settle = resolve));
  }

  /** 还在录（没结束，也没因为超上限或写失败停下） */
  get active(): boolean {
    return this.state === 'on';
  }

  /** 终端的输出（stdout 和 stderr 合在一起，按到达顺序） */
  output(data: Uint8Array): void {
    if (this.state !== 'on') return;
    try {
      const text = this.dec.decode(data, { stream: true });
      if (text) this.addOutput(text);
    } catch (e) {
      this.crash(e);
    }
  }

  /** 窗口大小变了。和当前大小一样的不记 */
  resize(cols: number, rows: number): void {
    if (this.state !== 'on' || (cols === this.cols && rows === this.rows)) return;
    try {
      this.cols = cols;
      this.rows = rows;
      this.event('r', `${cols}x${rows}`);
      this.pushed();
    } catch (e) {
      this.crash(e);
    }
  }

  /**
   * 终端结束。exit 是退出码或信号名，连接断开没有退出码时是空串。
   * 返回的 Promise 在最后一块写完、标记也写完之后完成，永远不会失败。
   */
  end(exit: string): Promise<void> {
    if (this.state === 'on') {
      try {
        const rest = this.dec.decode();
        if (rest) this.addOutput(rest);
        if (this.state === 'on' && this.sawOutput) this.event('x', String(exit).slice(0, 64));
      } catch (e) {
        this.log('end failed', e);
      }
      if (this.state === 'on') this.state = 'draining';
      this.pump();
    }
    return this.settled;
  }

  private clock(): number {
    return this.deps.now ? this.deps.now() : Date.now();
  }

  private log(what: string, err: unknown): void {
    try {
      this.deps.log?.(what, err);
    } catch {}
  }

  /** 距离上一个事件多少毫秒；时钟往回跳时算 0 */
  private step(at: number): number {
    const d = Math.max(0, Math.round(at - this.lastAt));
    this.lastAt = Math.max(this.lastAt, at);
    return d;
  }

  private addOutput(text: string): void {
    const at = this.clock();
    if (this.open && this.openAt === at && this.open.text.length + text.length <= MERGE_MAX) {
      this.open.text += text;
    } else {
      this.sealOpen();
      this.open = { delta: this.step(at), text };
      this.openAt = at;
    }
    this.sawOutput = true;
    this.pushed();
  }

  private sealOpen(): void {
    const o = this.open;
    if (!o) return;
    this.open = null;
    this.push(line([o.delta / 1000, 'o', o.text]));
  }

  private push(l: Uint8Array): void {
    this.lines.push(l);
    this.bytes += l.length;
  }

  private event(code: 'r' | 'x' | 'm', data: string): void {
    this.sealOpen();
    this.push(line([this.step(this.clock()) / 1000, code, data]));
  }

  /** 攒着的字节数（还没编码的那个输出事件按字符数算） */
  private pending(): number {
    return this.bytes + (this.open ? this.open.text.length : 0);
  }

  private drop(): void {
    this.lines = [];
    this.bytes = 0;
    this.open = null;
  }

  private pushed(): void {
    if (this.state === 'on' && this.pending() > this.bufferMax) {
      // 写不过来，内存里攒得太多：标一个截断，把攒着的写完，之后不再录
      this.event('m', 'truncated');
      this.stop('truncated');
    }
    this.pump();
  }

  private stop(reason: RecordingStopReason): void {
    // 截断之后又写失败的，算失败
    if (reason === 'failed' || this.reason === null) this.reason = reason;
    if (this.state !== 'on') return;
    this.state = 'draining';
    try {
      this.deps.stopped?.(reason);
    } catch (e) {
      this.log('stopped callback failed', e);
    }
  }

  private crash(e: unknown): void {
    this.log('recorder crashed', e);
    this.drop();
    this.stop('failed');
    this.pump();
  }

  private arm(): void {
    if (this.timer !== undefined || this.due) return;
    this.timer = setTimeout(() => {
      this.timer = undefined;
      this.due = true;
      this.pump();
    }, this.chunkMs);
  }

  private disarm(): void {
    if (this.timer !== undefined) clearTimeout(this.timer);
    this.timer = undefined;
    this.due = false;
  }

  /** 该打一块、又没有块在写，就打一块；写完再回来看 */
  private pump(): void {
    if (this.busy || this.state === 'off') return;
    const closing = this.state === 'draining';
    // 还没有任何输出时不写：窗口变化先攒着，等第一段输出一起写
    const has = this.sawOutput && (this.lines.length > 0 || this.open !== null);
    if (!has) {
      if (closing) this.finishUp();
      return;
    }
    if (!closing && !this.due && !this.enough()) {
      this.arm();
      return;
    }
    this.sealOpen();
    const lines = this.take();
    const last = closing && this.lines.length === 0;
    this.busy = true;
    void this.write(this.seq, lines, last).then(() => {
      this.busy = false;
      this.pump();
    });
  }

  /** 攒够一块了：估计压缩后够 chunkPacked，或者压缩前满 chunkMaxBytes */
  private enough(): boolean {
    const n = this.pending();
    return n >= this.chunkMaxBytes || n * this.ratio >= this.chunkPacked;
  }

  private take(): Uint8Array[] {
    let n = 0;
    let size = 0;
    while (n < this.lines.length && (n === 0 || size + this.lines[n].length <= this.chunkMaxBytes)) size += this.lines[n++].length;
    this.bytes -= size;
    this.disarm();
    return this.lines.splice(0, n);
  }

  private async write(seq: number, lines: Uint8Array[], last: boolean): Promise<void> {
    try {
      const head = seq === 0 ? [enc.encode(this.header + '\n')] : [];
      // 块数到头了：这一块后面直接接结束标记，录像到此为止
      const capped = !last && seq >= this.maxChunks - 1;
      let raw = concat([...head, ...lines, ...(capped ? [truncatedMarker()] : [])]);
      let body = await gzip(raw);
      if (raw.length >= RATIO_SAMPLE_MIN) this.ratio = Math.min(1, Math.max(RATIO_MIN, body.length / raw.length));
      // 这一块压缩后最多能占多少。后面还有块时留一点位置，保证至少还放得下一个结束标记
      const room = this.maxBytes - this.stored - RECORDING_SEAL_OVERHEAD;
      const full = body.length > room - (last || capped ? 0 : MARK_RESERVE);
      if (full) ({ raw, body } = await fitChunk(head, lines, room, body.length));
      await withTimeout(this.deps.store(seq, body, raw.length), this.storeTimeoutMs, `写入超时（${this.storeTimeoutMs} ms）`); // i18n-skip
      this.stored += body.length + RECORDING_SEAL_OVERHEAD;
      this.seq = seq + 1;
      if (full || capped) {
        // 超过上限：这一块之后攒着的都不要了
        this.drop();
        this.stop('truncated');
      } else if (seq === 0 && !last) {
        this.mark('recording');
      }
    } catch (e) {
      // 序号不能断：这一块没写上（或者超时了），后面的也不再录
      this.log('chunk write failed', e);
      this.drop();
      this.stop('failed');
    }
  }

  private finishUp(): void {
    this.state = 'off';
    this.disarm();
    this.drop();
    if (this.reason === 'failed') this.mark('failed');
    else if (this.seq > 0) this.mark(this.reason === 'truncated' ? 'truncated' : 'saved');
    const chunks = this.seq;
    const finished = this.deps.finished;
    void this.marks
      .then(() => (chunks > 0 && finished ? withTimeout(finished(chunks), this.storeTimeoutMs, '收尾超时') : undefined)) // i18n-skip
      .catch((e) => this.log('finish hook failed', e))
      .then(() => this.settle());
  }

  /** 标记按顺序写：recording 一定在最后那个标记之前 */
  private mark(m: RecordingMark): void {
    if (this.lastMark === m) return;
    this.lastMark = m;
    this.marks = this.marks.then(() => this.deps.mark(m)).catch((e) => this.log('mark failed', e));
  }
}

// ---------- 加密 ----------

/** 用途标签：既是 HKDF 的 info，也是附加数据的第一项。和凭据（conn / priv / key）、exec 输出、票据的都不同 */
export const RECORDING_PURPOSE = 'cf-ssh-gateway:recording:v1';

/** 对象开头的 4 个字节（"CFR1"），后面是 12 字节 IV 和 AES-256-GCM 密文 */
const MAGIC = [0x43, 0x46, 0x52, 0x31];
const IV_LEN = 12;
const TAG_LEN = 16;
/** 加密后比明文多出来的字节数 */
export const RECORDING_SEAL_OVERHEAD = MAGIC.length + IV_LEN + TAG_LEN;

/** 从 MASTER_KEY（32 字节）经 HKDF-SHA256 派生录像专用的 AES-256-GCM 密钥 */
export async function deriveRecordingKey(master: Uint8Array): Promise<CryptoKey> {
  if (master.length !== 32) throw new Error('MASTER_KEY 必须是 base64 编码的 32 字节');
  const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode(RECORDING_PURPOSE) },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/**
 * 密文绑定的东西：哪台机器、哪条审计记录（id 和时间）、第几块。
 * 块挪到别的序号、别的记录、别的机器都解不开；时间也绑上的原因同 exec 输出（D1 回滚后 id 会重新发号）
 */
export interface RecordingBinding {
  connection: string;
  auditId: number;
  ts: number;
  seq: number;
}

function aad(b: RecordingBinding): Uint8Array {
  return enc.encode(JSON.stringify([RECORDING_PURPOSE, b.connection, b.auditId, b.ts, b.seq]));
}

export async function sealRecordingChunk(key: CryptoKey, b: RecordingBinding, plain: Uint8Array): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(IV_LEN));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(b) }, key, plain));
  const out = new Uint8Array(MAGIC.length + IV_LEN + ct.length);
  out.set(MAGIC, 0);
  out.set(iv, MAGIC.length);
  out.set(ct, MAGIC.length + IV_LEN);
  return out;
}

/** 格式不对、密钥不对、绑定对不上或内容被改过都会抛错 */
export async function openRecordingChunk(key: CryptoKey, b: RecordingBinding, blob: Uint8Array): Promise<Uint8Array> {
  if (blob.length < RECORDING_SEAL_OVERHEAD || MAGIC.some((m, i) => blob[i] !== m)) {
    throw new Error('录像的对象格式不对'); // i18n-skip
  }
  const iv = blob.subarray(MAGIC.length, MAGIC.length + IV_LEN);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad(b) }, key, blob.subarray(MAGIC.length + IV_LEN));
  return new Uint8Array(pt);
}

// ---------- 定时清理 ----------

export interface RecordingPruneDeps {
  /** 按 key 升序列出 prefix 下的对象，只取 startAfter 之后的，最多 limit 个；truncated 表示后面还有 */
  list(opts: { prefix: string; limit: number; startAfter?: string }): Promise<{ keys: string[]; truncated: boolean }>;
  /** 删除这些对象；失败就抛异常 */
  delete(keys: string[]): Promise<void>;
}

export interface RecordingPruneResult {
  /** 删了多少个对象（块）。单次上限按它算 */
  deleted: number;
  /** 删掉的对象分属多少段录像 */
  recordings: number;
  /** 达到单次上限，可能还有没删完的，下次接着删 */
  more: boolean;
  /** ts 早于它的录像都已经删掉了。一个都没删、也没走完时是 null */
  through: number | null;
  error?: string;
}

/**
 * 删掉 ts 早于 cutoff 的录像。key 按时间排序，从头一批一批列：早于 cutoff 的删掉，碰到第一个不早于 cutoff 的就停。
 * 认不出的 key（不是网关写的）不动。
 */
export async function pruneRecordings(
  deps: RecordingPruneDeps,
  cutoff: number,
  opts: { batch: number; max: number } = { batch: RECORDING_PRUNE_BATCH, max: RECORDING_PRUNE_MAX },
): Promise<RecordingPruneResult> {
  let deleted = 0;
  let recordings = 0;
  let through: number | null = null;
  let startAfter: string | undefined;
  /** 上一个删掉的对象属于哪段录像：同一段的块挨在一起，换了才算新的一段 */
  let counted = '';
  if (opts.batch <= 0 || opts.max <= 0) return { deleted, recordings, more: false, through };

  for (;;) {
    if (deleted >= opts.max) return { deleted, recordings, more: true, through };
    const limit = Math.min(opts.batch, opts.max - deleted);
    let page: { keys: string[]; truncated: boolean };
    try {
      page = await deps.list({ prefix: RECORDING_PREFIX, limit, startAfter });
    } catch (e) {
      return { deleted, recordings, more: false, through, error: `读取终端录像列表失败: ${errMsg(e)}` };
    }
    const doomed: string[] = [];
    const sessions: string[] = [];
    let lastTs: number | null = null;
    let reachedFresh = false;
    for (const key of page.keys) {
      startAfter = key;
      const parsed = parseRecordingKey(key);
      if (!parsed) continue;
      if (parsed.ts >= cutoff) {
        reachedFresh = true;
        break;
      }
      doomed.push(key);
      sessions.push(`${parsed.ts}-${parsed.id}`);
      lastTs = parsed.ts;
    }
    if (doomed.length) {
      try {
        await deps.delete(doomed);
      } catch (e) {
        return { deleted, recordings, more: false, through, error: `删除终端录像失败: ${errMsg(e)}` };
      }
      deleted += doomed.length;
      for (const s of sessions) {
        if (s !== counted) recordings++;
        counted = s;
      }
      through = lastTs;
    }
    if (reachedFresh || !page.truncated || page.keys.length === 0) return { deleted, recordings, more: false, through: cutoff };
  }
}
