// 交互式终端的命令记录：从用户按键和终端回显里还原每次回车提交的那一行。
//
// - 只用了普通按键、退格、左右移动这类能准确重放的编辑：直接用按键还原的文字（cmd）。
// - 用了 Tab 补全、上下翻历史、Ctrl-R 这类按键：按键还原不出最终内容，改用屏幕上
//   这一行减去开始输入时的提示符（cmd-screen）；屏幕上也没有时退回按键文字（cmd-keys）。
// - 输入没有回显、而且屏幕上这一行像密码提示：只记一条 hidden，内容不记，文字是提示符本身。
// - 全屏程序（vim、less、top 等切到备用屏幕）里的按键不记录。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。

export type CmdKind = 'cmd' | 'cmd-screen' | 'cmd-keys' | 'hidden';

export interface CmdRecord {
  ts: number;
  kind: CmdKind;
  text: string;
}

interface Pending {
  ts: number;
  text: string;
  exact: boolean;
  echoed: boolean;
  prompt: string;
  due: number;
}

/** 一行输入最多记这么多字符，超出部分丢弃 */
const LINE_MAX = 16 * 1024;
/** 屏幕当前行最多跟踪这么多列 */
const OUT_LINE_MAX = 4096;
/** 回车后等回显换行的最长时间，超时按当时屏幕内容结算 */
export const SETTLE_MS = 1500;

export const SECRET_PROMPT =
  /(?:\b(?:password|passphrase|passwd|passcode|pin|otp)\b|one-time|verification code|密码|口令|验证码|动态码|校验码)[^\n]{0,100}[:：>?]\s*$/i;

const ALT_SCREEN = /\x1b\[\?(?:1049|1047|47)([hl])/g;

function isWide(cp: number): boolean {
  return (
    (cp >= 0x1100 && cp <= 0x115f) ||
    (cp >= 0x2e80 && cp <= 0x303e) ||
    (cp >= 0x3041 && cp <= 0x33ff) ||
    (cp >= 0x3400 && cp <= 0x4dbf) ||
    (cp >= 0x4e00 && cp <= 0x9fff) ||
    (cp >= 0xa000 && cp <= 0xa4cf) ||
    (cp >= 0xac00 && cp <= 0xd7a3) ||
    (cp >= 0xf900 && cp <= 0xfaff) ||
    (cp >= 0xfe30 && cp <= 0xfe4f) ||
    (cp >= 0xff00 && cp <= 0xff60) ||
    (cp >= 0xffe0 && cp <= 0xffe6) ||
    (cp >= 0x1f300 && cp <= 0x1f64f) ||
    (cp >= 0x1f900 && cp <= 0x1f9ff) ||
    (cp >= 0x20000 && cp <= 0x3fffd)
  );
}

function tailOf(text: string): string {
  return Array.from(text.trimEnd()).slice(-8).join('');
}

function clip(s: string, n = 120): string {
  const a = Array.from(s.trim());
  return a.length > n ? `…${a.slice(-n).join('')}` : a.join('');
}

export class TermAuditor {
  private emit: (r: CmdRecord) => void;

  // 输入侧：模拟行编辑
  private buf: string[] = [];
  private cur = 0;
  private exact = true;
  private prompt: string | null = null;
  private ist = 0; // 0 普通 1 ESC 之后 2 CSI 3 SS3
  private iseq = '';
  private iskip = 0;

  // 输出侧：只跟踪光标所在的这一行
  private cells: string[] = [];
  private col = 0;
  private ost = 0; // 0 普通 1 ESC 之后 2 CSI 3 OSC/DCS 字符串 4 字符集指定 5 字符串里的 ESC
  private oseq = '';
  private alt = false;

  private pending: Pending[] = [];

  constructor(emit: (r: CmdRecord) => void) {
    this.emit = emit;
  }

  /** 还有回车在等回显结算 */
  get waiting(): boolean {
    return this.pending.length > 0;
  }

  /** 屏幕当前行的文字（调试和测试用） */
  get screenLine(): string {
    return this.lineText();
  }

  input(s: string, now = Date.now()): void {
    for (const ch of s) {
      if (this.iskip > 0) {
        this.iskip--;
        continue;
      }
      if (this.prompt === null) this.prompt = this.lineText();
      if (this.ist === 1) {
        if (ch === '[') {
          this.ist = 2;
          this.iseq = '';
        } else if (ch === 'O') this.ist = 3;
        else {
          // Alt+键：按词移动、删词、取上一条命令的参数等，按键还原不准
          this.ist = 0;
          this.exact = false;
        }
        continue;
      }
      if (this.ist === 2) {
        const c = ch.charCodeAt(0);
        if (c >= 0x20 && c <= 0x3f) {
          if (this.iseq.length < 32) this.iseq += ch;
          continue;
        }
        this.ist = 0;
        this.csiIn(this.iseq, ch);
        continue;
      }
      if (this.ist === 3) {
        this.ist = 0;
        this.ss3In(ch);
        continue;
      }
      if (ch === '\x1b') {
        this.ist = 1;
        continue;
      }
      if (ch === '\r' || ch === '\n') {
        this.commit(now);
        continue;
      }
      const c = ch.codePointAt(0)!;
      if (c < 0x20 || c === 0x7f) {
        this.ctrlIn(ch);
        continue;
      }
      if (c >= 0x80 && c < 0xa0) continue;
      if (this.buf.length >= LINE_MAX) continue;
      this.buf.splice(this.cur, 0, ch);
      this.cur++;
    }
  }

  output(s: string, now = Date.now()): void {
    let i = this.skipAhead(s, 0);
    while (i < s.length) {
      let ch = s[i++];
      const u = ch.charCodeAt(0);
      if (u >= 0xd800 && u <= 0xdbff && i < s.length) ch += s[i++];
      if (this.ost === 1) {
        if (ch === '[') {
          this.ost = 2;
          this.oseq = '';
        } else if (ch === ']' || ch === 'P' || ch === 'X' || ch === '^' || ch === '_') this.ost = 3;
        else if ('()*+#%-./'.includes(ch)) this.ost = 4;
        else this.ost = 0;
        continue;
      }
      if (this.ost === 2) {
        if (u >= 0x20 && u <= 0x3f) {
          if (this.oseq.length < 32) this.oseq += ch;
          continue;
        }
        this.ost = 0;
        if (u < 0x20) {
          // 序列里夹了控制字符：放弃这个序列，控制字符照常处理
          i -= ch.length;
          continue;
        }
        this.csiOut(this.oseq, ch);
        continue;
      }
      if (this.ost === 3 || this.ost === 5) {
        if (ch === '\x07') this.ost = 0;
        else if (ch === '\n') {
          // 没正常结束的 OSC 串：不让它吞掉换行
          this.ost = 0;
          i--;
        } else if (this.ost === 5) this.ost = ch === '\\' ? 0 : 3;
        else if (ch === '\x1b') this.ost = 5;
        continue;
      }
      if (this.ost === 4) {
        this.ost = 0;
        continue;
      }
      switch (ch) {
        case '\x1b':
          this.ost = 1;
          continue;
        case '\r':
          this.col = 0;
          continue;
        case '\n':
          this.lineFeed();
          i = this.skipAhead(s, i);
          continue;
        case '\b':
          if (this.col > 0) this.col--;
          continue;
        case '\t':
          this.col = Math.min(OUT_LINE_MAX, (Math.floor(this.col / 8) + 1) * 8);
          continue;
      }
      if (u < 0x20 || u === 0x7f || (u >= 0x80 && u < 0xa0)) continue;
      if (!this.alt) this.put(ch);
    }
    this.tick(now);
  }

  /** 结算超时的回车 */
  tick(now = Date.now()): void {
    while (this.pending.length && this.pending[0].due <= now) {
      this.settle(this.pending.shift()!, this.lineText());
      this.drain();
    }
  }

  /** 会话结束：结算所有还在等的回车 */
  close(): void {
    while (this.pending.length) {
      this.settle(this.pending.shift()!, this.lineText());
      this.drain();
    }
  }

  // ---------- 输入 ----------

  private resetLine() {
    this.buf = [];
    this.cur = 0;
    this.exact = true;
    this.prompt = null;
  }

  private commit(now: number) {
    const text = this.buf.join('');
    const exact = this.exact;
    const prompt = this.prompt ?? this.lineText();
    this.resetLine();
    if (this.alt) return;
    if (exact && !text.trim()) return;
    this.pending.push({ ts: now, text, exact, echoed: exact && this.echoedOn(this.lineText(), text, prompt), prompt, due: now + SETTLE_MS });
    this.drain();
  }

  /** 输入的文字有没有回显到屏幕上：只看开始输入之后屏幕这一行新增的部分，免得提示符里碰巧有同样的字 */
  private echoedOn(line: string, text: string, prompt: string): boolean {
    const tail = tailOf(text);
    if (!tail) return false;
    const t = text.trim();
    const rest = prompt && line.startsWith(prompt) ? line.slice(prompt.length) : line;
    return rest.endsWith(tail) || (Array.from(t).length >= 4 && rest.includes(t));
  }

  private csiIn(p: string, f: string) {
    // 鼠标上报
    if (p.startsWith('<') || ((f === 'M' || f === 'm') && p.includes(';'))) return;
    if (f === 'M' && p === '') {
      this.iskip = 3;
      return;
    }
    // 带修饰键的方向键（Ctrl+← 按词移动等）
    if (p.includes(';')) {
      this.exact = false;
      return;
    }
    switch (f) {
      case 'D':
        if (this.cur > 0) this.cur--;
        return;
      case 'C':
        if (this.cur < this.buf.length) this.cur++;
        return;
      case 'H':
        this.cur = 0;
        return;
      case 'F':
        this.cur = this.buf.length;
        return;
      case '~':
        if (p === '1' || p === '7') this.cur = 0;
        else if (p === '4' || p === '8') this.cur = this.buf.length;
        else if (p === '3') {
          if (this.cur < this.buf.length) this.buf.splice(this.cur, 1);
        } else if (p !== '2' && p !== '200' && p !== '201') this.exact = false;
        return;
      case 'I':
      case 'O':
        return;
      default:
        this.exact = false;
    }
  }

  private ss3In(f: string) {
    if (f === 'D') this.csiIn('', 'D');
    else if (f === 'C') this.csiIn('', 'C');
    else if (f === 'H') this.cur = 0;
    else if (f === 'F') this.cur = this.buf.length;
    else this.exact = false;
  }

  private ctrlIn(ch: string) {
    switch (ch) {
      case '\x7f':
      case '\b':
        if (this.cur > 0) {
          this.buf.splice(this.cur - 1, 1);
          this.cur--;
        }
        return;
      case '\x01':
        this.cur = 0;
        return;
      case '\x05':
        this.cur = this.buf.length;
        return;
      case '\x02':
        if (this.cur > 0) this.cur--;
        return;
      case '\x06':
        if (this.cur < this.buf.length) this.cur++;
        return;
      case '\x04':
        if (this.cur < this.buf.length) this.buf.splice(this.cur, 1);
        return;
      case '\x0b':
        this.buf.length = this.cur;
        return;
      case '\x15':
        // bash 删到行首，zsh 删整行；光标不在行尾时两者不同
        if (this.cur < this.buf.length) this.exact = false;
        this.buf.splice(0, this.cur);
        this.cur = 0;
        return;
      case '\x17': {
        let i = this.cur;
        while (i > 0 && this.buf[i - 1] === ' ') i--;
        while (i > 0 && this.buf[i - 1] !== ' ') i--;
        this.buf.splice(i, this.cur - i);
        this.cur = i;
        return;
      }
      case '\x03':
        this.resetLine();
        return;
      case '\x07':
      case '\x0c':
      case '\x11':
      case '\x13':
      case '\x1a':
      case '\x1c':
        return;
      default:
        // Tab、Ctrl-R、Ctrl-P/N、Ctrl-Y、Ctrl-T、Ctrl-V 等
        this.exact = false;
    }
  }

  // ---------- 输出 ----------

  private lineText(): string {
    return this.cells.join('').trimEnd();
  }

  /** 没有回车在等结算时，换行之前的内容用不上：只扫一遍全屏切换，然后跳到最后一行 */
  private skipAhead(s: string, from: number): number {
    if (this.pending.length || this.ost !== 0) return from;
    let start = s.lastIndexOf('\n') + 1;
    if (s.length - start > OUT_LINE_MAX) start = s.length - OUT_LINE_MAX;
    if (start <= from) return from;
    ALT_SCREEN.lastIndex = 0;
    const part = s.slice(from, start);
    let m: RegExpExecArray | null;
    let last: string | null = null;
    while ((m = ALT_SCREEN.exec(part))) last = m[1];
    if (last) this.alt = last === 'h';
    this.cells = [];
    this.col = 0;
    return start;
  }

  private lineFeed() {
    if (this.pending.length && !this.alt) {
      this.settle(this.pending.shift()!, this.lineText());
      this.drain();
    }
    this.cells = [];
    this.col = 0;
  }

  private put(ch: string) {
    if (this.col >= OUT_LINE_MAX) return;
    const w = isWide(ch.codePointAt(0)!) ? 2 : 1;
    while (this.cells.length < this.col) this.cells.push(' ');
    if (this.cells[this.col] === '' && this.col > 0) this.cells[this.col - 1] = ' ';
    this.cells[this.col] = ch;
    if (w === 2) this.cells[this.col + 1] = '';
    if (this.cells[this.col + w] === '') this.cells[this.col + w] = ' ';
    this.col += w;
  }

  private csiOut(p: string, f: string) {
    if (p.startsWith('?')) {
      if (f === 'h' || f === 'l') {
        for (const n of p.slice(1).split(';')) {
          if (n === '1049' || n === '1047' || n === '47') {
            this.alt = f === 'h';
            this.cells = [];
            this.col = 0;
          }
        }
      }
      return;
    }
    if (this.alt) return;
    const arg = (k: number, d: number) => {
      const v = parseInt(p.split(';')[k] ?? '', 10);
      return Number.isFinite(v) && v > 0 ? v : d;
    };
    const mode = parseInt(p || '0', 10) || 0;
    switch (f) {
      case 'C':
        this.col = Math.min(OUT_LINE_MAX, this.col + arg(0, 1));
        return;
      case 'D':
        this.col = Math.max(0, this.col - arg(0, 1));
        return;
      case 'G':
      case '`':
        this.col = Math.min(OUT_LINE_MAX, arg(0, 1) - 1);
        return;
      case 'H':
      case 'f':
        this.col = Math.min(OUT_LINE_MAX, arg(1, 1) - 1);
        return;
      case 'K':
        if (mode === 0) this.cells.length = Math.min(this.cells.length, this.col);
        else if (mode === 1) for (let k = 0; k <= this.col && k < this.cells.length; k++) this.cells[k] = ' ';
        else this.cells = [];
        return;
      case 'J':
        if (mode === 0) this.cells.length = Math.min(this.cells.length, this.col);
        else if (mode >= 2) this.cells = [];
        return;
      case 'P':
        this.cells.splice(this.col, arg(0, 1));
        return;
      case '@':
        if (this.col <= this.cells.length) {
          this.cells.splice(this.col, 0, ...new Array<string>(Math.min(arg(0, 1), OUT_LINE_MAX)).fill(' '));
          if (this.cells.length > OUT_LINE_MAX) this.cells.length = OUT_LINE_MAX;
        }
        return;
      case 'X':
        for (let k = 0; k < arg(0, 1) && this.col + k < this.cells.length; k++) this.cells[this.col + k] = ' ';
        return;
    }
  }

  // ---------- 结算 ----------

  private drain() {
    while (this.pending.length && this.pending[0].exact && this.pending[0].echoed) {
      const p = this.pending.shift()!;
      this.emit({ ts: p.ts, kind: 'cmd', text: p.text });
    }
  }

  private settle(p: Pending, line: string) {
    if (p.exact) {
      const echoed = p.echoed || this.echoedOn(line, p.text, p.prompt);
      if (!echoed && SECRET_PROMPT.test(line)) this.emit({ ts: p.ts, kind: 'hidden', text: clip(line) });
      else this.emit({ ts: p.ts, kind: 'cmd', text: p.text });
      return;
    }
    const shown = (p.prompt && line.startsWith(p.prompt) ? line.slice(p.prompt.length) : line).trim();
    if (shown) this.emit({ ts: p.ts, kind: 'cmd-screen', text: shown });
    else if (SECRET_PROMPT.test(line)) this.emit({ ts: p.ts, kind: 'hidden', text: clip(line) });
    else if (p.text.trim()) this.emit({ ts: p.ts, kind: 'cmd-keys', text: p.text });
  }
}
