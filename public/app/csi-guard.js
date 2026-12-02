// 交给 xterm 之前，压住会让它卡死的 CSI 序列参数。网页终端（views/terminal.js）和录像播放器（replay.js）共用

// 交给终端的 CSI 序列最长这么多字符，再长的整条丢掉（正常程序发的远没有这么长）
const CSI_MAX = 256;

/**
 * 远端输出不可信（网页终端和录像回放都是）。xterm 处理插删行（L/M）、滚屏（S/T）、跳制表位（I/Z）、重复字符（b）时按参数循环，
 * 一个 ESC[999999999L 就能把页面卡死。参数超过屏幕行数（列数、整屏字数）以后效果和等于它一样，
 * 所以压到这个上限，画面不变。其他序列原样交出去。
 * 序列可能被切在两段之间，没收完的留到下一段；序列里夹着的控制字符挪到序列前面（xterm 也是当场执行）；
 * 长得离谱的序列整条丢掉。xterm 在任何状态下遇到 ESC、0x9b 都会重新开始解析，这里跟它一致。
 */
export class CsiGuard {
  constructor() {
    this.reset();
  }

  reset() {
    // 0 普通，1 刚读到 ESC，2 CSI 里
    this.state = 0;
    this.buf = '';
    this.over = false;
  }

  begin(intro) {
    this.state = 2;
    this.buf = intro;
    this.over = false;
  }

  /** CSI 没收完就被打断：已经收的原样交出去，xterm 自己会丢掉 */
  abort() {
    const out = this.over ? '' : this.buf;
    this.buf = '';
    this.state = 0;
    return out;
  }

  finish(final, cols, rows) {
    const seq = this.buf;
    this.buf = '';
    this.state = 0;
    if (this.over) return '';
    const intro = seq.charCodeAt(0) === 0x9b ? 1 : 2;
    const params = seq.slice(intro);
    const max =
      final === 'L' || final === 'M' || final === 'S' || final === 'T'
        ? rows
        : final === 'I' || final === 'Z'
          ? cols
          : final === 'b'
            ? cols * rows
            : 0;
    if (!max || !/^[0-9;:]*$/.test(params)) return seq + final;
    const fixed = params.replace(/^[0-9]+/, (d) => String(Math.min(Number(d), Math.max(1, max))));
    return seq.slice(0, intro) + fixed + final;
  }

  filter(s, cols, rows) {
    let out = '';
    let i = 0;
    const n = s.length;
    while (i < n) {
      if (this.state === 0) {
        let j = i;
        while (j < n) {
          const c = s.charCodeAt(j);
          if (c === 0x1b || c === 0x9b) break;
          j++;
        }
        if (j > i) out += s.slice(i, j);
        if (j >= n) break;
        if (s.charCodeAt(j) === 0x9b) this.begin('\x9b');
        else this.state = 1;
        i = j + 1;
        continue;
      }
      const ch = s[i++];
      const c = ch.charCodeAt(0);
      if (this.state === 1) {
        if (ch === '[') this.begin('\x1b[');
        else if (c === 0x9b) {
          out += '\x1b';
          this.begin(ch);
        } else if (c === 0x1b) out += '\x1b';
        else {
          out += `\x1b${ch}`;
          this.state = 0;
        }
      } else if (c >= 0x40 && c <= 0x7e) out += this.finish(ch, cols, rows);
      else if (c >= 0x20 && c <= 0x3f) {
        if (this.buf.length < CSI_MAX) this.buf += ch;
        else this.over = true;
      } else if (c === 0x1b) {
        out += this.abort();
        this.state = 1;
      } else if (c === 0x9b) {
        out += this.abort();
        this.begin(ch);
      } else if (c === 0x18 || c === 0x1a || (c >= 0x80 && c <= 0x9f)) out += this.abort() + ch;
      else if (c < 0x20) out += ch;
      // 其余（DEL、序列里的非 ASCII 字符）丢掉
    }
    return out;
  }
}
