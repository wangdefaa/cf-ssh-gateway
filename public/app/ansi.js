// 命令输出里的终端转义序列：颜色（SGR）拆成带样式的文字段，其余的（光标移动、清屏、改窗口标题这类）去掉。
// 网页上画留存的输出时用（exec-output.js），复制出去的是去掉转义序列的纯文字。不碰页面，单元测试直接引用（test/unit-ansi.mjs）。
// 输出不可信：只认得出的样式才留下，参数一律封顶，认不出的序列整段丢掉

const ESC = '\x1b';
const CSI8 = '\x9b';
const BEL = '\x07';
// 一个序列的参数最多看这么多字符，再长的整段丢掉
const PARAM_MAX = 64;

const PLAIN = Object.freeze({ fg: null, bold: false, dim: false, italic: false, underline: false });

/** 按 SGR 的参数改样式：只认前景色（16 色，256 色里的前 16 个）和粗体、变淡、斜体、下划线，其他的跳过 */
function applySgr(style, params) {
  const s = { ...style };
  const p = params === '' ? [0] : params.split(/[;:]/).map((x) => (x === '' ? 0 : Number(x)));
  for (let i = 0; i < p.length; i++) {
    const n = p[i];
    if (!Number.isInteger(n)) continue;
    if (n === 0) Object.assign(s, PLAIN);
    else if (n === 1) s.bold = true;
    else if (n === 2) s.dim = true;
    else if (n === 3) s.italic = true;
    else if (n === 4) s.underline = true;
    else if (n === 22) s.bold = s.dim = false;
    else if (n === 23) s.italic = false;
    else if (n === 24) s.underline = false;
    else if (n >= 30 && n <= 37) s.fg = n - 30;
    else if (n >= 90 && n <= 97) s.fg = n - 90 + 8;
    else if (n === 39) s.fg = null;
    else if (n === 38 || n === 48) {
      // 256 色（38;5;n）只认前 16 个，真彩色（38;2;r;g;b）不认；背景色（48）都不认。参数照样跳过去
      if (p[i + 1] === 5) {
        if (n === 38) s.fg = p[i + 2] >= 0 && p[i + 2] <= 15 ? p[i + 2] : null;
        i += 2;
      } else if (p[i + 1] === 2) i += 4;
    }
  }
  return s;
}

const sameStyle = (a, b) =>
  a.fg === b.fg && a.bold === b.bold && a.dim === b.dim && a.italic === b.italic && a.underline === b.underline;

/**
 * 拆成文字段：[{ text, fg, bold, dim, italic, underline }]，fg 是 0-15 或 null（默认颜色）。
 * 相邻样式相同的段合在一起，空段不要。除了换行、回车、制表符，其他控制字符去掉
 */
export function ansiSegments(input) {
  const text = String(input ?? '');
  const out = [];
  let style = PLAIN;
  let buf = '';
  const flush = () => {
    if (!buf) return;
    const last = out[out.length - 1];
    if (last && sameStyle(last, style)) last.text += buf;
    else out.push({ text: buf, ...style });
    buf = '';
  };
  let i = 0;
  while (i < text.length) {
    const ch = text[i];
    if (ch !== ESC && ch !== CSI8) {
      const code = ch.charCodeAt(0);
      // 换行、回车、制表符留着；其余 C0、DEL、C1 控制字符去掉
      if ((code < 0x20 && ch !== '\n' && ch !== '\r' && ch !== '\t') || (code >= 0x7f && code <= 0x9f)) i++;
      else {
        buf += ch;
        i++;
      }
      continue;
    }
    const csi = ch === CSI8 || text[i + 1] === '[';
    if (csi) {
      // CSI：参数和中间字节，以 0x40-0x7e 结尾；只有以 m 结尾的（SGR）改样式
      let j = i + (ch === CSI8 ? 1 : 2);
      const start = j;
      while (j < text.length && j - start <= PARAM_MAX) {
        const c = text.charCodeAt(j);
        if (c >= 0x40 && c <= 0x7e) break;
        j++;
      }
      if (j >= text.length || j - start > PARAM_MAX) {
        // 没有结尾或者太长：这个 ESC 当坏字节丢掉，后面的照普通文字处理
        i++;
        continue;
      }
      if (text[j] === 'm') {
        const params = text.slice(start, j);
        if (/^[0-9;:]*$/.test(params)) {
          flush();
          style = applySgr(style, params);
        }
      }
      i = j + 1;
      continue;
    }
    const next = text[i + 1];
    if (next === ']' || next === 'P' || next === '_' || next === '^' || next === 'X') {
      // OSC、DCS 这类字符串：到 BEL 或 ESC \ 结束；一直没结束就丢到末尾
      let j = i + 2;
      while (j < text.length && text[j] !== BEL && !(text[j] === ESC && text[j + 1] === '\\')) j++;
      i = j >= text.length ? j : text[j] === BEL ? j + 1 : j + 2;
      continue;
    }
    // 其他 ESC 序列：中间字节（0x20-0x2f）若干，加一个结尾字符
    let j = i + 1;
    while (j < text.length && text.charCodeAt(j) >= 0x20 && text.charCodeAt(j) <= 0x2f) j++;
    i = j < text.length ? j + 1 : j;
  }
  flush();
  return out;
}

/** 去掉转义序列和控制字符的纯文字（复制用） */
export function stripAnsi(input) {
  return ansiSegments(input)
    .map((s) => s.text)
    .join('');
}
