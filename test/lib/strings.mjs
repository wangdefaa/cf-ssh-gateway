// 从 JS / TS 源码里找出字符串字面量和模板字符串，给多语言检查用。
// 粗略的词法扫描：跳过注释和正则字面量，模板里的 ${...} 换成 {0}、{1}，里面的字符串也会单独列出来。

export const HAN = /[㐀-䶿一-鿿　-〿！-｠]/;

const ESC = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v', 0: '\0' };

function unescape(s) {
  return s.replace(/\\(u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|\r?\n|[\s\S])/g, (_m, e) => {
    if (e[0] === 'u' && e[1] === '{') return String.fromCodePoint(parseInt(e.slice(2, -1), 16));
    if (e[0] === 'u' && e.length === 5) return String.fromCharCode(parseInt(e.slice(1), 16));
    if (e[0] === 'x' && e.length === 3) return String.fromCharCode(parseInt(e.slice(1), 16));
    if (e === '\n' || e === '\r\n') return '';
    return ESC[e] ?? e;
  });
}

const REGEX_AFTER_WORD = /^(return|typeof|instanceof|in|of|new|delete|void|throw|case|do|else|yield|await)$/;

/**
 * 返回 [{ kind: 'str' | 'tpl', value, start, end, line, hasExpr }]
 * value：字符串的实际内容；模板里每个 ${...} 按顺序换成 {0}、{1}
 */
export function scanStrings(src) {
  const out = [];
  const n = src.length;
  let i = 0;
  let lastSig = '';

  const lineAt = (pos) => {
    let l = 1;
    for (let k = 0; k < pos; k++) if (src.charCodeAt(k) === 10) l++;
    return l;
  };

  function regexAllowed() {
    if (!lastSig) return true;
    if (/^[A-Za-z0-9_$]+$/.test(lastSig)) return REGEX_AFTER_WORD.test(lastSig);
    return !/^[)\]"'`]$/.test(lastSig) && lastSig !== 'regex';
  }

  function readString(q) {
    const start = i;
    i++;
    let raw = '';
    while (i < n && src[i] !== q) {
      if (src[i] === '\\') {
        raw += src[i] + (src[i + 1] ?? '');
        i += 2;
        continue;
      }
      if (src[i] === '\n') break;
      raw += src[i++];
    }
    i++;
    out.push({ kind: 'str', value: unescape(raw), start, end: i, line: lineAt(start), hasExpr: false });
    lastSig = '"';
  }

  function readTemplate() {
    const start = i;
    i++;
    let raw = '';
    let k = 0;
    let hasExpr = false;
    while (i < n && src[i] !== '`') {
      if (src[i] === '\\') {
        raw += src[i] + (src[i + 1] ?? '');
        i += 2;
        continue;
      }
      if (src[i] === '$' && src[i + 1] === '{') {
        i += 2;
        hasExpr = true;
        raw += `{${k++}}`;
        scanCode(true);
        continue;
      }
      raw += src[i++];
    }
    i++;
    out.push({ kind: 'tpl', value: unescape(raw), start, end: i, line: lineAt(start), hasExpr });
    lastSig = '`';
  }

  function readRegex() {
    i++;
    let inClass = false;
    while (i < n) {
      const c = src[i];
      if (c === '\\') {
        i += 2;
        continue;
      }
      if (c === '\n') break;
      if (c === '[') inClass = true;
      else if (c === ']') inClass = false;
      else if (c === '/' && !inClass) {
        i++;
        break;
      }
      i++;
    }
    while (i < n && /[a-z]/.test(src[i])) i++;
    lastSig = 'regex';
  }

  function scanCode(untilBrace) {
    let depth = 0;
    while (i < n) {
      const c = src[i];
      if (c === '/' && src[i + 1] === '/') {
        while (i < n && src[i] !== '\n') i++;
        continue;
      }
      if (c === '/' && src[i + 1] === '*') {
        const e = src.indexOf('*/', i + 2);
        i = e < 0 ? n : e + 2;
        continue;
      }
      if (c === '"' || c === "'") {
        readString(c);
        continue;
      }
      if (c === '`') {
        readTemplate();
        continue;
      }
      if (c === '/' && regexAllowed()) {
        readRegex();
        continue;
      }
      if (/\s/.test(c)) {
        i++;
        continue;
      }
      if (/[A-Za-z0-9_$]/.test(c)) {
        let w = '';
        while (i < n && /[A-Za-z0-9_$]/.test(src[i])) w += src[i++];
        lastSig = w;
        continue;
      }
      if (c === '{') depth++;
      if (c === '}') {
        if (untilBrace && depth === 0) {
          i++;
          lastSig = '}';
          return;
        }
        depth--;
      }
      lastSig = c;
      i++;
    }
  }

  scanCode(false);
  return out;
}

/** 带 // i18n-skip 的行，以及 // i18n-skip-start 和 // i18n-skip-end 之间的行，不检查 */
export function skippedLines(src) {
  const skip = new Set();
  let inRegion = false;
  src.split('\n').forEach((text, idx) => {
    const line = idx + 1;
    if (/\/\/\s*i18n-skip-start\b/.test(text)) inRegion = true;
    if (inRegion || /\/\/\s*i18n-skip\b(?!-)/.test(text)) skip.add(line);
    if (/\/\/\s*i18n-skip-end\b/.test(text)) inRegion = false;
  });
  return skip;
}

/** 字面量是不是 t( 的第一个参数 */
export function isTArg(src, tok) {
  return /(?:^|[^A-Za-z0-9_$.])t\(\s*$/.test(src.slice(Math.max(0, tok.start - 40), tok.start));
}

export function namedPlaceholders(s) {
  return [...new Set(s.match(/\{[A-Za-z_][A-Za-z0-9_]*\}/g) || [])].sort();
}
