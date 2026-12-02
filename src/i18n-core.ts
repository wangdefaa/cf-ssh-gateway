// 服务端报错的翻译：中文原文当键，英文模板当值。
// 不 import 项目里的其他文件，单元测试可以直接用 Node 加载。
//
// 键里的 {0}、{1} 是占位符，按原文里 ${...} 出现的顺序编号；英文里可以调换顺序。
// 翻译时先整句精确匹配，再按模板匹配；占位符抓到的内容会递归再翻一次，
// 这样「error 403: 命令被拒绝」这种套着别的报错的文字也能整句翻成英文。
// 占位符抓到的内容如果没有汉字（机器名用「、」连成的列表之类），只把中文分隔符换成英文的。

export type Lang = 'zh' | 'en';

type Template = { re: RegExp; to: string; literal: number };

const MAX_DEPTH = 5;
const IDEOGRAPH = /[㐀-䶿一-鿿]/;

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function placeholders(s: string): string[] {
  return (s.match(/\{\d+\}/g) || []).sort();
}

export function makeLocalizer(dict: Record<string, string>): (text: string, lang: Lang) => string {
  const exact = new Map<string, string>();
  let templates: Template[] | null = null;

  for (const [k, v] of Object.entries(dict)) if (!/\{\d+\}/.test(k)) exact.set(k, v);

  function compile(): Template[] {
    const out: Template[] = [];
    for (const [k, v] of Object.entries(dict)) {
      if (!/\{\d+\}/.test(k)) continue;
      const order: number[] = [];
      const src = k
        .split(/(\{\d+\})/)
        .map((part) => {
          const m = part.match(/^\{(\d+)\}$/);
          if (!m) return escapeRe(part);
          order.push(Number(m[1]));
          return '([\\s\\S]*?)';
        })
        .join('');
      // 英文模板里的 {n} 指原文第 n 个占位符；这里换成正则分组的序号
      let to = v;
      to = to.replace(/\{(\d+)\}/g, (_m, n) => `\u0000${order.indexOf(Number(n)) + 1}\u0000`);
      out.push({ re: new RegExp(`^${src}$`), to, literal: k.replace(/\{\d+\}/g, '').length });
    }
    // 固定文字越多的模板越具体，先匹配
    out.sort((a, b) => b.literal - a.literal);
    return out;
  }

  function tr(text: string, depth: number): string {
    if (!text) return text;
    const hit = exact.get(text);
    if (hit !== undefined) return hit;
    if (depth >= MAX_DEPTH || !IDEOGRAPH.test(text)) return text;
    templates ??= compile();
    for (const t of templates) {
      const m = t.re.exec(text);
      if (!m) continue;
      return t.to.replace(/\u0000(\d+)\u0000/g, (_s, i) => {
        const cap = m[Number(i)] ?? '';
        return IDEOGRAPH.test(cap) ? tr(cap, depth + 1) : cap.replace(/、/g, ', ').replace(/；/g, '; ');
      });
    }
    return text;
  }

  return (text, lang) => (lang === 'en' && typeof text === 'string' ? tr(text, 0) : text);
}
