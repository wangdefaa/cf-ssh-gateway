// 管理网页的静态检查：语法、CSP 兼容、防 XSS 写法、不引用外部资源、界面文字都有英文。用法：node test/ui-lint.mjs
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { HAN, isTArg, namedPlaceholders, scanStrings, skippedLines } from './lib/strings.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PUB = path.join(ROOT, 'public');
const problems = [];
const bad = (file, msg) => problems.push(`${path.relative(ROOT, file)}: ${msg}`);

function walk(dir) {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (p === path.join(PUB, 'vendor')) continue;
      out.push(...walk(p));
    } else out.push(p);
  }
  return out;
}

/** 去掉注释和字符串内容，避免误报（粗略实现，足够用于检查） */
function stripJs(src) {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/(^|[^:\\])\/\/.*$/gm, '$1');
}

const PREF_FILES = new Set(['app/prefs.js', 'app/theme-boot.js']);
const PREF_KEYS = new Set(['cfssh.theme', 'cfssh.sidebar', 'cfssh.lang']);
const LOCALES = path.join(PUB, 'app', 'locales');
const tKeys = new Map(); // t() 的中文原文 -> 第一次出现的位置

const files = walk(PUB);
const index = path.join(PUB, 'index.html');
if (!fs.existsSync(index)) bad(index, '缺少 index.html');

for (const f of files) {
  const rel = path.relative(PUB, f);
  const text = fs.readFileSync(f, 'utf8');
  const ext = path.extname(f);

  if (ext === '.html') {
    // 内联脚本、内联事件、javascript: 链接都会被 CSP 拦截，也是 XSS 入口
    for (const m of text.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
      if (m[2].trim()) bad(f, '不允许内联 <script> 内容');
      if (!/\bsrc\s*=/.test(m[1])) bad(f, '<script> 必须用 src 引用文件');
    }
    if (/\son[a-z]+\s*=/i.test(text)) bad(f, '不允许 onxxx= 内联事件属性');
    if (/javascript:/i.test(text)) bad(f, '不允许 javascript: 链接');
    for (const m of text.matchAll(/\b(?:src|href)\s*=\s*["']([^"']+)["']/gi)) {
      if (/^(https?:)?\/\//i.test(m[1])) bad(f, `不允许引用外部资源: ${m[1]}`);
    }
    if (/<base\b/i.test(text)) bad(f, '不允许 <base>');
  }

  if (ext === '.js' || ext === '.mjs') {
    const r = spawnSync(process.execPath, ['--check', f], { encoding: 'utf8' });
    if (r.status !== 0) bad(f, `语法错误:\n${r.stderr}`);
    const code = stripJs(text);
    const rules = [
      [/\.innerHTML\b/, '禁止 innerHTML（用 textContent 或 DOM 构造）'],
      [/\.outerHTML\b/, '禁止 outerHTML'],
      [/insertAdjacentHTML/, '禁止 insertAdjacentHTML'],
      [/document\.write/, '禁止 document.write'],
      [/\beval\s*\(/, '禁止 eval'],
      [/new\s+Function\s*\(/, '禁止 new Function'],
      [/set(?:Timeout|Interval)\s*\(\s*['"`]/, '禁止 setTimeout/setInterval 传字符串'],
      [/document\.cookie/, '禁止读写 cookie'],
      [/createContextualFragment|DOMParser/, '禁止把字符串解析成 HTML'],
      [/fetch\s*\(\s*['"`](?:https?:)?\/\//, 'fetch 只能请求同源相对路径'],
      [/new\s+WebSocket\s*\(\s*['"`]wss?:/, 'WebSocket 地址必须基于 location 拼接'],
      [/\bimport\s*\(\s*['"`](?:https?:)?\/\//, '禁止动态导入外部模块'],
      [/^\s*import\b[^'"]*['"](?:https?:)?\/\//m, '禁止导入外部模块'],
      [/\.setAttribute\s*\(\s*['"]on/i, '禁止用 setAttribute 设置事件属性'],
      [/\.(?:src|href)\s*=\s*['"`](?:https?:)?\/\//, '禁止设置外部 src/href'],
    ];
    for (const [re, msg] of rules) if (re.test(code)) bad(f, msg);
    // localStorage 只允许偏好文件存主题和侧栏状态；管理 token 只能放 sessionStorage
    if (/\blocalStorage\b/.test(code)) {
      if (!PREF_FILES.has(rel)) bad(f, '禁止 localStorage（管理 token 只能放 sessionStorage）');
      else {
        const uses = code.match(/\blocalStorage\b[^;\n]*/g) || [];
        for (const u of uses) {
          const m = u.match(/^localStorage\.(?:getItem|setItem|removeItem)\(\s*(['"])([^'"]+)\1/);
          if (!m || !PREF_KEYS.has(m[2])) bad(f, `localStorage 只能读写 ${[...PREF_KEYS].join('、')}：${u.slice(0, 80)}`);
        }
      }
    }
    if (/console\.(?:log|debug|info)\s*\([^)]*token/i.test(code)) bad(f, '不要把 token 打到控制台');
    // 界面文字：中文必须直接写成 t() 的第一个参数，模板字符串不能带 ${}（用 t('… {n} …', { n }) 传参）
    if (!f.startsWith(LOCALES + path.sep)) {
      const skip = skippedLines(text);
      for (const tok of scanStrings(text)) {
        if (!HAN.test(tok.value) || skip.has(tok.line)) continue;
        if (!isTArg(text, tok)) bad(f, `第 ${tok.line} 行的中文没有用 t() 包起来: ${JSON.stringify(tok.value.slice(0, 40))}`);
        else if (tok.hasExpr) bad(f, `第 ${tok.line} 行 t() 里的模板字符串不能带 \${}，改成 {name} 参数: ${JSON.stringify(tok.value.slice(0, 40))}`);
        else if (!tKeys.has(tok.value)) tKeys.set(tok.value, `${path.relative(ROOT, f)}:${tok.line}`);
      }
    }
  }

  if (ext === '.css' && /@import\s+url\(\s*['"]?(?:https?:)?\/\//i.test(text)) bad(f, 'CSS 不允许导入外部资源');
  if (ext === '.css' && /url\(\s*['"]?(?:https?:)?\/\//i.test(text)) bad(f, 'CSS 不允许引用外部 url()');
  if (fs.statSync(f).size > 400 * 1024) bad(f, `文件过大（${fs.statSync(f).size} 字节）`);
  if (rel === '_headers' && !/Content-Security-Policy:.*script-src 'self'/.test(text)) bad(f, 'CSP 被改动');
}

if (fs.existsSync(index)) {
  const html = fs.readFileSync(index, 'utf8');
  if (!/<script[^>]+type=["']module["'][^>]+src=["']\/app\/main\.js["']|<script[^>]+src=["']\/app\/main\.js["'][^>]+type=["']module["']/.test(html)) {
    bad(index, '必须用 <script type="module" src="/app/main.js"> 加载入口');
  }
}
if (!fs.existsSync(path.join(PUB, 'app', 'main.js'))) problems.push('public/app/main.js 不存在');

// 英文对照表：每个 t() 都有英文，英文里没有中文，参数名一致，没有用不到的条目
const enFile = path.join(LOCALES, 'en.js');
if (!fs.existsSync(enFile)) bad(enFile, '缺少英文对照表');
else {
  const en = (await import(pathToFileURL(enFile).href)).default;
  for (const [k, where] of tKeys) if (!(k in en)) bad(enFile, `缺英文: ${JSON.stringify(k)}（${where}）`);
  for (const [k, v] of Object.entries(en)) {
    const forms = typeof v === 'string' ? [v] : v && typeof v === 'object' && typeof v.one === 'string' && typeof v.other === 'string' ? [v.one, v.other] : null;
    if (!forms) {
      bad(enFile, `${JSON.stringify(k)} 的值要么是字符串，要么是 { one, other }`);
      continue;
    }
    if (!tKeys.has(k)) bad(enFile, `用不到的条目: ${JSON.stringify(k)}`);
    for (const s of forms) {
      if (HAN.test(s)) bad(enFile, `英文里有中文: ${JSON.stringify(k)}`);
      const extra = namedPlaceholders(s).filter((p) => !namedPlaceholders(k).includes(p));
      if (extra.length) bad(enFile, `英文多了原文没有的参数 ${extra.join(' ')}: ${JSON.stringify(k)}`);
    }
    const missing = namedPlaceholders(k).filter((p) => !forms.some((s) => s.includes(p)));
    if (missing.length && typeof v === 'string') bad(enFile, `英文漏了参数 ${missing.join(' ')}: ${JSON.stringify(k)}`);
    if (typeof v === 'object' && !namedPlaceholders(k).includes('{n}') && !/\{n\}/.test(v.other)) bad(enFile, `单复数条目要用参数 n: ${JSON.stringify(k)}`);
  }
}

if (problems.length) {
  console.log(`ui-lint 未通过（${problems.length} 项）:`);
  for (const p of problems) console.log('  - ' + p);
  process.exit(1);
}
console.log(`ui-lint 通过（检查了 ${files.length} 个文件）`);
