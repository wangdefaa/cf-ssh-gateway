// 服务端多语言：翻译规则的单元测试，以及「代码里每条中文都有英文」的完整性检查。
// 用法：node test/unit-i18n.mjs（Node 22.18+ / 23.6+ 直接加载 .ts）
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeLocalizer, placeholders } from '../src/i18n-core.ts';
import en from '../src/locales/en.ts';
import { HAN, scanStrings, skippedLines } from './lib/strings.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
let pass = 0;
const fails = [];
function t(name, fn) {
  try {
    fn();
    pass++;
    console.log(`  ✓ ${name}`);
  } catch (e) {
    fails.push(name);
    console.log(`  ✗ ${name}\n    ${String(e.message).split('\n').join('\n    ')}`);
  }
}

// ---------- 翻译规则 ----------
const L = makeLocalizer({
  请求体过大: 'Request body too large',
  '连接不存在: {0}': 'Connection not found: {0}',
  '机器 {0} 的凭据解不开（{1}）': 'Cannot decrypt the credentials of machine {0} ({1})',
  '跳板 {0}：{1}': 'Jump host {0}: {1}',
  主机公钥未登记: 'Host key not registered',
  '把 {0} 移到 {1}': 'Moved to {1} from {0}',
  'error {0}: {1}': 'error {0}: {1}',
});

t('中文模式原样返回', () => assert.equal(L('请求体过大', 'zh'), '请求体过大'));
t('整句精确匹配', () => assert.equal(L('请求体过大', 'en'), 'Request body too large'));
t('模板匹配并保留参数', () => assert.equal(L('连接不存在: web-1', 'en'), 'Connection not found: web-1'));
t('参数里套着的中文递归翻译', () => assert.equal(L('跳板 j1：主机公钥未登记', 'en'), 'Jump host j1: Host key not registered'));
t('英文里可以调换参数顺序', () => assert.equal(L('把 a 移到 b', 'en'), 'Moved to b from a'));
t('不含中文的结构模板也能递归', () => assert.equal(L('error 412: 主机公钥未登记', 'en'), 'error 412: Host key not registered'));
t('认不出的原样返回', () => assert.equal(L('完全没见过的报错', 'en'), '完全没见过的报错'));
t('参数里的用户内容不翻译', () => assert.equal(L('连接不存在: 主机公钥未登记x', 'en'), 'Connection not found: 主机公钥未登记x'));
t('多个参数', () => assert.equal(L('机器 m 的凭据解不开（MASTER_KEY 变了）', 'en'), 'Cannot decrypt the credentials of machine m (MASTER_KEY 变了)'));
t('非字符串原样返回', () => assert.equal(L(undefined, 'en'), undefined));
t('参数里用顿号连起来的列表换成英文逗号', () => assert.equal(L('连接不存在: web-1、web-2、db', 'en'), 'Connection not found: web-1, web-2, db'));
t('多层嵌套也能翻完', () => assert.equal(L('error 502: 跳板 j1：跳板 j2：主机公钥未登记', 'en'), 'error 502: Jump host j1: Jump host j2: Host key not registered'));

// ---------- 完整性 ----------
// MCP 的工具说明和返回给 AI 看，按约定保持中文
const EXCLUDE = new Set(['src/mcp.ts', 'src/i18n-core.ts', 'src/i18n.ts']);
function walk(dir) {
  const out = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) {
      if (path.relative(ROOT, p) === path.join('src', 'locales')) continue;
      out.push(...walk(p));
    } else if (/\.ts$/.test(e.name) && !e.name.endsWith('.d.ts')) out.push(p);
  }
  return out;
}

const used = new Map(); // 键 -> 出现位置
for (const f of walk(path.join(ROOT, 'src'))) {
  const rel = path.relative(ROOT, f);
  if (EXCLUDE.has(rel)) continue;
  const src = fs.readFileSync(f, 'utf8');
  const skip = skippedLines(src);
  for (const tok of scanStrings(src)) {
    if (!HAN.test(tok.value) || skip.has(tok.line)) continue;
    if (!used.has(tok.value)) used.set(tok.value, []);
    used.get(tok.value).push(`${rel}:${tok.line}`);
  }
}

t('代码里的每条中文都有英文', () => {
  const missing = [...used].filter(([k]) => !(k in en));
  assert.equal(missing.length, 0, `缺 ${missing.length} 条：\n${missing.map(([k, w]) => `${JSON.stringify(k)}  (${w[0]})`).join('\n')}`);
});

t('英文里没有中文', () => {
  const bad = Object.entries(en).filter(([, v]) => typeof v !== 'string' || HAN.test(v));
  assert.equal(bad.length, 0, bad.map(([k, v]) => `${JSON.stringify(k)} => ${JSON.stringify(v)}`).join('\n'));
});

t('占位符和原文一致', () => {
  const bad = Object.entries(en).filter(([k, v]) => placeholders(k).join() !== placeholders(v).join());
  assert.equal(bad.length, 0, bad.map(([k, v]) => `${JSON.stringify(k)} => ${JSON.stringify(v)}`).join('\n'));
});

t('原文里没有紧挨着的占位符（分不清边界）', () => {
  const bad = Object.keys(en).filter((k) => /\}\{/.test(k));
  assert.equal(bad.length, 0, bad.map((k) => JSON.stringify(k)).join('\n'));
});

t('没有用不到的中文键', () => {
  const stale = Object.keys(en).filter((k) => HAN.test(k) && !used.has(k));
  assert.equal(stale.length, 0, stale.map((k) => JSON.stringify(k)).join('\n'));
});

t('结构模板（不含中文的键）必须带占位符', () => {
  const bad = Object.keys(en).filter((k) => !HAN.test(k) && !/\{\d+\}/.test(k));
  assert.equal(bad.length, 0, bad.map((k) => JSON.stringify(k)).join('\n'));
});

console.log(`\n通过 ${pass}，失败 ${fails.length}${fails.length ? '：' + fails.join('；') : ''}`);
process.exit(fails.length ? 1 : 0);
