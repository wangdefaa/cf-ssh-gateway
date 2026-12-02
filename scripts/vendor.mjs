// 把网页终端用到的 xterm.js 从 node_modules 复制到 public/vendor（wrangler dev / deploy 前自动执行）
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const OUT = path.join(ROOT, 'public', 'vendor');
const FILES = [
  ['@xterm/xterm/lib/xterm.mjs', 'xterm.mjs'],
  ['@xterm/xterm/css/xterm.css', 'xterm.css'],
  ['@xterm/addon-fit/lib/addon-fit.mjs', 'addon-fit.mjs'],
];

fs.mkdirSync(OUT, { recursive: true });
for (const [from, to] of FILES) {
  const src = path.join(ROOT, 'node_modules', from);
  if (!fs.existsSync(src)) {
    console.error(`缺少 ${from}，请先执行 npm install`);
    process.exit(1);
  }
  // 去掉 sourceMappingURL，避免浏览器去请求不存在的 .map
  const text = fs.readFileSync(src, 'utf8').replace(/\n\/\/# sourceMappingURL=\S+\s*$/, '\n');
  fs.writeFileSync(path.join(OUT, to), text);
}
