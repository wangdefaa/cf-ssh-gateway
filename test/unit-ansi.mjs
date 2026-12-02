// 命令输出里转义序列的处理（public/app/ansi.js）：颜色拆成文字段，别的序列和控制字符去掉。不需要启动网关。
// 用法：node test/unit-ansi.mjs
import assert from 'node:assert/strict';
import { ansiSegments, stripAnsi } from '../public/app/ansi.js';

let passed = 0;
const failures = [];
function t(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (e) {
    failures.push(name);
    console.log(`  ✗ ${name}\n    ${String(e.stack || e).split('\n').slice(0, 6).join('\n    ')}`);
  }
}

const E = '\x1b';
const seg = (text, over = {}) => ({ text, fg: null, bold: false, dim: false, italic: false, underline: false, ...over });

t('没有转义序列：原样一段；空的没有段', () => {
  assert.deepEqual(ansiSegments('hello\nworld\t1\r\n'), [seg('hello\nworld\t1\r\n')]);
  assert.deepEqual(ansiSegments(''), []);
  assert.deepEqual(ansiSegments(null), []);
});

t('前景色：30-37、90-97，39 和 0 复位；相邻同样式的合在一起', () => {
  assert.deepEqual(ansiSegments(`${E}[32mOK${E}[0m nginx\n${E}[33mWARN${E}[39m busy`), [
    seg('OK', { fg: 2 }),
    seg(' nginx\n'),
    seg('WARN', { fg: 3 }),
    seg(' busy'),
  ]);
  assert.deepEqual(ansiSegments(`${E}[91ma${E}[91mb${E}[m c`), [seg('ab', { fg: 9 }), seg(' c')]);
});

t('粗体、变淡、斜体、下划线，22/23/24 分别取消；一个序列里多个参数', () => {
  assert.deepEqual(ansiSegments(`${E}[1;31merr${E}[22m x${E}[2;3;4my${E}[23;24mz${E}[0m`), [
    seg('err', { fg: 1, bold: true }),
    seg(' x', { fg: 1 }),
    seg('y', { fg: 1, dim: true, italic: true, underline: true }),
    seg('z', { fg: 1, dim: true }),
  ]);
});

t('256 色只认前 16 个，真彩色和背景色不认，参数照样跳过，不把后面的数当样式', () => {
  assert.deepEqual(ansiSegments(`${E}[38;5;2ma${E}[38;5;200mb${E}[38;2;1;2;3mc${E}[48;5;1;1md`), [
    seg('a', { fg: 2 }),
    seg('bc'),
    seg('d', { bold: true }),
  ]);
});

t('别的 CSI（清屏、光标、清行）、OSC 标题、字符集切换都去掉，文字留着', () => {
  const s = `${E}[2J${E}[H${E}]0;title${E}\\${E}]2;t2\x07${E}(Bhi${E}[K${E}[?25l there`;
  assert.deepEqual(ansiSegments(s), [seg('hi there')]);
});

t('8 位 CSI、其他控制字符去掉；回车、换行、制表符留着', () => {
  assert.deepEqual(ansiSegments(`a\x9b31mb\x07c\x08d\x00e\x7f\x85f\r\n`), [seg('a'), seg('bcdef\r\n', { fg: 1 })]);
});

t('坏序列：没结尾的 ESC、参数超长、SGR 参数里有怪字符，都不会吞掉后面的正文', () => {
  assert.deepEqual(ansiSegments(`x${E}`), [seg('x')]);
  assert.deepEqual(ansiSegments(`${E}[31`), [seg('[31')]);
  const long = `${E}[${'1;'.repeat(60)}mtext`;
  assert.equal(stripAnsi(long), `[${'1;'.repeat(60)}mtext`);
  assert.deepEqual(ansiSegments(`${E}[3<1mz`), [seg('z')]);
  // 没结束的 OSC 一直丢到末尾（不会把它当正文显示出来）
  assert.equal(stripAnsi(`a${E}]0;never ends`), 'a');
});

t('stripAnsi：只剩文字', () => {
  assert.equal(stripAnsi(`${E}[32mPASS${E}[0m disk\n${E}[1;33mWARN${E}[0m swap\n`), 'PASS disk\nWARN swap\n');
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
