// 后台命令的输出缓冲（src/jobbuf.ts）：开头留给输出留存，最近一段按偏移取。不需要启动网关。
// 用法：node test/unit-jobbuf.mjs
import assert from 'node:assert/strict';
import { JobStream, JOB_ID_RE } from '../src/jobbuf.ts';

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

const enc = new TextEncoder();
const b = (s) => enc.encode(s);

t('按偏移接着取；没有新输出时原样返回偏移', () => {
  const s = new JobStream(1024);
  s.push(b('line1\n'));
  let r = s.read(0, 100, false);
  assert.deepEqual(r, { text: 'line1\n', next: 6, skipped: 0, total: 6 });
  s.push(b('line2\n'));
  r = s.read(r.next, 100, false);
  assert.deepEqual(r, { text: 'line2\n', next: 12, skipped: 0, total: 12 });
  assert.deepEqual(s.read(12, 100, false), { text: '', next: 12, skipped: 0, total: 12 });
  // 偏移超过末尾、负数、不是整数：按末尾、0 算
  assert.equal(s.read(99, 100, false).next, 12);
  assert.equal(s.read(-5, 100, false).text, 'line1\nline2\n');
});

t('一次最多取 max 字节，剩下的下次取', () => {
  const s = new JobStream(1024);
  s.push(b('abcdefghij'));
  const r = s.read(0, 4, false);
  assert.deepEqual(r, { text: 'abcd', next: 4, skipped: 0, total: 10 });
  assert.equal(s.read(r.next, 100, true).text, 'efghij');
});

t('不把一个字符切成两半：没结束时半个字符先不给，结束了照样解码', () => {
  const s = new JobStream(1024);
  const zh = b('中文'); // 6 字节
  s.push(zh.subarray(0, 4)); // 「中」加「文」的前 1 字节
  let r = s.read(0, 100, false);
  assert.deepEqual(r, { text: '中', next: 3, skipped: 0, total: 4 });
  s.push(zh.subarray(4));
  r = s.read(r.next, 100, false);
  assert.deepEqual(r, { text: '文', next: 6, skipped: 0, total: 6 });
  // max 正好切在字符中间
  assert.deepEqual(s.read(0, 4, true), { text: '中', next: 3, skipped: 0, total: 6 });
  // 命令结束了还缺字节：照样给出（替换字符），偏移走到末尾
  const t2 = new JobStream(1024);
  t2.push(zh.subarray(0, 2));
  assert.deepEqual(t2.read(0, 100, true), { text: '�', next: 2, skipped: 0, total: 2 });
});

t('最近一段超过上限时丢掉最早的块，取的时候报跳过了多少字节，开头的半个字符也跳过', () => {
  const s = new JobStream(4, () => {}, 8);
  s.push(b('aaaa')); // 0-4
  s.push(b('bbbb')); // 4-8
  s.push(b('cccc')); // 8-12：丢掉 aaaa
  let r = s.read(0, 100, false);
  assert.deepEqual(r, { text: 'bbbbcccc', next: 12, skipped: 4, total: 12 });
  // 丢块后开头落在一个字符中间
  const u = new JobStream(0, () => {}, 4);
  u.push(b('x中')); // 4 字节：x + 3 字节
  u.push(b('文yz')); // 5 字节
  u.push(b('!')); // 丢掉第一块，开头是「文」
  r = u.read(0, 100, true);
  assert.deepEqual(r, { text: '文yz!', next: 10, skipped: 4, total: 10 });
  // 单独一块就超过两倍上限：只留结尾
  const v = new JobStream(0, () => {}, 4);
  v.push(b('0123456789'));
  assert.deepEqual(v.read(0, 100, true), { text: '6789', next: 10, skipped: 6, total: 10 });
});

t('开头留给输出留存：超过 headMax 截断并标 truncated；最近一段不受影响', () => {
  const s = new JobStream(5);
  s.push(b('hello'));
  assert.equal(s.truncated, false);
  s.push(b(' world'));
  assert.equal(s.text(), 'hello');
  assert.equal(s.truncated, true);
  assert.equal(s.read(0, 100, true).text, 'hello world');
});

t('传进来的 Buffer 之后被改写也不影响已经收下的内容；每次收到都通知', () => {
  let n = 0;
  const s = new JobStream(100, () => n++);
  const buf = Buffer.from('abc');
  s.push(buf);
  buf.write('xyz');
  s.push(new Uint8Array(0));
  assert.equal(s.text(), 'abc');
  assert.equal(s.read(0, 100, true).text, 'abc');
  assert.equal(n, 1, '空的不通知');
});

t('readable：只剩半个字符时取不到，补齐了才取得到；偏移到头、越界都取不到', () => {
  const s = new JobStream(100);
  const bytes = Buffer.from('ab中');
  assert.equal(s.readable(0), false, '还没有输出');
  s.push(bytes.subarray(0, 3));
  assert.equal(s.readable(0), true);
  assert.equal(s.read(0, 100, false).next, 2, '半个字符先不给');
  assert.equal(s.readable(2), false, '只剩半个字符');
  s.push(bytes.subarray(3));
  assert.equal(s.readable(2), true);
  assert.equal(s.read(2, 100, false).text, '中');
  assert.equal(s.readable(bytes.length), false);
  assert.equal(s.readable(999), false);
});

t('release：开头那段不再占着，最近一段照样能取', () => {
  const s = new JobStream(100);
  s.push(Buffer.from('hello'));
  assert.equal(s.text(), 'hello');
  s.release();
  assert.equal(s.text(), '');
  assert.equal(s.read(0, 100, true).text, 'hello');
  assert.equal(s.total, 5);
});

t('id 格式：24 位小写十六进制', () => {
  assert.ok(JOB_ID_RE.test('0123456789abcdef01234567'));
  for (const bad of ['', '0123456789ABCDEF01234567', '0123456789abcdef0123456', '0123456789abcdef012345678', '../x']) {
    assert.ok(!JOB_ID_RE.test(bad), bad);
  }
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
