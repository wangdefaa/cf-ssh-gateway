// 任务回放拼终端流的纯逻辑（public/app/run-script.js）：各步出现的时刻、文字的清理、拼成播放器认的块。不需要启动网关。
// 用法：node test/unit-run-replay.mjs
import assert from 'node:assert/strict';
import { castChunk, runSchedule, termLine, termOutput } from '../public/app/run-script.js';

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

const T0 = Date.UTC(2026, 11, 2, 8, 0, 0);

/** 照播放器（replay.js 的 Recording.addChunk）的读法把几块读回来：头、每个事件的绝对时刻（毫秒）和文字 */
function readBack(chunks) {
  let header = null;
  let now = 0;
  const events = [];
  for (const text of chunks) {
    for (const line of text.split('\n')) {
      if (!line.trim()) continue;
      const v = JSON.parse(line);
      if (!Array.isArray(v)) {
        assert.equal(header, null, '头只能有一个');
        assert.equal(events.length, 0, '头在最前面');
        header = v;
        continue;
      }
      const [dt, code, data] = v;
      assert.equal(code, 'o');
      assert.ok(dt >= 0, `间隔不能是负的：${dt}`);
      now += dt * 1000;
      events.push([Math.round(now), data]);
    }
  }
  return { header, events };
}

t('时刻：命令在开始时出现，结果在做完时出现，从任务开始算', () => {
  const plan = runSchedule(T0, [
    { ts: T0 + 1000, duration_ms: 500 },
    { ts: T0 + 5000, duration_ms: 2000 },
  ]);
  assert.deepEqual(plan, [
    { cmdAt: 1000, outAt: 1500 },
    { cmdAt: 5000, outAt: 7000 },
  ]);
});

t('步骤重叠（并发调用）时后一步等前一步的结果出来，时间不往回走', () => {
  const plan = runSchedule(T0, [
    { ts: T0, duration_ms: 10_000 },
    { ts: T0 + 1000, duration_ms: 2000 }, // 实际在第一步做完前就结束了
    { ts: T0 + 2000, duration_ms: 20_000 },
  ]);
  assert.deepEqual(plan, [
    { cmdAt: 0, outAt: 10_000 },
    { cmdAt: 10_000, outAt: 10_000 },
    { cmdAt: 10_000, outAt: 22_000 },
  ]);
});

t('还在进行（没有时长）、时间早于任务、坏数据：结果和命令同时出现，不出 NaN', () => {
  const plan = runSchedule(T0, [
    { ts: T0 - 500, duration_ms: 100 },
    { ts: T0 + 3000, duration_ms: null },
    { ts: 'x', duration_ms: 'y' },
  ]);
  assert.deepEqual(plan, [
    { cmdAt: 0, outAt: 100 },
    { cmdAt: 3000, outAt: 3000 },
    { cmdAt: 3000, outAt: 3000 },
  ]);
  assert.deepEqual(runSchedule(T0, []), []);
});

t('自己拼的文字：换行写成回车换行，转义序列和其他控制字符去掉（含 8 位的 CSI），制表符留着', () => {
  assert.equal(termLine('ls -la\n\tcat a'), 'ls -la\r\n\tcat a');
  assert.equal(termLine('a\r\nb\rc'), 'a\r\nb\r\nc');
  assert.equal(termLine('echo \x1b[2J\x1b]0;title\x07hi\x9b2J'), 'echo [2J]0;titlehi2J');
  assert.equal(termLine('\x00\x08\x7f'), '');
  assert.equal(termLine(null), '');
  assert.equal(termLine('中文 ***'), '中文 ***');
});

t('命令的输出：单独的换行补成回车换行，已有的回车换行和颜色不动', () => {
  assert.equal(termOutput('a\nb\r\nc\n'), 'a\r\nb\r\nc\r\n');
  assert.equal(termOutput('\x1b[32mok\x1b[0m\n'), '\x1b[32mok\x1b[0m\r\n');
  assert.equal(termOutput('50%\r100%\n'), '50%\r100%\r\n');
  assert.equal(termOutput(undefined), '');
});

t('拼块：第 0 块带头，间隔按秒写；空文字也写上，几块读回来时刻和原来一样', () => {
  const header = { version: 3, term: { cols: 120, rows: 32 }, timestamp: T0 / 1000 };
  const c0 = castChunk(
    [
      [1000, '$ ls\r\n'],
      [1500, ''],
    ],
    0,
    header,
  );
  const c1 = castChunk(
    [
      [5000, '$ pwd\r\n'],
      [7000, '/root\r\n'],
      [9000, 'end'],
    ],
    1500,
  );
  assert.equal(c0.split('\n')[0], JSON.stringify(header));
  assert.equal(c1.split('\n').length, 3, '后面的块没有头');
  const { header: h, events } = readBack([c0, c1]);
  assert.deepEqual(h, header);
  assert.deepEqual(events, [
    [1000, '$ ls\r\n'],
    [1500, ''],
    [5000, '$ pwd\r\n'],
    [7000, '/root\r\n'],
    [9000, 'end'],
  ]);
});

t('拼块：时刻比前一个早（或不是数字）时按前一个算，间隔不会是负的', () => {
  const { events } = readBack([
    castChunk(
      [
        [3000, 'a'],
        [2000, 'b'],
        ['x', 'c'],
        [4000, 'd'],
      ],
      0,
    ),
  ]);
  assert.deepEqual(events, [
    [3000, 'a'],
    [3000, 'b'],
    [3000, 'c'],
    [4000, 'd'],
  ]);
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
