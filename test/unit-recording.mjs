// 终端录像纯逻辑的单元测试，不需要启动网关。
// 用法：node test/unit-recording.mjs（Node 22.18+ / 23.6+ 直接加载 .ts）
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import {
  RECORDING_CHUNK_MAX_BYTES,
  RECORDING_CHUNK_MS,
  RECORDING_CHUNK_PACKED,
  RECORDING_MAX_BYTES,
  RECORDING_MAX_CHUNKS,
  RECORDING_RATIO_INITIAL,
  RECORDING_SEAL_OVERHEAD,
  RECORDING_STORE_TIMEOUT,
  Recorder,
  deriveRecordingKey,
  hasStoredRecording,
  isRecordingMark,
  openRecordingChunk,
  parseRecordingKey,
  pruneRecordings,
  recordingHeader,
  recordingKey,
  recordingPrefix,
  sealRecordingChunk,
} from '../src/recording.ts';
import { deriveExecOutputKey, execOutputKey, openExecOutput, sealExecOutput } from '../src/execout.ts';
import { signRecordingTicket, signTicket, verifyRecordingTicket, verifyTicket } from '../src/crypto.ts';

let passed = 0;
const failures = [];
async function t(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (e) {
    failures.push(name);
    console.log(`  ✗ ${name}\n    ${String(e.stack || e).split('\n').slice(0, 6).join('\n    ')}`);
  }
}

const DAY = 86_400_000;
const TS = Date.UTC(2026, 11, 1, 3, 4, 5, 678); // 2026-12-01T03:04:05.678Z
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** 等异步的写入走到某一步（机器忙的时候 gzip 可能慢一点，不写死时间） */
const until = async (fn, what, ms = 5000) => {
  const t0 = Date.now();
  while (!fn()) {
    if (Date.now() - t0 > ms) throw new Error(`等待${what}超时`);
    await sleep(2);
  }
};
const utf8 = (s) => Buffer.from(s, 'utf8');
/** 压不动的文本：随机字节的 base64 */
const noise = (bytes) => crypto.randomBytes(bytes).toString('base64');

console.log('对象 key');
await t('格式：rec/<UTC 日期>/<13 位 ts>-<12 位 id>/<6 位 seq>.bin', () => {
  assert.equal(recordingPrefix(TS, 42), `rec/2026/12/01/${TS}-000000000042/`);
  assert.equal(recordingKey(TS, 42, 0), `rec/2026/12/01/${TS}-000000000042/000000.bin`);
  assert.equal(recordingKey(TS, 42, 7), `rec/2026/12/01/${TS}-000000000042/000007.bin`);
  assert.equal(recordingKey(0, 1, 999_999), 'rec/1970/01/01/0000000000000-000000000001/999999.bin');
  // 日期按 UTC 算，跨日边界不看本地时区
  assert.match(recordingKey(Date.UTC(2026, 0, 1, 0, 0, 0, 0) - 1, 7, 0), /^rec\/2025\/12\/31\//);
  assert.ok(recordingKey(TS, 42, 3).startsWith(recordingPrefix(TS, 42)));
});
await t('不合法的 ts、id、seq 直接拒绝', () => {
  for (const [ts, id, seq] of [
    [-1, 1, 0],
    [1.5, 1, 0],
    [1e13, 1, 0],
    [NaN, 1, 0],
    [TS, 0, 0],
    [TS, -3, 0],
    [TS, 1e12, 0],
    [TS, 1.2, 0],
    [TS, 1, -1],
    [TS, 1, 1_000_000],
    [TS, 1, 0.5],
    [TS, 1, NaN],
  ]) {
    assert.throws(() => recordingKey(ts, id, seq), `${ts} ${id} ${seq}`);
  }
  assert.throws(() => recordingPrefix(NaN, 1));
  assert.throws(() => recordingPrefix(TS, 0));
});
await t('解析和生成互逆', () => {
  for (const [ts, id, seq] of [
    [TS, 42, 0],
    [0, 1, 0],
    [9_999_999_999_999, 999_999_999_999, 999_999],
    [TS + DAY, 7, 12],
  ]) {
    assert.deepEqual(parseRecordingKey(recordingKey(ts, id, seq)), { ts, id, seq });
  }
});
await t('认不出的 key 返回 null', () => {
  const good = recordingKey(TS, 42, 3);
  assert.ok(parseRecordingKey(good));
  for (const bad of [
    '',
    'rec/',
    recordingPrefix(TS, 42),
    good.replace(/^rec\//, 'exec/'),
    good.replace(/^rec\//, 'audit/'),
    good.replace('.bin', '.cast'),
    good + '.tmp',
    'x' + good,
    good.replace('2026/12/01', '2026/12/02'), // 日期和 ts 对不上
    good.replace('000000000042', '000000000000'), // id 不能是 0
    good.replace('/000003.bin', '/3.bin'),
    good.replace('/000003.bin', '/0000003.bin'),
    good.replace('/000003.bin', '.bin'), // exec 输出的格式
    execOutputKey(TS, 42),
    `rec/2026/12/01/${TS}-42/000000.bin`,
    'rec/2026/12/01/whatever/000000.bin',
  ]) {
    assert.equal(parseRecordingKey(bad), null, bad);
  }
});
await t('字典序就是时间顺序，同一段录像的块挨在一起按序号排', () => {
  const items = [
    [TS + 5, 3, 0],
    [TS, 900, 2],
    [TS, 900, 0],
    [TS - DAY, 5, 1],
    [TS, 8, 0],
    [TS, 900, 10],
    [TS + 400 * DAY, 1, 0],
  ];
  const sorted = items.map((i) => recordingKey(...i)).sort();
  const expected = [...items].sort((a, b) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2]).map((i) => recordingKey(...i));
  assert.deepEqual(sorted, expected);
});
await t('标记的判断', () => {
  for (const m of ['recording', 'saved', 'truncated', 'failed']) assert.equal(isRecordingMark(m), true, m);
  for (const m of [null, undefined, '', 'expired', 'empty', 1]) assert.equal(isRecordingMark(m), false, String(m));
  for (const m of ['recording', 'saved', 'truncated']) assert.equal(hasStoredRecording(m), true, m);
  for (const m of ['failed', 'expired', null, undefined]) assert.equal(hasStoredRecording(m), false, String(m));
});

console.log('\n录制器');
/** 造一个录制器，store / mark / stopped 都记下来；clock.t 是「现在」 */
function setup(opts = {}, hooks = {}) {
  const clock = { t: TS };
  const chunks = [];
  const marks = [];
  const stops = [];
  const logs = [];
  const finished = [];
  let inFlight = 0;
  let maxInFlight = 0;
  const rec = new Recorder(
    // 压缩比的初值给 1：块小的用例里 chunkPacked 就等于压缩前的字节数，好算。和估压缩比有关的用例自己传 ratio
    { cols: 80, rows: 24, startedAt: TS, ratio: 1, ...opts },
    {
      async store(seq, body, rawBytes) {
        inFlight++;
        maxInFlight = Math.max(maxInFlight, inFlight);
        try {
          if (hooks.store) await hooks.store(seq, body, rawBytes);
          chunks.push({ seq, body, rawBytes });
        } finally {
          inFlight--;
        }
      },
      async mark(m) {
        if (hooks.mark) await hooks.mark(m);
        marks.push(m);
      },
      stopped: (reason) => {
        stops.push(reason);
        if (hooks.stopped) hooks.stopped(reason);
      },
      finished: async (n) => {
        finished.push({ chunks: n, marks: [...marks] });
        if (hooks.finished) await hooks.finished(n);
      },
      now: () => clock.t,
      log: (what, err) => logs.push(`${what}: ${err?.message ?? err}`),
    },
  );
  return { rec, clock, chunks, marks, stops, logs, finished, maxInFlight: () => maxInFlight };
}
const linesOf = (chunk) => {
  const raw = zlib.gunzipSync(chunk.body);
  assert.equal(raw.length, chunk.rawBytes, 'rawBytes 是解压后的字节数');
  const text = raw.toString('utf8');
  assert.ok(text.endsWith('\n'), '每行以换行结尾');
  return text.slice(0, -1).split('\n').map((l) => JSON.parse(l));
};
/** 所有块的事件（去掉头） */
const eventsOf = (chunks) => chunks.flatMap((c, i) => (i === 0 ? linesOf(c).slice(1) : linesOf(c)));
const storedBytes = (chunks) => chunks.reduce((n, c) => n + c.body.length + RECORDING_SEAL_OVERHEAD, 0);

await t('头：asciicast v3，窗口大小、终端类型、开始时间（unix 秒）', () => {
  assert.deepEqual(JSON.parse(recordingHeader(120, 40, TS)), {
    version: 3,
    term: { cols: 120, rows: 40, type: 'xterm-256color' },
    timestamp: Math.floor(TS / 1000),
  });
});
await t('一段完整的会话：头在第 0 块第一行，事件是 [间隔秒数, 事件码, 数据]，退出在最后', async () => {
  const s = setup();
  s.clock.t = TS + 250;
  s.rec.output(utf8('$ '));
  s.clock.t = TS + 1250;
  s.rec.output(utf8('ls\r\n'));
  s.clock.t = TS + 1300;
  s.rec.resize(120, 40);
  s.clock.t = TS + 4300;
  s.rec.output(utf8('\x1b[32mok\x1b[0m\r\n'));
  s.clock.t = TS + 4301;
  await s.rec.end('0');
  assert.equal(s.chunks.length, 1);
  assert.equal(s.chunks[0].seq, 0);
  const lines = linesOf(s.chunks[0]);
  assert.deepEqual(lines[0], { version: 3, term: { cols: 80, rows: 24, type: 'xterm-256color' }, timestamp: Math.floor(TS / 1000) });
  assert.deepEqual(lines.slice(1), [
    [0.25, 'o', '$ '],
    [1, 'o', 'ls\r\n'],
    [0.05, 'r', '120x40'],
    [3, 'o', '\x1b[32mok\x1b[0m\r\n'],
    [0.001, 'x', '0'],
  ]);
  assert.deepEqual(s.marks, ['saved'], '只有一块时直接标 saved');
  assert.deepEqual(s.stops, []);
  assert.equal(s.rec.active, false);
});
await t('同一毫秒里的输出并成一个事件，隔了别的事件或换了毫秒就分开', async () => {
  const s = setup();
  s.clock.t = TS + 10;
  s.rec.output(utf8('a'));
  s.rec.output(utf8('b'));
  s.rec.output(utf8('c'));
  s.rec.resize(100, 30);
  s.rec.output(utf8('d'));
  s.clock.t = TS + 11;
  s.rec.output(utf8('e'));
  await s.rec.end('');
  assert.deepEqual(eventsOf(s.chunks), [
    [0.01, 'o', 'abc'],
    [0, 'r', '100x30'],
    [0, 'o', 'd'],
    [0.001, 'o', 'e'],
    [0, 'x', ''],
  ]);
});
await t('间隔保留到毫秒；时钟往回跳算 0', async () => {
  const s = setup();
  s.clock.t = TS + 1234;
  s.rec.output(utf8('a'));
  s.clock.t = TS + 1000;
  s.rec.output(utf8('b'));
  s.clock.t = TS + 1234 + 86_400_123;
  s.rec.output(utf8('c'));
  await s.rec.end('0');
  const ev = eventsOf(s.chunks);
  assert.deepEqual(ev.map((e) => e[0]), [1.234, 0, 86400.123, 0]);
});
await t('多字节字符切在两次输出中间也拼得对；坏字节变成 U+FFFD', async () => {
  const s = setup();
  const han = utf8('你好，世界🙂');
  for (let i = 0; i < han.length; i++) {
    s.clock.t = TS + i + 1;
    s.rec.output(han.subarray(i, i + 1));
  }
  s.clock.t = TS + 1000;
  s.rec.output(Buffer.from([0x61, 0xff, 0x62, 0xc3]));
  s.clock.t = TS + 2000;
  // 结尾留着半个字符：结束时吐出一个 U+FFFD，排在退出事件前面
  await s.rec.end('1');
  const ev = eventsOf(s.chunks);
  assert.equal(ev.filter((e) => e[1] === 'o').map((e) => e[2]).join(''), '你好，世界🙂a�b�');
  assert.ok(ev.every((e) => e[1] !== 'o' || e[2].length > 0), '没有空的输出事件');
  assert.deepEqual(ev.at(-1), [0, 'x', '1']);
  assert.equal(ev.filter((e) => e[1] === 'x').length, 1);
});
await t('窗口大小：和当前一样的不记；第一段输出之前的变化先攒着，跟着输出一起写', async () => {
  const s = setup();
  s.rec.resize(80, 24);
  s.clock.t = TS + 5;
  s.rec.resize(132, 43);
  s.rec.resize(132, 43);
  await sleep(20);
  assert.equal(s.chunks.length, 0, '还没有输出，不写');
  s.clock.t = TS + 9;
  s.rec.output(utf8('x'));
  s.rec.resize(80, 24);
  await s.rec.end('0');
  assert.deepEqual(eventsOf(s.chunks), [
    [0.005, 'r', '132x43'],
    [0.004, 'o', 'x'],
    [0, 'r', '80x24'],
    [0, 'x', '0'],
  ]);
});
await t('退出事件：退出码、信号名、连接断开时的空串', async () => {
  for (const exit of ['0', '130', 'SIGKILL', '']) {
    const s = setup();
    s.rec.output(utf8('x'));
    await s.rec.end(exit);
    assert.deepEqual(eventsOf(s.chunks).at(-1), [0, 'x', exit]);
  }
});
await t('一个字节的输出都没有：什么都不写，不打标记', async () => {
  const empty = setup();
  await empty.rec.end('');
  assert.deepEqual([empty.chunks.length, empty.marks, empty.stops], [0, [], []]);
  const resized = setup();
  resized.rec.resize(100, 30);
  await resized.rec.end('0');
  assert.deepEqual([resized.chunks.length, resized.marks, resized.stops], [0, [], []]);
});
await t('结束之后再来的输出、窗口变化都不记；end 可以重复调', async () => {
  const s = setup();
  s.rec.output(utf8('x'));
  const p = s.rec.end('0');
  s.rec.output(utf8('late'));
  s.rec.resize(1, 1);
  await p;
  await s.rec.end('9');
  assert.deepEqual(eventsOf(s.chunks), [
    [0, 'o', 'x'],
    [0, 'x', '0'],
  ]);
  assert.deepEqual(s.marks, ['saved']);
});
await t('攒够一块就写；第一块写成功就标 recording，结束时改成 saved；间隔跨块接着算', async () => {
  const s = setup({ chunkPacked: 1000, chunkMs: 60_000 });
  const piece = 'x'.repeat(400);
  for (let i = 0; i < 6; i++) {
    s.clock.t = TS + (i + 1) * 100;
    s.rec.output(utf8(piece));
    await sleep(5);
  }
  await until(() => s.chunks.length >= 1 && s.marks.length >= 1, '第一块写完');
  assert.deepEqual(s.marks, ['recording'], '还没结束就已经写了块、标上了');
  s.clock.t = TS + 1000;
  await s.rec.end('0');
  assert.ok(s.chunks.length >= 2);
  assert.deepEqual(s.chunks.map((c) => c.seq), s.chunks.map((_, i) => i), '序号从 0 连续');
  assert.deepEqual(s.marks, ['recording', 'saved']);
  // 只有第 0 块带头
  assert.equal(linesOf(s.chunks[0])[0].version, 3);
  for (const c of s.chunks.slice(1)) assert.ok(Array.isArray(linesOf(c)[0]));
  const ev = eventsOf(s.chunks);
  assert.equal(ev.filter((e) => e[1] === 'o').length, 6);
  assert.deepEqual(ev.map((e) => e[0]), [0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.4], '每个事件相对上一个事件，不管在不在同一块');
  assert.equal(s.maxInFlight(), 1);
});
await t('攒够 chunkMs 也打一块，哪怕只有一点输出', async () => {
  const s = setup({ chunkMs: 200 });
  s.rec.output(utf8('prompt$ '));
  await sleep(20);
  assert.equal(s.chunks.length, 0, '时间没到，先攒着');
  await until(() => s.chunks.length === 1 && s.marks.length === 1, '到时间打出第一块');
  assert.deepEqual(s.marks, ['recording']);
  // 之后没有新输出就不再写空块
  await sleep(450);
  assert.equal(s.chunks.length, 1);
  s.rec.output(utf8('more'));
  await until(() => s.chunks.length === 2, '第二块');
  await s.rec.end('0');
  assert.equal(s.chunks.length, 3, '最后一块只有退出事件');
  assert.deepEqual(linesOf(s.chunks[2]), [[0, 'x', '0']]);
  assert.deepEqual(s.marks, ['recording', 'saved']);
});
await t('一次只有一块在写：写得慢时输出照常攒着，不阻塞，回头一块写掉（不超过 chunkMaxBytes）', async () => {
  let release;
  const gate = new Promise((r) => (release = r));
  const s = setup({ chunkPacked: 500, chunkMaxBytes: 4000, chunkMs: 60_000 }, { store: (seq) => (seq === 0 ? gate : undefined) });
  const t0 = Date.now();
  for (let i = 0; i < 40; i++) {
    s.clock.t = TS + i + 1;
    s.rec.output(utf8(`line ${String(i).padStart(3, '0')} ${'y'.repeat(290)}\r\n`));
  }
  assert.ok(Date.now() - t0 < 200, 'output() 不等写入');
  await sleep(20);
  assert.equal(s.chunks.length, 0, '第 0 块还卡着');
  release();
  await s.rec.end('0');
  assert.equal(s.maxInFlight(), 1);
  assert.deepEqual(s.chunks.map((c) => c.seq), s.chunks.map((_, i) => i));
  assert.ok(s.chunks.length >= 4 && s.chunks.length < 40, `攒着的合成了大块：${s.chunks.length} 块`);
  for (const c of s.chunks.slice(1)) assert.ok(c.rawBytes <= 4000 + 400, `一块 ${c.rawBytes} 字节`);
  const text = eventsOf(s.chunks).filter((e) => e[1] === 'o').map((e) => e[2]).join('');
  assert.equal(text.split('\r\n').length - 1, 40, '一行都没丢');
  assert.ok(text.startsWith('line 000 ') && text.includes('line 039 '));
});
await t('压缩后累计超过上限：最后一块以 m truncated 结尾，之后不再录，存下的不超过上限', async () => {
  const cap = 24 * 1024;
  const s = setup({ maxBytes: cap, chunkPacked: 3000, chunkMaxBytes: 8192, chunkMs: 60_000 });
  let sent = 0;
  for (let i = 0; i < 200 && s.rec.active; i++) {
    s.clock.t = TS + i + 1;
    s.rec.output(utf8(noise(600) + '\r\n'));
    sent++;
    if (i % 4 === 3) await sleep(1);
  }
  await until(() => !s.rec.active && s.marks.length === 2, '超上限停下');
  assert.deepEqual(s.stops, ['truncated'], '中途停下只通知一次');
  assert.deepEqual(s.marks, ['recording', 'truncated'], '停下时就把标记改掉，不等终端结束');
  const before = s.chunks.length;
  s.rec.output(utf8('after the cap\r\n'));
  s.rec.resize(200, 50);
  await s.rec.end('0');
  assert.equal(s.chunks.length, before, '停了以后不再写');
  assert.deepEqual(s.marks, ['recording', 'truncated']);
  assert.ok(storedBytes(s.chunks) <= cap, `存了 ${storedBytes(s.chunks)} 字节，上限 ${cap}`);
  assert.ok(storedBytes(s.chunks) > cap * 0.6, `上限用掉了大半：${storedBytes(s.chunks)}`);
  const ev = eventsOf(s.chunks);
  assert.deepEqual(ev.at(-1).slice(1), ['m', 'truncated']);
  assert.equal(ev.filter((e) => e[1] === 'm').length, 1);
  assert.equal(ev.filter((e) => e[1] === 'x').length, 0, '截断以后没有退出事件');
  assert.ok(ev.length - 1 < sent, '后面的输出没录');
  assert.ok(!JSON.stringify(ev).includes('after the cap'));
});
await t('默认值：上限 8 MiB；60 秒、估计压缩后 64 KiB、压缩前 1 MiB 打一块；最多 2048 块；写一块最多等 30 秒', () => {
  assert.equal(RECORDING_MAX_BYTES, 8 * 1024 * 1024);
  assert.equal(RECORDING_CHUNK_MS, 60_000);
  assert.equal(RECORDING_CHUNK_PACKED, 64 * 1024);
  assert.equal(RECORDING_CHUNK_MAX_BYTES, 1024 * 1024);
  assert.equal(RECORDING_RATIO_INITIAL, 0.25);
  assert.equal(RECORDING_MAX_CHUNKS, 2048);
  assert.equal(RECORDING_STORE_TIMEOUT, 30_000);
});
await t('最后一块正好放得下时不算截断', async () => {
  const s = setup({ maxBytes: 4096, chunkMs: 60_000 });
  s.rec.output(utf8(noise(1500)));
  await s.rec.end('0');
  assert.deepEqual(s.marks, ['saved']);
  assert.deepEqual(eventsOf(s.chunks).at(-1), [0, 'x', '0']);
});
await t('结束时最后一块放不下：同样截断，标 truncated', async () => {
  const s = setup({ maxBytes: 3000, chunkMs: 60_000 });
  for (let i = 0; i < 10; i++) {
    s.clock.t = TS + i + 1;
    s.rec.output(utf8(noise(600)));
  }
  await s.rec.end('0');
  assert.deepEqual(s.marks, ['truncated']);
  assert.deepEqual(s.stops, [], '终端已经结束，不用再通知');
  assert.ok(storedBytes(s.chunks) <= 3000);
  const ev = eventsOf(s.chunks);
  assert.deepEqual(ev.at(-1).slice(1), ['m', 'truncated']);
  assert.ok(ev.length > 1, '放得下的前一段留着');
});
await t('写不过来、内存里攒得太多：标 m truncated，把攒着的写完，之后不再录', async () => {
  let release;
  const gate = new Promise((r) => (release = r));
  const s = setup({ bufferMax: 20_000, chunkPacked: 1000, chunkMs: 60_000 }, { store: (seq) => (seq === 0 ? gate : undefined) });
  let i = 0;
  for (; i < 200 && s.rec.active; i++) {
    s.clock.t = TS + i + 1;
    s.rec.output(utf8(`${String(i).padStart(4, '0')} ${'z'.repeat(500)}\r\n`));
  }
  assert.equal(s.rec.active, false);
  assert.ok(i < 60, `攒到 ${i} 条就停了`);
  assert.deepEqual(s.stops, ['truncated'], '马上通知，不等写完');
  s.rec.output(utf8('dropped\r\n'));
  release();
  await s.rec.end('0');
  assert.deepEqual(s.marks, ['recording', 'truncated']);
  const ev = eventsOf(s.chunks);
  assert.deepEqual(ev.at(-1).slice(1), ['m', 'truncated']);
  assert.equal(ev.filter((e) => e[1] === 'o').length, i, '停下之前的都写出去了');
  assert.ok(!JSON.stringify(ev).includes('dropped'));
  assert.equal(s.maxInFlight(), 1);
});
await t('某一块写失败：后面的不再录，标 failed，通知一次；方法都不抛异常', async () => {
  const s = setup(
    { chunkPacked: 500, chunkMs: 60_000 },
    {
      store: (seq) => {
        if (seq === 1) throw new Error('R2 boom');
      },
    },
  );
  for (let i = 0; i < 12; i++) {
    s.clock.t = TS + i + 1;
    s.rec.output(utf8('q'.repeat(300)));
    await sleep(3);
  }
  await until(() => !s.rec.active && s.marks.length === 2, '写失败停下');
  assert.deepEqual(s.stops, ['failed']);
  assert.deepEqual(s.chunks.map((c) => c.seq), [0], '失败之后没有再写别的块（序号不断）');
  assert.deepEqual(s.marks, ['recording', 'failed']);
  s.rec.output(utf8('more'));
  await s.rec.end('0');
  assert.deepEqual(s.chunks.map((c) => c.seq), [0]);
  assert.deepEqual(s.marks, ['recording', 'failed']);
  assert.ok(s.logs.some((l) => l.includes('R2 boom')));
  assert.ok(!s.logs.join('\n').includes('qqq'), '日志里没有录像内容');
});
await t('第一块就写失败：一块都没有，标 failed', async () => {
  const s = setup({}, { store: () => Promise.reject(new Error('no bucket')) });
  s.rec.output(utf8('hello'));
  await s.rec.end('0');
  assert.equal(s.chunks.length, 0);
  assert.deepEqual(s.marks, ['failed']);
  assert.deepEqual(s.stops, [], '终端已经结束，不用再通知');
});
await t('标记写不进去不影响录像；通知回调抛异常也不影响', async () => {
  const s = setup(
    { chunkPacked: 300, chunkMs: 60_000, maxBytes: 2500 },
    {
      mark: () => {
        throw new Error('D1 down');
      },
      stopped: () => {
        throw new Error('ws gone');
      },
    },
  );
  for (let i = 0; i < 20; i++) {
    s.clock.t = TS + i + 1;
    s.rec.output(utf8(noise(200)));
    await sleep(2);
  }
  await until(() => !s.rec.active, '超上限停下');
  await s.rec.end('0');
  assert.ok(s.chunks.length >= 2, '块照常写');
  assert.deepEqual(s.marks, []);
  assert.deepEqual(s.stops, ['truncated']);
  assert.ok(s.logs.some((l) => l.includes('D1 down')));
});
await t('标记按顺序写：recording 没写完时不会先写 saved', async () => {
  const order = [];
  const s = setup(
    { chunkPacked: 100, chunkMs: 60_000 },
    {
      mark: async (m) => {
        order.push(`start ${m}`);
        await sleep(m === 'recording' ? 40 : 1);
        order.push(`done ${m}`);
      },
    },
  );
  s.rec.output(utf8('a'.repeat(200)));
  await sleep(5);
  s.rec.output(utf8('b'));
  await s.rec.end('0');
  assert.deepEqual(order, ['start recording', 'done recording', 'start saved', 'done saved']);
});

await t('按估计的压缩后大小切块：第一块按初值估，之后按上一块的实际压缩比；压得很小的输出不会切碎', async () => {
  // 压得很小的输出（同一行重复）：初值按 4:1 估，攒到压缩前 4 × chunkPacked 才切第一块
  const s = setup({ ratio: 0.25, chunkPacked: 8192, chunkMaxBytes: 200_000, chunkMs: 60_000 });
  const row = 'progress 100% [####################] done\r\n';
  const feed = async (n) => {
    for (let i = 0; i < n; i++) {
      s.clock.t++;
      s.rec.output(utf8(row.repeat(20)));
      if (i % 8 === 7) await sleep(1);
    }
  };
  await feed(30);
  await sleep(30);
  assert.equal(s.chunks.length, 0, `压缩前 ${30 * 20 * row.length} 字节，按 4:1 估还不到 8 KiB，不切`);
  await feed(15);
  await until(() => s.chunks.length === 1, '第一块');
  assert.ok(s.chunks[0].rawBytes >= 4 * 8192 && s.chunks[0].rawBytes < 6 * 8192, `第一块压缩前 ${s.chunks[0].rawBytes} 字节`);
  assert.ok(s.chunks[0].body.length < 2000, `实际压到 ${s.chunks[0].body.length} 字节`);
  // 之后按实际压缩比估：这种输出要攒到压缩前的上限（chunkMaxBytes）才切，而不是每 32 KiB 一块
  await feed(600);
  await s.rec.end('0');
  const mids = s.chunks.slice(1, -1);
  assert.ok(mids.length >= 2 && mids.length <= 4, `中间 ${mids.length} 块`);
  for (const c of mids) assert.ok(c.rawBytes > 180_000 && c.rawBytes <= 200_000, `一块压缩前 ${c.rawBytes} 字节`);
  assert.equal(eventsOf(s.chunks).filter((e) => e[1] === 'o').length, 645, '一条都没丢');
});
await t('压不动的输出：按实际压缩比，每块压缩后差不多就是 chunkPacked', async () => {
  const s = setup({ ratio: 0.25, chunkPacked: 8192, chunkMaxBytes: 200_000, chunkMs: 60_000 });
  for (let i = 0; i < 400; i++) {
    s.clock.t++;
    s.rec.output(utf8(noise(600) + '\r\n'));
    if (i % 4 === 3) await sleep(1);
  }
  await s.rec.end('0');
  // 第一块按初值估，偏大；之后的块压缩后都在 chunkPacked 附近
  assert.ok(s.chunks[0].body.length > 8192, `第一块 ${s.chunks[0].body.length}`);
  const mids = s.chunks.slice(1, -1);
  assert.ok(mids.length >= 10, `中间 ${mids.length} 块`);
  for (const c of mids) assert.ok(c.body.length >= 8192 * 0.9 && c.body.length < 8192 * 1.5, `压缩后 ${c.body.length} 字节`);
});
await t('块数到上限：最后一个位置的块以 m truncated 结尾，之后不再录，标 truncated', async () => {
  const s = setup({ maxChunks: 3, chunkPacked: 300, chunkMs: 60_000 });
  for (let i = 0; i < 30 && s.rec.active; i++) {
    s.clock.t++;
    s.rec.output(utf8(`${String(i).padStart(2, '0')} ${'k'.repeat(200)}\r\n`));
    await sleep(3);
  }
  await until(() => !s.rec.active && s.marks.length === 2, '块数到头停下');
  assert.deepEqual(s.chunks.map((c) => c.seq), [0, 1, 2]);
  assert.deepEqual(s.stops, ['truncated']);
  assert.deepEqual(s.marks, ['recording', 'truncated']);
  s.rec.output(utf8('late\r\n'));
  await s.rec.end('0');
  assert.equal(s.chunks.length, 3, '之后不再写');
  const ev = eventsOf(s.chunks);
  assert.deepEqual(ev.at(-1).slice(1), ['m', 'truncated']);
  assert.equal(ev.filter((e) => e[1] === 'm').length, 1);
  assert.equal(ev.filter((e) => e[1] === 'x').length, 0);
  assert.ok(ev.at(-2)[1] === 'o', '最后一块里前面的输出照常留着');
});
await t('正好在最后一个位置结束：不算截断', async () => {
  const s = setup({ maxChunks: 2, chunkPacked: 300, chunkMs: 60_000 });
  s.rec.output(utf8('a'.repeat(400)));
  await until(() => s.chunks.length === 1, '第一块');
  s.rec.output(utf8('b'));
  await s.rec.end('0');
  assert.deepEqual(s.chunks.map((c) => c.seq), [0, 1]);
  assert.deepEqual(s.marks, ['recording', 'saved']);
  assert.deepEqual(eventsOf(s.chunks).at(-1), [0, 'x', '0']);
});
await t('写一块迟迟没有结果：超时按写失败算，录制器照样收尾', async () => {
  const s = setup({ storeTimeoutMs: 60, chunkPacked: 300, chunkMs: 60_000 }, { store: (seq) => (seq === 1 ? new Promise(() => {}) : undefined) });
  s.rec.output(utf8('a'.repeat(400)));
  await until(() => s.chunks.length === 1, '第一块');
  s.rec.output(utf8('b'.repeat(400)));
  await until(() => !s.rec.active && s.marks.length === 2, '超时停下');
  assert.deepEqual(s.stops, ['failed']);
  assert.deepEqual(s.marks, ['recording', 'failed']);
  assert.ok(s.logs.some((l) => l.includes('写入超时')), s.logs.join('\n'));
  await s.rec.end('0');
  assert.deepEqual(s.chunks.map((c) => c.seq), [0]);
  // 终端已经关了、最后一块卡住的情况：end() 也在超时之后完成，不会一直挂着
  const hung = setup({ storeTimeoutMs: 60 }, { store: () => new Promise(() => {}) });
  hung.rec.output(utf8('x'));
  const t0 = Date.now();
  await hung.rec.end('0');
  assert.ok(Date.now() - t0 < 3000);
  assert.deepEqual(hung.marks, ['failed']);
});
await t('收尾回调：块和标记都写完之后叫一次，带上写成功的块数；一块都没写时不叫；回调失败或卡住不影响收尾', async () => {
  const ok = setup({ chunkPacked: 300, chunkMs: 60_000 });
  ok.rec.output(utf8('a'.repeat(400)));
  await until(() => ok.chunks.length === 1, '第一块');
  assert.deepEqual(ok.finished, [], '还没结束不叫');
  ok.rec.output(utf8('b'));
  await ok.rec.end('0');
  await ok.rec.end('0');
  assert.deepEqual(ok.finished, [{ chunks: 2, marks: ['recording', 'saved'] }]);

  const none = setup();
  await none.rec.end('');
  assert.deepEqual(none.finished, []);
  const failed = setup({}, { store: () => Promise.reject(new Error('no bucket')) });
  failed.rec.output(utf8('x'));
  await failed.rec.end('0');
  assert.deepEqual(failed.finished, [], '一块都没写上，没有东西可收尾');

  // 截断的会话：停下时就收尾，不等终端结束
  const cut = setup({ maxChunks: 1, chunkPacked: 300, chunkMs: 60_000 });
  cut.rec.output(utf8('a'.repeat(400)));
  await until(() => cut.finished.length === 1, '截断后收尾');
  assert.deepEqual(cut.finished, [{ chunks: 1, marks: ['truncated'] }]);

  const boom = setup(
    {},
    {
      finished: () => {
        throw new Error('list boom');
      },
    },
  );
  boom.rec.output(utf8('x'));
  await boom.rec.end('0');
  assert.deepEqual(boom.marks, ['saved']);
  assert.ok(boom.logs.some((l) => l.includes('list boom')));
  const stuck = setup({ storeTimeoutMs: 60 }, { finished: () => new Promise(() => {}) });
  stuck.rec.output(utf8('x'));
  const t0 = Date.now();
  await stuck.rec.end('0');
  assert.ok(Date.now() - t0 < 3000, '卡住的回调超时后放手');
  assert.deepEqual(stuck.marks, ['saved']);
});

console.log('\n加密');
const master = crypto.randomBytes(32);
const key = await deriveRecordingKey(master);
const binding = { connection: 'web-1', auditId: 42, ts: TS, seq: 3 };
const plain = zlib.gzipSync(Buffer.from('[0.1,"o","secret output"]\n'));
await t('加解密往返：开头 CFR1，密文里找不到明文，每次密文不同', async () => {
  const a = await sealRecordingChunk(key, binding, plain);
  const b = await sealRecordingChunk(key, binding, plain);
  assert.equal(Buffer.from(a.subarray(0, 4)).toString('latin1'), 'CFR1');
  assert.equal(a.length, plain.length + RECORDING_SEAL_OVERHEAD);
  assert.ok(!Buffer.from(a).includes(plain.subarray(4, 20)));
  assert.notDeepEqual(a, b);
  const back = await openRecordingChunk(key, binding, a);
  assert.deepEqual(Buffer.from(back), plain);
  assert.equal(zlib.gunzipSync(back).toString(), '[0.1,"o","secret output"]\n');
  // 空的也行
  assert.equal((await openRecordingChunk(key, binding, await sealRecordingChunk(key, binding, new Uint8Array(0)))).length, 0);
});
await t('附加数据绑定序号、记录 id、时间、机器名：换了任何一个都解不开', async () => {
  const blob = await sealRecordingChunk(key, binding, plain);
  for (const other of [
    { ...binding, seq: 4 },
    { ...binding, seq: 0 },
    { ...binding, auditId: 43 },
    { ...binding, ts: TS + 1 },
    { ...binding, connection: 'web-2' },
    { ...binding, connection: 'WEB-1' },
  ]) {
    await assert.rejects(openRecordingChunk(key, other, blob), JSON.stringify(other));
  }
  assert.deepEqual(Buffer.from(await openRecordingChunk(key, { ...binding }, blob)), plain);
});
await t('内容被改、截短、格式不对都解不开', async () => {
  const blob = await sealRecordingChunk(key, binding, plain);
  for (const i of [0, 3, 4, 15, 16, 20, blob.length - 1]) {
    const bad = Uint8Array.from(blob);
    bad[i] ^= 1;
    await assert.rejects(openRecordingChunk(key, binding, bad), `改第 ${i} 个字节`);
  }
  await assert.rejects(openRecordingChunk(key, binding, blob.subarray(0, blob.length - 1)));
  await assert.rejects(openRecordingChunk(key, binding, blob.subarray(0, 20)));
  await assert.rejects(openRecordingChunk(key, binding, new Uint8Array(0)));
  await assert.rejects(openRecordingChunk(key, binding, plain));
});
await t('密钥由 MASTER_KEY 派生：换主密钥解不开；和 exec 输出的密钥、格式互不通用', async () => {
  const blob = await sealRecordingChunk(key, binding, plain);
  await assert.rejects(openRecordingChunk(await deriveRecordingKey(crypto.randomBytes(32)), binding, blob));
  assert.deepEqual(Buffer.from(await openRecordingChunk(await deriveRecordingKey(master), binding, blob)), plain);
  await assert.rejects(deriveRecordingKey(crypto.randomBytes(16)));
  // 同一个主密钥派生出来的 exec 输出密钥解不开录像，反过来也一样
  const execKey = await deriveExecOutputKey(master);
  await assert.rejects(openRecordingChunk(execKey, binding, blob));
  const execBinding = { connection: 'web-1', auditId: 42, ts: TS };
  const execBlob = await sealExecOutput(execKey, execBinding, plain);
  await assert.rejects(openRecordingChunk(key, binding, execBlob));
  await assert.rejects(openRecordingChunk(execKey, binding, execBlob));
  await assert.rejects(openExecOutput(key, execBinding, blob));
  await assert.rejects(openExecOutput(execKey, execBinding, blob));
});

console.log('\n查看票据');
const env = { MASTER_KEY: master.toString('base64') };
const NOW = Date.now();
await t('签发和校验：记录 id、申请者、过期时间原样带回', async () => {
  const ticket = await signRecordingTicket(env, { i: 42, a: 'admin', e: NOW + 600_000 });
  assert.match(ticket, /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/);
  assert.deepEqual(await verifyRecordingTicket(env, ticket), { i: 42, a: 'admin', e: NOW + 600_000 });
  const payload = JSON.parse(Buffer.from(ticket.split('.')[0], 'base64url').toString());
  assert.equal(payload.k, 'rec', '带类型字段');
});
await t('过期的、改过的、签名不对的、换了主密钥的都不认', async () => {
  assert.equal(await verifyRecordingTicket(env, await signRecordingTicket(env, { i: 42, a: 'admin', e: NOW - 1 })), null);
  const ticket = await signRecordingTicket(env, { i: 42, a: 'admin', e: NOW + 600_000 });
  // 快过期时还能用，过了就不行
  assert.ok(await verifyRecordingTicket(env, ticket, NOW + 600_000));
  assert.equal(await verifyRecordingTicket(env, ticket, NOW + 600_001), null);
  const [payload, sig] = ticket.split('.');
  const p = JSON.parse(Buffer.from(payload, 'base64url').toString());
  for (const forged of [{ ...p, i: 43 }, { ...p, a: 'someone@example.com' }, { ...p, e: p.e + DAY }]) {
    const bad = Buffer.from(JSON.stringify(forged)).toString('base64url') + '.' + sig;
    assert.equal(await verifyRecordingTicket(env, bad), null, JSON.stringify(forged));
  }
  assert.equal(await verifyRecordingTicket(env, payload + '.' + crypto.randomBytes(32).toString('base64url')), null);
  assert.equal(await verifyRecordingTicket({ MASTER_KEY: crypto.randomBytes(32).toString('base64') }, ticket), null);
  for (const junk of ['', 'abc', payload, `${payload}.`, 'a'.repeat(5000), `${payload}.${sig}.x`]) {
    assert.equal(await verifyRecordingTicket(env, junk), null, junk.slice(0, 20));
  }
});
await t('终端票据不能当查看票据用，查看票据也不能开终端', async () => {
  const shell = await signTicket(env, { c: 'web-1', a: 'admin', n: 'nonce-1', e: NOW + 30_000 });
  assert.ok(await verifyTicket(env, shell));
  assert.equal(await verifyRecordingTicket(env, shell), null);
  const view = await signRecordingTicket(env, { i: 42, a: 'admin', e: NOW + 600_000 });
  assert.ok(await verifyRecordingTicket(env, view));
  assert.equal(await verifyTicket(env, view), null);
});

console.log('\n定时清理');
/** 假的存储桶：按 key 排序分页，记录每次调用 */
function makeBucket(keys, hooks = {}) {
  const set = new Set(keys);
  const calls = { list: [], delete: [] };
  return {
    set,
    calls,
    deps: {
      async list({ prefix, limit, startAfter }) {
        calls.list.push({ prefix, limit, startAfter });
        if (hooks.list) await hooks.list(calls.list.length);
        const all = [...set].filter((k) => k.startsWith(prefix) && (!startAfter || k > startAfter)).sort();
        return { keys: all.slice(0, limit), truncated: all.length > limit };
      },
      async delete(batch) {
        calls.delete.push([...batch]);
        if (hooks.delete) await hooks.delete(calls.delete.length);
        for (const k of batch) set.delete(k);
      },
    },
  };
}
const cutoff = TS - 30 * DAY;
/** 一段录像的 n 块 */
const session = (ts, id, n) => Array.from({ length: n }, (_, seq) => recordingKey(ts, id, seq));
const old = (i, n = 3) => session(cutoff - DAY - i * 1000, 1000 + i, n);
const fresh = (i, n = 2) => session(cutoff + i * 1000, 5000 + i, n);

await t('只删 rec/ 下早于期限的，正好等于期限的和更新的留着；按段和按对象各记一个数', async () => {
  const keep = [...fresh(0), ...fresh(1), ...session(TS, 9, 1), ...session(cutoff, 77, 2)];
  const b = makeBucket([...old(0), ...old(1, 5), ...session(cutoff - 1, 1, 1), ...keep]);
  const r = await pruneRecordings(b.deps, cutoff);
  assert.deepEqual(r, { deleted: 9, recordings: 3, more: false, through: cutoff });
  assert.deepEqual([...b.set].sort(), [...keep].sort());
  assert.equal(b.calls.list[0].prefix, 'rec/');
});
await t('没有对象、全是新的：什么都不删，through 仍是期限', async () => {
  assert.deepEqual(await pruneRecordings(makeBucket([]).deps, cutoff), { deleted: 0, recordings: 0, more: false, through: cutoff });
  const b = makeBucket([...fresh(0), ...fresh(1)]);
  assert.deepEqual(await pruneRecordings(b.deps, cutoff), { deleted: 0, recordings: 0, more: false, through: cutoff });
  assert.equal(b.calls.delete.length, 0);
  assert.equal(b.set.size, 4);
});
await t('exec/ 的输出、audit/ 的归档和 rec/ 下认不出的对象都不动', async () => {
  const strangers = [
    'audit/2020/01/01/000000000001-000000000002.jsonl.gz',
    execOutputKey(cutoff - 5 * DAY, 3),
    'exec/2020/01/01/0000000000001-000000000001.bin',
    'rec/README.txt',
    'rec/2020/01/01/whatever/000000.bin',
    'rec/2020/01/01/0000000000001-000000000001/000000.bin', // 日期和 ts 对不上
    'rec/2020/01/01/0000000000001-000000000001.bin',
  ];
  const b = makeBucket([...strangers, ...old(0), ...old(1), ...fresh(0)]);
  const r = await pruneRecordings(b.deps, cutoff);
  assert.equal(r.deleted, 6);
  assert.equal(r.recordings, 2);
  assert.deepEqual([...b.set].sort(), [...strangers, ...fresh(0)].sort());
});
await t('分批删：每批一次 list 一次 delete，碰到第一个新的就停；一段录像跨了两批只算一段', async () => {
  const olds = Array.from({ length: 5 }, (_, i) => old(i, 5)).flat();
  const news = Array.from({ length: 20 }, (_, i) => fresh(i)).flat();
  const b = makeBucket([...olds, ...news]);
  const r = await pruneRecordings(b.deps, cutoff, { batch: 10, max: 1000 });
  assert.deepEqual(r, { deleted: 25, recordings: 5, more: false, through: cutoff });
  assert.deepEqual(b.calls.delete.map((d) => d.length), [10, 10, 5]);
  assert.equal(b.calls.list.length, 3, '第三批里看到新的就停了');
  assert.equal(b.set.size, 40);
});
await t('达到单次上限：more 为真，through 停在最后删掉的那个的 ts；再跑一次删完', async () => {
  const olds = Array.from({ length: 10 }, (_, i) => old(i)).flat();
  const b = makeBucket([...olds, ...fresh(0)]);
  const r = await pruneRecordings(b.deps, cutoff, { batch: 10, max: 20 });
  assert.equal(r.deleted, 20);
  assert.equal(r.more, true);
  assert.ok(r.through < cutoff);
  const left = [...b.set].map(parseRecordingKey).filter(Boolean).map((k) => k.ts);
  assert.equal(left.length, 12);
  assert.ok(left.every((ts) => ts >= r.through), '留下的都不早于 through');
  const again = await pruneRecordings(b.deps, cutoff, { batch: 10, max: 20 });
  assert.equal(again.deleted, 10);
  assert.equal(again.more, false);
  assert.equal(again.through, cutoff);
  assert.deepEqual([...b.set].sort(), fresh(0).sort());
});
await t('列对象失败、删除失败：停下并带上原因，已经删掉的照实报', async () => {
  const listFail = makeBucket(old(0), {
    list: () => {
      throw new Error('list boom');
    },
  });
  assert.deepEqual(await pruneRecordings(listFail.deps, cutoff), {
    deleted: 0,
    recordings: 0,
    more: false,
    through: null,
    error: '读取终端录像列表失败: list boom',
  });
  const olds = Array.from({ length: 4 }, (_, i) => old(i, 5)).flat();
  const delFail = makeBucket(olds, {
    delete: (n) => {
      if (n === 2) throw new Error('delete boom');
    },
  });
  const r = await pruneRecordings(delFail.deps, cutoff, { batch: 10, max: 1000 });
  assert.equal(r.deleted, 10);
  assert.equal(r.recordings, 2);
  assert.equal(r.more, false);
  assert.equal(r.error, '删除终端录像失败: delete boom');
  assert.ok(r.through !== null && r.through < cutoff);
  assert.equal(delFail.set.size, 10);
});
await t('batch 或 max 不是正数：什么都不做', async () => {
  const b = makeBucket(old(0));
  assert.deepEqual(await pruneRecordings(b.deps, cutoff, { batch: 0, max: 10 }), { deleted: 0, recordings: 0, more: false, through: null });
  assert.deepEqual(await pruneRecordings(b.deps, cutoff, { batch: 10, max: 0 }), { deleted: 0, recordings: 0, more: false, through: null });
  assert.equal(b.calls.list.length, 0);
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
