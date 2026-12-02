// exec 输出留存纯逻辑的单元测试，不需要启动网关。
// 用法：node test/unit-execout.mjs（Node 22.18+ / 23.6+ 直接加载 .ts）
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import {
  EXEC_OUTPUT_CAP,
  deriveExecOutputKey,
  effectiveOutputRetention,
  execOutputKey,
  hasStoredOutput,
  openExecOutput,
  packExecOutput,
  parseExecOutputKey,
  pruneExecOutputs,
  sealExecOutput,
  unpackExecOutput,
} from '../src/execout.ts';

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
const ok = (extra = {}) => ({ exitCode: 0, timedOut: false, abnormal: false, truncated: false, stdout: '', stderr: '', ...extra });
/** 压不动的文本：随机字节的 base64 */
const noise = (bytes) => crypto.randomBytes(bytes).toString('base64');
const utf8 = (s) => Buffer.byteLength(s, 'utf8');

console.log('对象 key');
await t('key 按审计行的 ts 和 id 生成：UTC 日期目录 + 13 位 ts + 12 位 id', () => {
  assert.equal(execOutputKey(TS, 42), `exec/2026/12/01/${TS}-000000000042.bin`);
  assert.equal(execOutputKey(0, 1), 'exec/1970/01/01/0000000000000-000000000001.bin');
});
await t('日期目录按 UTC 算，不随本地时区变', () => {
  assert.match(execOutputKey(Date.UTC(2026, 0, 1, 0, 0, 0, 0) - 1, 7), /^exec\/2025\/12\/31\//);
});
await t('ts、id 不合法时抛错', () => {
  for (const [ts, id] of [[-1, 1], [1.5, 1], [1e13, 1], [NaN, 1], [TS, 0], [TS, -3], [TS, 1.2], [TS, 1e12]]) {
    assert.throws(() => execOutputKey(ts, id), `${ts} ${id}`);
  }
});
await t('parse 是 key 的逆过程', () => {
  for (const [ts, id] of [[TS, 42], [0, 1], [9_999_999_999_999, 999_999_999_999]]) {
    assert.deepEqual(parseExecOutputKey(execOutputKey(ts, id)), { ts, id });
  }
});
await t('认不出的 key 返回 null：别的前缀、格式不对、日期目录和 ts 对不上', () => {
  const good = execOutputKey(TS, 42);
  for (const key of [
    'audit/2026/12/01/000000000001-000000000002.jsonl.gz',
    good.replace('exec/', 'audit/'),
    good.replace('.bin', '.txt'),
    good + '.bak',
    good.replace('2026/12/01', '2026/12/02'),
    good.replace('-000000000042', '-42'),
    good.replace('-000000000042', '-000000000000'),
    `exec/2026/12/01/../${TS}-000000000042.bin`,
    'exec/',
    '',
  ]) {
    assert.equal(parseExecOutputKey(key), null, key);
  }
});
await t('key 的字典序就是时间顺序（同一时刻再按 id）', () => {
  const items = [
    [TS + 5, 9],
    [TS - 40 * DAY, 100],
    [TS, 12],
    [TS, 3],
    [TS + 2 * DAY, 1],
    [TS - 1, 999],
  ];
  const sorted = items.map(([ts, id]) => execOutputKey(ts, id)).sort();
  const expected = [...items].sort((a, b) => a[0] - b[0] || a[1] - b[1]).map(([ts, id]) => execOutputKey(ts, id));
  assert.deepEqual(sorted, expected);
});
await t('hasStoredOutput：只有 saved 和 truncated 有对象可看', () => {
  assert.equal(hasStoredOutput('saved'), true);
  assert.equal(hasStoredOutput('truncated'), true);
  for (const v of ['empty', 'failed', 'expired', '', null, undefined, 1]) assert.equal(hasStoredOutput(v), false, String(v));
});

console.log('\n打包');
await t('小输出原样往返：两路内容、退出码、信号、各种标记都在', async () => {
  const input = ok({ exitCode: 3, signal: 'TERM', timedOut: true, abnormal: false, truncated: true, stdout: 'hello\n世界 🌏\n', stderr: 'warn: x\n' });
  const { body, truncated } = await packExecOutput(input);
  assert.equal(truncated, false);
  const rec = await unpackExecOutput(body);
  assert.deepEqual(rec, {
    exitCode: 3,
    signal: 'TERM',
    timedOut: true,
    abnormal: false,
    captureTruncated: true,
    truncated: false,
    stdout: { text: input.stdout, tail: '', bytes: utf8(input.stdout), omitted: 0 },
    stderr: { text: input.stderr, tail: '', bytes: utf8(input.stderr), omitted: 0 },
  });
});
await t('没有退出码、没有信号时是 null；两路都空也能往返', async () => {
  const rec = await unpackExecOutput((await packExecOutput(ok({ exitCode: null, abnormal: true }))).body);
  assert.equal(rec.exitCode, null);
  assert.equal(rec.signal, null);
  assert.equal(rec.abnormal, true);
  assert.deepEqual(rec.stdout, { text: '', tail: '', bytes: 0, omitted: 0 });
  assert.deepEqual(rec.stderr, { text: '', tail: '', bytes: 0, omitted: 0 });
});
await t('打包结果是标准 gzip：第一行 JSON 头，后面是原始字节', async () => {
  const { body } = await packExecOutput(ok({ stdout: 'abc', stderr: 'de' }));
  const raw = zlib.gunzipSync(body);
  const nl = raw.indexOf(10);
  const head = JSON.parse(raw.subarray(0, nl).toString('utf8'));
  assert.equal(head.v, 1);
  assert.deepEqual(head.streams, [[3, 3, 0], [2, 2, 0]]);
  assert.equal(raw.subarray(nl + 1).toString('utf8'), 'abcde');
});
await t('能压到上限以内的大输出整份保存', async () => {
  const stdout = 'the same line again and again\n'.repeat(60_000); // 约 1.8 MB，压缩后很小
  const { body, truncated } = await packExecOutput(ok({ stdout }));
  assert.equal(truncated, false);
  assert.ok(body.length < EXEC_OUTPUT_CAP);
  assert.equal((await unpackExecOutput(body)).stdout.text, stdout);
});
await t('压缩后超过上限：留开头和结尾，中间省略，结果不超过上限', async () => {
  const stdout = noise(600_000); // base64 约 800 KB，压缩后约 600 KB
  const { body, truncated } = await packExecOutput(ok({ stdout }));
  assert.equal(truncated, true);
  assert.ok(body.length <= EXEC_OUTPUT_CAP, `压缩后 ${body.length}`);
  const rec = await unpackExecOutput(body);
  assert.equal(rec.truncated, true);
  const s = rec.stdout;
  assert.equal(s.bytes, stdout.length);
  assert.ok(s.omitted > 0);
  assert.equal(utf8(s.text) + utf8(s.tail) + s.omitted, s.bytes);
  assert.ok(stdout.startsWith(s.text) && stdout.endsWith(s.tail));
  assert.ok(s.text.length > 50_000 && s.tail.length > 50_000, '上限用掉了大半，不是只留一点点');
  assert.deepEqual(rec.stderr, { text: '', tail: '', bytes: 0, omitted: 0 });
});
await t('两路都很大：各留头尾；一路很小时整份留下，额度让给另一路', async () => {
  const big = noise(400_000);
  const both = await unpackExecOutput((await packExecOutput(ok({ stdout: big, stderr: big }))).body);
  assert.ok(both.stdout.omitted > 0 && both.stderr.omitted > 0);
  assert.ok(big.startsWith(both.stdout.text) && big.endsWith(both.stdout.tail));
  assert.ok(big.startsWith(both.stderr.text) && big.endsWith(both.stderr.tail));
  const small = 'fatal: something broke\n';
  const mixed = await unpackExecOutput((await packExecOutput(ok({ stdout: big, stderr: small }))).body);
  assert.equal(mixed.truncated, true);
  assert.deepEqual(mixed.stderr, { text: small, tail: '', bytes: small.length, omitted: 0 });
  assert.ok(mixed.stdout.omitted > 0);
  assert.ok(utf8(mixed.stdout.text) + utf8(mixed.stdout.tail) > utf8(both.stdout.text) + utf8(both.stdout.tail), 'stderr 用不完的额度给了 stdout');
});
await t('截断不把多字节字符切成两半', async () => {
  // 每个汉字 3 字节，夹着随机 ASCII 让它压不动
  let stdout = '';
  while (utf8(stdout) < 40_000) stdout += '汉字' + noise(9);
  for (const cap of [4096, 5000, 7777]) {
    const { body, truncated } = await packExecOutput(ok({ stdout }), cap);
    assert.equal(truncated, true);
    assert.ok(body.length <= cap);
    const s = (await unpackExecOutput(body)).stdout;
    assert.ok(!s.text.includes('�') && !s.tail.includes('�'), '没有切出半个字符');
    assert.ok(stdout.startsWith(s.text) && stdout.endsWith(s.tail));
    assert.equal(utf8(s.text) + utf8(s.tail) + s.omitted, s.bytes);
  }
});
await t('上限很小时也放得下：最后一档按压不动算', async () => {
  const stdout = noise(100_000);
  for (const cap of [600, 1024, 2048, 16_384]) {
    const { body, truncated } = await packExecOutput(ok({ stdout, stderr: noise(50_000) }), cap);
    assert.equal(truncated, true);
    assert.ok(body.length <= cap, `cap=${cap} 实际 ${body.length}`);
    const rec = await unpackExecOutput(body);
    assert.equal(rec.stdout.bytes, stdout.length);
    assert.ok(stdout.startsWith(rec.stdout.text) && stdout.endsWith(rec.stdout.tail));
  }
});
await t('上限连头都放不下时抛错（调用方标成保存失败）', async () => {
  await assert.rejects(packExecOutput(ok({ stdout: noise(10_000) }), 16));
});
await t('内容被改坏：不是 gzip、缺头、头格式不对、内容不完整都抛错', async () => {
  await assert.rejects(unpackExecOutput(new TextEncoder().encode('not gzip')));
  await assert.rejects(unpackExecOutput(zlib.gzipSync('no newline here')));
  await assert.rejects(unpackExecOutput(zlib.gzipSync('{"v":2,"streams":[[0,0,0],[0,0,0]]}\n')));
  await assert.rejects(unpackExecOutput(zlib.gzipSync('{"v":1,"streams":[[3,2,2],[0,0,0]]}\nabcd')), '头尾加起来比原长还长');
  await assert.rejects(unpackExecOutput(zlib.gzipSync('{"v":1,"streams":[[9,9,0],[0,0,0]]}\nabc')), '内容比头里写的短');
});

console.log('\n加密');
const master = crypto.randomBytes(32);
const key = await deriveExecOutputKey(master);
const bind = { connection: 'web-1', auditId: 42, ts: 1764595200000 };
const plain = (await packExecOutput(ok({ stdout: 'top secret output\n' }))).body;
await t('加密后解得回来；密文里没有明文，开头是 CFX1', async () => {
  const blob = await sealExecOutput(key, bind, plain);
  assert.equal(Buffer.from(blob.subarray(0, 4)).toString('latin1'), 'CFX1');
  assert.equal(blob.length, 4 + 12 + plain.length + 16);
  assert.ok(!Buffer.from(blob).includes(Buffer.from(plain.subarray(0, 16))));
  assert.deepEqual(await openExecOutput(key, bind, blob), plain);
  assert.equal((await unpackExecOutput(await openExecOutput(key, bind, blob))).stdout.text, 'top secret output\n');
});
await t('每次加密的 IV 不同', async () => {
  const a = await sealExecOutput(key, bind, plain);
  const b = await sealExecOutput(key, bind, plain);
  assert.notDeepEqual(a.subarray(4, 16), b.subarray(4, 16));
  assert.notDeepEqual(a, b);
});
await t('密文绑定机器名和审计记录的 id、时间：换一个就解不开', async () => {
  const blob = await sealExecOutput(key, bind, plain);
  await assert.rejects(openExecOutput(key, { ...bind, connection: 'web-2' }, blob));
  await assert.rejects(openExecOutput(key, { ...bind, auditId: 43 }, blob));
  await assert.rejects(openExecOutput(key, { ...bind, auditId: '42' }, blob), 'id 的类型也算在内');
  // D1 回滚后 id 重新发号：同 id、同机器、不同时间的新记录也解不开旧对象
  await assert.rejects(openExecOutput(key, { ...bind, ts: bind.ts + 1 }, blob));
});
await t('密钥由 MASTER_KEY 派生：换主密钥解不开，直接拿主密钥当 AES 密钥也解不开', async () => {
  const blob = await sealExecOutput(key, bind, plain);
  await assert.rejects(openExecOutput(await deriveExecOutputKey(crypto.randomBytes(32)), bind, blob));
  const rawMaster = await globalThis.crypto.subtle.importKey('raw', master, 'AES-GCM', false, ['decrypt']);
  await assert.rejects(openExecOutput(rawMaster, bind, blob));
  // 同一个主密钥每次派生出同一把密钥
  assert.deepEqual(await openExecOutput(await deriveExecOutputKey(master), bind, blob), plain);
});
await t('主密钥长度不对时拒绝派生', async () => {
  await assert.rejects(deriveExecOutputKey(crypto.randomBytes(16)));
});
await t('密文被改动、截短、换掉开头都解不开', async () => {
  const blob = await sealExecOutput(key, bind, plain);
  const flipped = blob.slice();
  flipped[flipped.length - 20] ^= 1;
  await assert.rejects(openExecOutput(key, bind, flipped));
  const badIv = blob.slice();
  badIv[5] ^= 1;
  await assert.rejects(openExecOutput(key, bind, badIv));
  await assert.rejects(openExecOutput(key, bind, blob.subarray(0, blob.length - 1)));
  await assert.rejects(openExecOutput(key, bind, blob.subarray(0, 20)));
  const badMagic = blob.slice();
  badMagic[0] = 0x58;
  await assert.rejects(openExecOutput(key, bind, badMagic));
  await assert.rejects(openExecOutput(key, bind, plain), '没加密的内容不认');
});

console.log('\n保留期限');
await t('输出的保留期限不超过审计的：取短的；审计永久保留时按输出自己的', () => {
  assert.equal(effectiveOutputRetention(30, 90), 30);
  assert.equal(effectiveOutputRetention(30, 7), 7);
  assert.equal(effectiveOutputRetention(30, 30), 30);
  assert.equal(effectiveOutputRetention(30, null), 30);
  assert.equal(effectiveOutputRetention(3650, 1), 1);
});

console.log('\n清理');
/** 内存版存储桶：按 key 升序分页，可以注入故障 */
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
const NOW = TS;
const cutoff = NOW - 30 * DAY;
const old = (i) => execOutputKey(cutoff - DAY - i * 1000, 1000 + i);
const fresh = (i) => execOutputKey(cutoff + i * 1000, 5000 + i);

await t('只删早于期限的，正好等于期限的和更新的留着', async () => {
  const b = makeBucket([old(0), old(1), old(2), execOutputKey(cutoff - 1, 1), fresh(0), fresh(1), execOutputKey(NOW, 9)]);
  const r = await pruneExecOutputs(b.deps, cutoff);
  assert.deepEqual(r, { deleted: 4, more: false, through: cutoff });
  assert.deepEqual([...b.set].sort(), [fresh(0), fresh(1), execOutputKey(NOW, 9)].sort());
  assert.equal(b.calls.list[0].prefix, 'exec/');
});
await t('没有对象、全是新的：什么都不删，through 仍是期限', async () => {
  assert.deepEqual(await pruneExecOutputs(makeBucket([]).deps, cutoff), { deleted: 0, more: false, through: cutoff });
  const b = makeBucket([fresh(0), fresh(1)]);
  assert.deepEqual(await pruneExecOutputs(b.deps, cutoff), { deleted: 0, more: false, through: cutoff });
  assert.equal(b.calls.delete.length, 0);
  assert.equal(b.set.size, 2);
});
await t('audit/ 下的归档和 exec/ 下认不出的对象都不动', async () => {
  const strangers = ['audit/2020/01/01/000000000001-000000000002.jsonl.gz', 'exec/README.txt', 'exec/2020/01/01/whatever.bin', 'exec/2020/01/01/0000000000001-000000000001.bin'];
  const b = makeBucket([...strangers, old(0), old(1), fresh(0)]);
  const r = await pruneExecOutputs(b.deps, cutoff);
  assert.equal(r.deleted, 2);
  assert.deepEqual([...b.set].sort(), [...strangers, fresh(0)].sort());
});
await t('分批删：每批一次 list 一次 delete，碰到第一个新的就停，不再往后列', async () => {
  const olds = Array.from({ length: 25 }, (_, i) => old(i));
  const news = Array.from({ length: 40 }, (_, i) => fresh(i));
  const b = makeBucket([...olds, ...news]);
  const r = await pruneExecOutputs(b.deps, cutoff, { batch: 10, max: 1000 });
  assert.deepEqual(r, { deleted: 25, more: false, through: cutoff });
  assert.deepEqual(b.calls.delete.map((d) => d.length), [10, 10, 5]);
  assert.equal(b.calls.list.length, 3, '第三批里看到新的就停了');
  assert.equal(b.set.size, 40);
});
await t('达到单次上限：more 为真，through 停在最后删掉的那个的 ts（之前的都删了）', async () => {
  const olds = Array.from({ length: 30 }, (_, i) => old(i));
  const b = makeBucket([...olds, fresh(0)]);
  const r = await pruneExecOutputs(b.deps, cutoff, { batch: 10, max: 20 });
  assert.equal(r.deleted, 20);
  assert.equal(r.more, true);
  const left = [...b.set].map(parseExecOutputKey).filter(Boolean).map((k) => k.ts);
  assert.equal(left.length, 11);
  assert.ok(left.every((ts) => ts >= r.through), '留下的都不早于 through');
  assert.ok(r.through < cutoff);
  // 接着再跑一次就删完了
  const again = await pruneExecOutputs(b.deps, cutoff, { batch: 10, max: 20 });
  assert.deepEqual(again, { deleted: 10, more: false, through: cutoff });
  assert.deepEqual([...b.set], [fresh(0)]);
});
await t('上限不是批大小的整数倍：最后一批只取剩下的额度', async () => {
  const b = makeBucket(Array.from({ length: 30 }, (_, i) => old(i)));
  const r = await pruneExecOutputs(b.deps, cutoff, { batch: 10, max: 15 });
  assert.equal(r.deleted, 15);
  assert.equal(r.more, true);
  assert.deepEqual(b.calls.list.map((c) => c.limit), [10, 5]);
});
await t('list 失败：报错，已经删掉的照算', async () => {
  const b = makeBucket(Array.from({ length: 25 }, (_, i) => old(i)), {
    list: (n) => {
      if (n === 2) throw new Error('R2 down');
    },
  });
  const r = await pruneExecOutputs(b.deps, cutoff, { batch: 10, max: 1000 });
  assert.equal(r.deleted, 10);
  assert.equal(r.more, false);
  assert.match(r.error, /读取命令输出列表失败: R2 down/);
  assert.ok(r.through !== null && r.through < cutoff);
  assert.equal(b.set.size, 15);
});
await t('delete 失败：这一批不算删掉，through 不往前走', async () => {
  const b = makeBucket([old(0), old(1), fresh(0)], {
    delete: () => {
      throw new Error('denied');
    },
  });
  const r = await pruneExecOutputs(b.deps, cutoff);
  assert.deepEqual(r, { deleted: 0, more: false, through: null, error: '删除命令输出失败: denied' });
});
await t('batch 或 max 不是正数时什么都不做', async () => {
  const b = makeBucket([old(0)]);
  assert.deepEqual(await pruneExecOutputs(b.deps, cutoff, { batch: 0, max: 10 }), { deleted: 0, more: false, through: null });
  assert.deepEqual(await pruneExecOutputs(b.deps, cutoff, { batch: 10, max: 0 }), { deleted: 0, more: false, through: null });
  assert.equal(b.calls.list.length, 0);
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
