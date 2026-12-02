// 审计归档纯逻辑的单元测试，不需要启动网关。
// 用法：node test/unit-archive.mjs（Node 22.18+ / 23.6+ 直接加载 .ts）
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import {
  archiveAndPrune,
  archiveKey,
  decodeArchive,
  encodeArchive,
  isValidArchiveKey,
  listArchiveObjects,
} from '../src/archive.ts';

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

function makeRow(id, ts, extra = {}) {
  return {
    id,
    ts,
    actor: 'admin',
    action: 'exec',
    connection: 'web-1',
    detail: `echo ${id}`,
    outcome: 'exit=0',
    duration_ms: 42,
    parent_id: null,
    ...extra,
  };
}

/** 构造内存版 ArchiveDeps，可选注入 put / deleteRange 故障 */
function makeMemDeps(initialRows, hooks = {}) {
  let table = initialRows.map((r) => ({ ...r }));
  const store = new Map();
  const putLog = [];
  let putCalls = 0;
  let delCalls = 0;

  const deps = {
    async selectBatch(cutoff, limit) {
      return table
        .filter((r) => r.ts < cutoff)
        .sort((a, b) => a.id - b.id)
        .slice(0, limit)
        .map((r) => ({ ...r }));
    },
    async put(key, body, meta) {
      putCalls++;
      if (hooks.onPut) await hooks.onPut(putCalls, key, body, meta);
      store.set(key, { body: new Uint8Array(body), meta: { ...meta } });
      putLog.push(key);
    },
    async deleteRange(cutoff, minId, maxId) {
      delCalls++;
      if (hooks.onDelete) await hooks.onDelete(delCalls, cutoff, minId, maxId);
      const before = table.length;
      table = table.filter((r) => !(r.ts < cutoff && r.id >= minId && r.id <= maxId));
      return before - table.length;
    },
  };

  return {
    deps,
    store,
    putLog,
    rows: () => table,
  };
}

/** 模拟 R2Bucket.list（支持 prefix、delimiter、limit、cursor、include） */
function makeFakeR2(entries, maxPerCall = 1000) {
  const sorted = [...entries].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  let listCalls = 0;
  return {
    get calls() {
      return listCalls;
    },
    async list(opts = {}) {
      listCalls++;
      const prefix = opts.prefix ?? '';
      const delimiter = opts.delimiter;
      const limit = Math.min(opts.limit ?? 1000, maxPerCall);
      const startIdx = opts.cursor ? Number(opts.cursor) : 0;
      const matching = sorted.filter((o) => o.key.startsWith(prefix));

      if (!delimiter) {
        const slice = matching.slice(startIdx, startIdx + limit);
        const truncated = startIdx + limit < matching.length;
        return {
          objects: slice,
          delimitedPrefixes: [],
          truncated,
          ...(truncated ? { cursor: String(startIdx + limit) } : {}),
        };
      }

      // 带 delimiter 时把前缀归并去重后按字典序分页
      const items = [];
      const seenPrefix = new Set();
      for (const o of matching) {
        const rest = o.key.slice(prefix.length);
        const slash = rest.indexOf(delimiter);
        if (slash >= 0) {
          const p = prefix + rest.slice(0, slash + delimiter.length);
          if (!seenPrefix.has(p)) {
            seenPrefix.add(p);
            items.push({ kind: 'prefix', key: p });
          }
        } else {
          items.push({ kind: 'obj', key: o.key, obj: o });
        }
      }
      const slice = items.slice(startIdx, startIdx + limit);
      const truncated = startIdx + limit < items.length;
      return {
        objects: slice.filter((x) => x.kind === 'obj').map((x) => x.obj),
        delimitedPrefixes: slice.filter((x) => x.kind === 'prefix').map((x) => x.key),
        truncated,
        ...(truncated ? { cursor: String(startIdx + limit) } : {}),
      };
    },
  };
}

console.log('归档 key 与编解码');

await t('archiveKey：按第一条记录的 UTC 日期分目录，id 补零到 12 位', () => {
  // 北京时间已是 2026-01-06 07:59:59，但 UTC 仍是 2026-01-05
  const tsUtc = Date.UTC(2026, 0, 5, 23, 59, 59, 999);
  const rows = [makeRow(7, tsUtc), makeRow(123456, tsUtc + 86_400_000)];
  assert.equal(archiveKey(rows), 'audit/2026/01/05/000000000007-000000123456.jsonl.gz');

  // 即使未排序也取真正的最小/最大 id
  const unsorted = [makeRow(50, Date.UTC(2025, 11, 31, 0, 0, 0)), makeRow(3, tsUtc), makeRow(99, tsUtc)];
  assert.equal(archiveKey(unsorted), 'audit/2025/12/31/000000000003-000000000099.jsonl.gz');

  assert.throws(() => archiveKey([]), /为空/);
});

await t('encodeArchive / decodeArchive：逐字段相等、字段顺序同 ArchiveRow、空数组可往返', async () => {
  const empty = await encodeArchive([]);
  assert.deepEqual(await decodeArchive(empty), []);

  const rows = [
    makeRow(1, 1760000000000, { connection: null, detail: null, outcome: 'ok', duration_ms: null, parent_id: null }),
    makeRow(2, 1760000001000, { action: 'shell.cmd', detail: 'ls -la', outcome: 'cmd', duration_ms: null, parent_id: 1 }),
  ];
  const gz = await encodeArchive(rows);
  const raw = zlib.gunzipSync(gz).toString('utf8');
  const lines = raw.trimEnd().split('\n');
  assert.equal(lines.length, 2);
  assert.deepEqual(Object.keys(JSON.parse(lines[0])), [
    'id',
    'ts',
    'actor',
    'action',
    'connection',
    'detail',
    'outcome',
    'duration_ms',
    'parent_id',
  ]);
  assert.deepEqual(await decodeArchive(gz), rows);
});

await t('含中文、换行、引号、反斜杠与很长 detail 的行能原样还原', async () => {
  const longDetail = '日志前缀：「测试」"引号" \'单引号\' \\反斜杠\\\n第二行\r\n第三行\t制表符 ' + '中a'.repeat(20_000);
  const rows = [
    makeRow(100, Date.UTC(2026, 5, 1, 12, 0, 0), {
      actor: '运维(alice@example.com)/mcp',
      action: 'exec',
      connection: 'prod-中文-1',
      detail: longDetail,
      outcome: 'error 403: 命令命中黑名单 "rm -rf"\n详情见日志',
      duration_ms: 9876,
      parent_id: null,
    }),
    makeRow(101, Date.UTC(2026, 5, 1, 12, 0, 1), {
      action: 'shell.cmd',
      detail: 'echo "hello\nworld" && printf \'你好\\n世界\'',
      outcome: 'cmd',
      duration_ms: null,
      parent_id: 100,
    }),
  ];
  const gz = await encodeArchive(rows);
  const decoded = await decodeArchive(gz);
  assert.deepEqual(decoded, rows);
});

console.log('\narchiveAndPrune 批量归档与故障安全');

await t('正常：5 批全部写进 R2 再删掉，返回条数、对象数与 meta（含 sha256、ts/id 范围）全部准确', async () => {
  const baseTs = Date.UTC(2026, 2, 10, 0, 0, 0);
  const cutoff = baseTs + 100_000;
  // 23 条旧记录（每批 5 条 -> 5 批：5+5+5+5+3）+ 3 条穿插其中的新记录（ts >= cutoff）
  const initial = [];
  for (let i = 1; i <= 23; i++) {
    // 模拟第 3 条是终端子记录，ts 比第 1 条更早，验证 minTs 取全批最小而非首条
    const ts = i === 3 ? baseTs - 5000 : baseTs + i * 1000;
    initial.push(makeRow(i * 2, ts, i === 3 ? { action: 'shell.cmd', parent_id: 2 } : {}));
  }
  initial.push(makeRow(5, cutoff, { action: 'test.new.eq' }));
  initial.push(makeRow(15, cutoff + 5000, { action: 'test.new.gt' }));
  initial.push(makeRow(99, cutoff + 9000, { action: 'test.new.tail' }));

  const mem = makeMemDeps(initial);
  const res = await archiveAndPrune(mem.deps, cutoff, { batch: 5, max: 30 });

  assert.equal(res.error, undefined);
  assert.equal(res.more, false);
  assert.equal(res.archived, 23);
  assert.equal(res.deleted, 23);
  assert.equal(res.objects.length, 5);
  assert.equal(mem.store.size, 5);

  // 新记录一条没被误删
  assert.deepEqual(
    mem.rows().map((r) => r.id),
    [5, 15, 99],
  );

  // 校验每个对象的解码内容与自定义元数据
  const restored = [];
  for (const key of res.objects) {
    const obj = mem.store.get(key);
    assert.ok(obj, key);
    const uncompressed = zlib.gunzipSync(obj.body);
    const expectedSha = crypto.createHash('sha256').update(uncompressed).digest('hex');
    const decoded = await decodeArchive(obj.body);
    assert.equal(obj.meta.sha256, expectedSha);
    assert.equal(obj.meta.rows, String(decoded.length));
    assert.equal(obj.meta.minId, String(Math.min(...decoded.map((r) => r.id))));
    assert.equal(obj.meta.maxId, String(Math.max(...decoded.map((r) => r.id))));
    assert.equal(obj.meta.minTs, String(Math.min(...decoded.map((r) => r.ts))));
    assert.equal(obj.meta.maxTs, String(Math.max(...decoded.map((r) => r.ts))));
    restored.push(...decoded);
  }
  // 第 1 批包含 id=6（ts = baseTs - 5000），验证 minTs 确实捕捉到了最早的 ts
  const firstMeta = mem.store.get(res.objects[0]).meta;
  assert.equal(firstMeta.minTs, String(baseTs - 5000));

  const expectedOld = initial.filter((r) => r.ts < cutoff).sort((a, b) => a.id - b.id);
  assert.deepEqual(restored, expectedOld);
});

await t('put 第 2 批时抛异常：第 1 批已删，第 2 批及以后一条没删，返回 error', async () => {
  const baseTs = Date.UTC(2026, 3, 1, 0, 0, 0);
  const cutoff = baseTs + 100_000;
  const initial = Array.from({ length: 12 }, (_, i) => makeRow(i + 1, baseTs + i * 100));
  const mem = makeMemDeps(initial, {
    onPut(call) {
      if (call === 2) throw new Error('R2 temporary unavailable');
    },
  });

  const res = await archiveAndPrune(mem.deps, cutoff, { batch: 4, max: 20 });
  assert.ok(res.error && res.error.includes('R2 temporary unavailable'), res.error);
  assert.equal(res.archived, 4);
  assert.equal(res.deleted, 4);
  assert.equal(res.objects.length, 1);
  assert.equal(res.more, false);
  // 第 1 批（id 1..4）已删，第 2 批及以后（id 5..12）一条没删
  assert.deepEqual(
    mem.rows().map((r) => r.id),
    [5, 6, 7, 8, 9, 10, 11, 12],
  );
});

await t('deleteRange 抛异常：立即停下并返回 error；重跑处理完剩余且同一批写同一个 key', async () => {
  const baseTs = Date.UTC(2026, 4, 20, 8, 0, 0);
  const cutoff = baseTs + 100_000;
  const initial = Array.from({ length: 9 }, (_, i) => makeRow(i + 1, baseTs + i * 100));
  let failOnce = true;
  const mem = makeMemDeps(initial, {
    onDelete(call) {
      if (call === 2 && failOnce) {
        failOnce = false;
        throw new Error('D1 write timeout');
      }
    },
  });

  const r1 = await archiveAndPrune(mem.deps, cutoff, { batch: 3, max: 20 });
  assert.ok(r1.error && r1.error.includes('D1 write timeout'), r1.error);
  // 第 1 批已归档并删除；第 2 批已归档但删除失败，第 3 批未处理
  assert.equal(r1.archived, 6);
  assert.equal(r1.deleted, 3);
  assert.equal(r1.objects.length, 2);
  assert.deepEqual(
    mem.rows().map((r) => r.id),
    [4, 5, 6, 7, 8, 9],
  );
  const secondKeyBefore = r1.objects[1];

  // 重跑：第 2 批会重新取到并写同一个 key，再删除第 2、3 批
  const r2 = await archiveAndPrune(mem.deps, cutoff, { batch: 3, max: 20 });
  assert.equal(r2.error, undefined);
  assert.equal(r2.archived, 6);
  assert.equal(r2.deleted, 6);
  assert.equal(r2.objects.length, 2);
  assert.equal(r2.objects[0], secondKeyBefore, '重跑同一批必须写同一个 key');
  assert.equal(mem.rows().length, 0);
  // 最终 R2 中只有 3 个唯一对象，没有产生重复归档
  assert.equal(mem.store.size, 3);
});

await t('达到 max 上限时停止且 more 为 true', async () => {
  const baseTs = Date.UTC(2026, 6, 1, 0, 0, 0);
  const cutoff = baseTs + 100_000;
  const initial = Array.from({ length: 12 }, (_, i) => makeRow(i + 1, baseTs + i * 100));
  const mem = makeMemDeps(initial);

  const res = await archiveAndPrune(mem.deps, cutoff, { batch: 4, max: 10 });
  assert.equal(res.error, undefined);
  assert.equal(res.more, true);
  assert.equal(res.archived, 10);
  assert.equal(res.deleted, 10);
  assert.equal(res.objects.length, 3); // 4 + 4 + 2
  assert.deepEqual(
    mem.rows().map((r) => r.id),
    [11, 12],
  );
});

console.log('\n归档 key 校验与倒序列表翻页');

await t('isValidArchiveKey：只放行合法的 audit/*.jsonl.gz，拒绝穿越与非法字符', () => {
  assert.equal(isValidArchiveKey('audit/2026/11/01/000000000001-000000001000.jsonl.gz'), true);
  for (const bad of [
    '',
    'other/2026/11/01/000000000001-000000001000.jsonl.gz',
    'audit/2026/11/01/000000000001.json',
    'audit/2026/../secret.jsonl.gz',
    'audit/2026//01/001.jsonl.gz',
    'audit/2026/./01/001.jsonl.gz',
    'audit/2026/01/a\nb.jsonl.gz',
    'audit/' + 'a'.repeat(260) + '.jsonl.gz',
  ]) {
    assert.equal(isValidArchiveKey(bad), false, bad);
  }
});

await t('listArchiveObjects：新的在前、支持 cursor 翻页、大桶截断时按目录倒序展开且不重不漏', async () => {
  // 1) 普通规模（一次 list 未截断）
  const smallObjs = [
    { key: 'audit/2026/01/01/000000000001-000000000010.jsonl.gz', size: 100, uploaded: new Date(1000), customMetadata: { rows: '10', minId: '1', maxId: '10', minTs: '100', maxTs: '200' } },
    { key: 'audit/2026/02/01/000000000011-000000000020.jsonl.gz', size: 200, uploaded: new Date(2000), customMetadata: { rows: '10', minId: '11', maxId: '20', minTs: '300', maxTs: '400' } },
    { key: 'audit/2026/02/01/note.txt', size: 5, uploaded: new Date(2500) },
    { key: 'audit/2026/03/01/000000000021-000000000030.jsonl.gz', size: 300, uploaded: new Date(3000), customMetadata: { rows: '10', minId: '21', maxId: '30', minTs: '500', maxTs: '600' } },
  ];
  const r2Small = makeFakeR2(smallObjs, 1000);
  const p1 = await listArchiveObjects(r2Small, { limit: 2 });
  assert.equal(r2Small.calls, 1);
  assert.deepEqual(
    p1.items.map((x) => x.key),
    ['audit/2026/03/01/000000000021-000000000030.jsonl.gz', 'audit/2026/02/01/000000000011-000000000020.jsonl.gz'],
  );
  assert.equal(p1.items[0].rows, 10);
  assert.equal(p1.items[0].uploaded, 3000);
  assert.equal(p1.cursor, 'audit/2026/02/01/000000000011-000000000020.jsonl.gz');

  const p2 = await listArchiveObjects(r2Small, { limit: 2, cursor: p1.cursor });
  assert.deepEqual(
    p2.items.map((x) => x.key),
    ['audit/2026/01/01/000000000001-000000000010.jsonl.gz'],
  );
  assert.equal(p2.cursor, null);

  // 2) 大桶模拟（每页上限 4，强行触发多级目录倒序展开与游标剪枝）
  const many = [];
  for (const year of ['2025', '2026']) {
    for (const month of ['01', '02', '03']) {
      for (let d = 1; d <= 3; d++) {
        const id = many.length + 1;
        many.push({
          key: `audit/${year}/${month}/0${d}/${String(id).padStart(12, '0')}-${String(id).padStart(12, '0')}.jsonl.gz`,
          size: 50 + id,
          uploaded: new Date(10000 + id),
          customMetadata: { rows: '1', minId: String(id), maxId: String(id), minTs: String(id * 10), maxTs: String(id * 10) },
        });
      }
    }
  }
  const r2Many = makeFakeR2(many, 4);
  const collected = [];
  let cursor;
  for (;;) {
    const page = await listArchiveObjects(r2Many, { limit: 5, cursor });
    collected.push(...page.items.map((x) => x.key));
    if (!page.cursor) break;
    cursor = page.cursor;
  }
  const expectedDesc = many.map((x) => x.key).reverse();
  assert.deepEqual(collected, expectedDesc);
});

console.log(`\n${passed} 通过，${failures.length} 失败`);
if (failures.length) {
  for (const f of failures) console.log(`  ✗ ${f}`);
  process.exit(1);
}
