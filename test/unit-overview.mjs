// 总览统计纯逻辑与 SQL 的单元测试（使用 Node 24 内置 node:sqlite 内存库）。不需要启动网关。
// 用法：node test/unit-overview.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import {
  AUDIT_TS_SLACK,
  DAY_MS,
  HOUR_MS,
  OUTCOME_NONZERO_EXIT,
  OUTCOME_SQL,
  TOKEN_EXPIRING_SOON_MS,
  baseActor,
  fillBuckets,
  machinesCountSql,
  parseRange,
  rangeWindow,
  recentFailuresSql,
  summarizeWindow,
  sumTotals,
  tokenStatsSql,
  windowStatsSql,
} from '../src/overview.ts';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const MIGRATIONS_DIR = path.join(ROOT, 'migrations');
const MIGRATIONS = fs
  .readdirSync(MIGRATIONS_DIR)
  .filter((f) => f.endsWith('.sql'))
  .sort()
  .map((f) => fs.readFileSync(path.join(MIGRATIONS_DIR, f), 'utf8'));

/** 一次扫描汇总活动和三个排行（同 getOverviewData） */
const summarize = (db, w, useIdBound = true, limit = 5) => summarizeWindow(runAll(db, windowStatsSql(w, useIdBound)), w, limit);

let passed = 0;
const failures = [];
function t(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (e) {
    failures.push(name);
    console.log(`  ✗ ${name}\n    ${String(e.stack || e).split('\n').slice(0, 8).join('\n    ')}`);
  }
}

/** 建一个跑完所有 migrations/*.sql 的内存库 */
function makeDb() {
  const db = new DatabaseSync(':memory:');
  for (const sql of MIGRATIONS) db.exec(sql);
  return db;
}

const runAll = (db, q) => db.prepare(q.sql).all(...q.binds).map((r) => ({ ...r }));
const runOne = (db, q) => {
  const r = db.prepare(q.sql).get(...q.binds);
  return r ? { ...r } : undefined;
};

function insertAudit(db, { ts, actor = 'admin', action = 'exec', connection = 'web-1', detail = 'id', outcome = 'exit=0', parentId = null }) {
  const res = db
    .prepare('INSERT INTO audit (ts, actor, action, connection, detail, outcome, parent_id) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(ts, actor, action, connection, detail, outcome, parentId);
  return Number(res.lastInsertRowid);
}

function insertToken(
  db,
  {
    id,
    name,
    revokedAt = null,
    expiresAt = null,
    maxUses = null,
    useCount = 0,
  },
) {
  db.prepare(
    `INSERT INTO api_tokens (id, name, token_hash, prefix, created_at, created_by, revoked_at, expires_at, max_uses, use_count)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(id, name, `hash_${id}`, 'cfs_xxxx', 1_700_000_000_000, 'admin', revokedAt, expiresAt, maxUses, useCount);
}

// ---------- 纯函数 ----------

console.log('纯函数：parseRange / rangeWindow / baseActor / fillBuckets');

t('parseRange：合法值原样返回，空值或不认识的值当 7d', () => {
  assert.equal(parseRange('24h'), '24h');
  assert.equal(parseRange('7d'), '7d');
  assert.equal(parseRange('30d'), '30d');
  for (const bad of [null, undefined, '', '1d', '90d', '7D', 'all', 'custom']) {
    assert.equal(parseRange(bad), '7d', String(bad));
  }
});

t('rangeWindow：按 UTC 对齐，24h 24 格 / 7d 7 格 / 30d 30 格，最后一格包含 now', () => {
  const samples = [
    Date.UTC(2026, 11, 1, 0, 0, 0, 0),
    Date.UTC(2026, 11, 1, 13, 45, 12, 345),
    Date.UTC(2026, 11, 1, 23, 59, 59, 999),
  ];
  for (const now of samples) {
    for (const [range, expBuckets, expMs] of [
      ['24h', 24, HOUR_MS],
      ['7d', 7, DAY_MS],
      ['30d', 30, DAY_MS],
    ]) {
      const w = rangeWindow(range, now);
      assert.equal(w.buckets, expBuckets);
      assert.equal(w.bucketMs, expMs);
      assert.equal(w.from % expMs, 0, '起点按 UTC 对齐');
      const lastStart = w.from + (w.buckets - 1) * w.bucketMs;
      const lastEnd = lastStart + w.bucketMs;
      assert.ok(lastStart <= now && now < lastEnd, `最后一格 [${lastStart}, ${lastEnd}) 包含 ${now}`);
    }
  }
});

t('baseActor：去掉 /mcp 后缀和 (邮箱) 部分', () => {
  assert.equal(baseActor('a'), 'a');
  assert.equal(baseActor('a/mcp'), 'a');
  assert.equal(baseActor('a(x@y.z)'), 'a');
  assert.equal(baseActor('a(x@y.z)/mcp'), 'a');
  assert.equal(baseActor('admin'), 'admin');
  assert.equal(baseActor('admin(ops@example.com)'), 'admin');
  assert.equal(baseActor('alice@example.com'), 'alice@example.com');
  assert.equal(baseActor('claude-mcp/mcp'), 'claude-mcp');
  assert.equal(baseActor('/mcp'), '/mcp');
});

t('fillBuckets：补齐空格子为 0，忽略越界格子', () => {
  const now = Date.UTC(2026, 11, 1, 12, 30, 0);
  const w = rangeWindow('7d', now);
  const out = fillBuckets(
    [
      { b: -1, ok: 99, fail: 99, running: 99 },
      { b: 0, ok: 3, fail: 1, running: 0 },
      { b: 6, ok: 5, fail: 0, running: 2 },
      { b: 7, ok: 88, fail: 0, running: 0 },
    ],
    w,
  );
  assert.equal(out.length, 7);
  assert.deepEqual(out[0], { t: w.from, ok: 3, fail: 1, running: 0 });
  for (let i = 1; i <= 5; i++) {
    assert.deepEqual(out[i], { t: w.from + i * DAY_MS, ok: 0, fail: 0, running: 0 });
  }
  assert.deepEqual(out[6], { t: w.from + 6 * DAY_MS, ok: 5, fail: 0, running: 2 });
  assert.deepEqual(sumTotals(out), { ok: 8, fail: 1, running: 2 });
});

// ---------- 结果分类与 db.ts 一致性 ----------

console.log('\n结果分类与 src/db.ts 一致性');

t('src/db.ts 直接复用 src/overview.ts 的 OUTCOME_SQL（无重复定义）', () => {
  const dbSrc = fs.readFileSync(path.join(ROOT, 'src', 'db.ts'), 'utf8');
  assert.match(dbSrc, /from '\.\/overview'/);
  assert.ok(!/const OUTCOME_FAILED\s*=/.test(dbSrc), 'src/db.ts 不应另写一份 OUTCOME_FAILED');
  assert.ok(!/const OUTCOME_SQL\s*[:=]/.test(dbSrc), 'src/db.ts 不应另写一份 OUTCOME_SQL');
});

t('成功、失败、进行中的分类和 OUTCOME_SQL 逐条相等', () => {
  const db = makeDb();
  const now = Date.UTC(2026, 11, 1, 15, 0, 0);
  const w = rangeWindow('7d', now);
  const samples = [
    // 成功类
    { action: 'exec', outcome: 'exit=0' },
    { action: 'exec', outcome: 'exit=0 truncated' },
    { action: 'conn.create', outcome: 'ok' },
    { action: 'test', outcome: 'ok 120ms' },
    { action: 'trust-host', outcome: 'added' },
    { action: 'trust-host', outcome: 'exists' },
    { action: 'download', outcome: 'started size=1024' },
    { action: 'shell', outcome: 'exit=0 in=10 out=20 cmds=1' },
    { action: 'shell', outcome: 'exit=130 in=10 out=20 cmds=1' }, // 终端 Ctrl-C 退出不算失败
    { action: 'shell', outcome: 'closed by admin in=1 out=2 cmds=0' },
    { action: 'audit.export', outcome: 'rows=50' },
    // 命令跑完了，退出码不是 0 也不算失败
    { action: 'exec', outcome: 'exit=1' },
    { action: 'exec', outcome: 'exit=127 truncated' },
    { action: 'exec', outcome: 'exit=null' },
    // 失败类
    { action: 'exec', outcome: 'timeout' },
    { action: 'exec', outcome: 'abnormal' },
    { action: 'exec', outcome: 'error 403: 命令命中黑名单，拒绝执行' },
    { action: 'exec', outcome: 'error: unexpected disconnect' },
    { action: 'conn.delete', outcome: 'missing' },
    { action: 'shell', outcome: 'exit=0 in=5 out=10 cmds=1 cmd-audit-failed' },
    // 进行中
    { action: 'exec', outcome: 'started' },
    { action: 'audit.export', outcome: 'started' },
    // NULL outcome（三类都不算）
    { action: 'exec', outcome: null },
  ];
  samples.forEach((s, i) => insertAudit(db, { ts: now - (samples.length - i) * 1000, ...s }));

  // 直接用 OUTCOME_SQL 分别数三类
  const direct = (cond) =>
    Number(
      db.prepare(`SELECT COUNT(*) AS n FROM audit WHERE parent_id IS NULL AND ts >= ? AND ts < ? AND ${cond}`).get(w.from, w.from + w.buckets * w.bucketMs).n,
    );
  const expOk = direct(OUTCOME_SQL.success);
  const expFail = direct(OUTCOME_SQL.failure);
  const expRun = direct(OUTCOME_SQL.running);

  assert.equal(expOk, 14);
  assert.equal(expFail, 6);
  assert.equal(expRun, 2);

  // 用 overview.ts 的 windowStatsSql 汇总
  const buckets = summarize(db, w).activity;
  const totals = sumTotals(buckets);
  assert.deepEqual(totals, { ok: expOk, fail: expFail, running: expRun });

  // recentFailures 的条数也与失败数一致（<=10）
  const rf = runAll(db, recentFailuresSql(w, 20));
  assert.equal(rf.length, expFail);
  db.close();
});

// ---------- 子记录、格子对齐、范围外过滤 ----------

console.log('\n子记录排除、格子对齐与范围过滤');

t('子记录（parent_id IS NOT NULL）不算进活动、排行和最近失败', () => {
  const db = makeDb();
  const now = Date.UTC(2026, 11, 1, 10, 15, 0);
  const w = rangeWindow('24h', now);

  const shellId = insertAudit(db, {
    ts: now - 30_000,
    actor: 'admin',
    action: 'shell',
    connection: 'prod-1',
    detail: '交互式终端 80x24',
    outcome: 'exit=0 in=5 out=20 cmds=2',
  });
  // 插两条终端命令子记录（其中一条故意写成 error 开头验证不会被算成失败）
  insertAudit(db, { ts: now - 25_000, actor: 'admin', action: 'shell.cmd', connection: 'prod-1', detail: 'ls', outcome: 'cmd', parentId: shellId });
  insertAudit(db, { ts: now - 20_000, actor: 'admin', action: 'shell.cmd', connection: 'prod-1', detail: 'bad', outcome: 'error: child', parentId: shellId });

  const sum = summarize(db, w);
  const buckets = sum.activity;
  assert.equal(buckets.length, 24);
  assert.deepEqual(sumTotals(buckets), { ok: 1, fail: 0, running: 0 });
  assert.deepEqual(sum.topMachines, [{ name: 'prod-1', count: 1, fail: 0 }]);
  assert.deepEqual(sum.topActors, [{ name: 'admin', count: 1, fail: 0 }]);
  assert.deepEqual(sum.topActions, [{ action: 'shell', count: 1 }]);
  assert.deepEqual(runAll(db, recentFailuresSql(w)), []);
  db.close();
});

t('任务：数里面的步骤不数任务本身；步骤按自己的时间算；窗口前开的任务里、落在窗口内的步骤也算', () => {
  const db = makeDb();
  const now = Date.UTC(2026, 11, 2, 10, 15, 0);
  const w = rangeWindow('24h', now);

  // 窗口里开的任务：三步，一步失败（超时），一步被拒绝
  const runId = insertAudit(db, { ts: now - 60_000, actor: 'cli', action: 'run', connection: 'web-1', detail: '升级', outcome: 'started' });
  insertAudit(db, { ts: now - 50_000, actor: 'cli', action: 'exec', connection: 'web-1', outcome: 'exit=0', parentId: runId });
  insertAudit(db, { ts: now - 40_000, actor: 'cli', action: 'exec', connection: 'web-1', outcome: 'timeout', parentId: runId });
  insertAudit(db, { ts: now - 30_000, actor: 'cli', action: 'read-file', connection: 'web-1', outcome: 'error 403: 命令未命中白名单，拒绝执行', parentId: runId });
  // 窗口开始前 2 小时开的任务：一步在窗口前（不算），一步在窗口里（算）
  const early = insertAudit(db, { ts: w.from - 2 * HOUR_MS, actor: 'cli', action: 'run', connection: 'db-1', outcome: 'steps=2 failed=0 denied=0' });
  insertAudit(db, { ts: w.from - HOUR_MS, actor: 'cli', action: 'exec', connection: 'db-1', outcome: 'exit=0', parentId: early });
  const inWin = insertAudit(db, { ts: w.from + HOUR_MS, actor: 'cli', action: 'exec', connection: 'db-1', outcome: 'error 502: 连接失败', parentId: early });
  // 普通的顶层记录照常算
  insertAudit(db, { ts: now - 20_000, actor: 'admin', action: 'conn.update', connection: 'web-1', outcome: 'ok' });

  for (const bound of [true, false]) {
    const sum = summarize(db, w, bound);
    assert.deepEqual(sumTotals(sum.activity), { ok: 2, fail: 3, running: 0 }, `useIdBound=${bound}`);
    assert.deepEqual(sum.topActions, [
      { action: 'exec', count: 3 },
      { action: 'conn.update', count: 1 },
      { action: 'read-file', count: 1 },
    ]);
    assert.ok(!sum.topActions.some((a) => a.action === 'run'), '任务本身不算');
    assert.deepEqual(sum.topMachines, [
      { name: 'web-1', count: 4, fail: 2 },
      { name: 'db-1', count: 1, fail: 1 },
    ]);
    const rf = runAll(db, recentFailuresSql(w, 10, bound));
    assert.deepEqual(
      rf.map((r) => [r.action, r.parent_id]),
      [
        ['exec', early],
        ['read-file', runId],
        ['exec', runId],
      ],
      '按 id 倒序',
    );
    assert.equal(rf[0].id, inWin);
  }
  db.close();
});

t('任务的结果分类：结束后有失败或被拒绝的步骤算失败，全部成功算成功，进行中算进行中', () => {
  const db = makeDb();
  const now = Date.UTC(2026, 11, 2, 10, 15, 0);
  const rows = [
    ['steps=3 failed=0 denied=0', 'success'],
    ['steps=3 failed=0 denied=0 idle', 'success'],
    ['steps=12 failed=10 denied=0', 'failure'],
    ['steps=3 failed=0 denied=2 expired', 'failure'],
    ['steps=0 failed=0 denied=0', 'success'],
    // 非零退出不算失败
    ['steps=4 failed=0 denied=0 nonzero=2', 'success'],
    ['steps=4 failed=0 denied=0 nonzero=2 idle', 'success'],
    ['steps=4 failed=1 denied=0 nonzero=2', 'failure'],
    ['steps=3 failed=0 denied=2 nonzero=1 expired', 'failure'],
    ['started', 'running'],
  ];
  rows.forEach(([outcome], i) => insertAudit(db, { ts: now - i * 1000, action: 'run', outcome }));
  const cls = (outcome) =>
    Object.entries(OUTCOME_SQL)
      .filter(([, cond]) => db.prepare(`SELECT COUNT(*) AS n FROM audit WHERE outcome = ? AND ${cond}`).get(outcome).n > 0)
      .map(([k]) => k);
  for (const [outcome, want] of rows) assert.deepEqual(cls(outcome), [want], outcome);
  db.close();
});

t('非零退出：命令跑完、退出码不是 0 的才算，exit=0 和网关层面的失败都不算', () => {
  const db = makeDb();
  const rows = [
    ['exit=1', true],
    ['exit=2', true],
    ['exit=127 truncated', true],
    ['exit=null', true],
    ['exit=KILL', true],
    ['exit=0', false],
    ['exit=0 truncated', false],
    ['timeout', false],
    ['abnormal', false],
    ['error 403: 命令命中黑名单，拒绝执行', false],
    ['error 502: 连接失败', false],
    ['started', false],
  ];
  rows.forEach(([outcome], i) => insertAudit(db, { ts: 1000 + i, action: 'exec', outcome }));
  for (const [outcome, want] of rows) {
    const n = db.prepare(`SELECT COUNT(*) AS n FROM audit WHERE outcome = ? AND ${OUTCOME_NONZERO_EXIT}`).get(outcome).n;
    assert.equal(n > 0, want, outcome);
  }
  db.close();
});

t('24h 正好 24 格，7d 正好 7 格；早于 from 和晚于窗口结束的记录都不算', () => {
  const db = makeDb();
  const now = Date.UTC(2026, 11, 1, 14, 20, 0);
  const w24 = rangeWindow('24h', now);
  const w7 = rangeWindow('7d', now);
  const w30 = rangeWindow('30d', now);

  // 早于 7d 窗口的记录
  insertAudit(db, { ts: w7.from - 1, actor: 'old', action: 'exec', connection: 'old-m', outcome: 'exit=0' });
  // 7d 第一格（早于 24h）
  insertAudit(db, { ts: w7.from + 1000, actor: 'day0', action: 'exec', connection: 'web-1', outcome: 'exit=0' });
  // 24h 第一格起点（正好等于 w24.from）
  insertAudit(db, { ts: w24.from, actor: 'h0', action: 'exec', connection: 'web-1', outcome: 'abnormal' });
  // 24h 最后一格（包含 now）
  insertAudit(db, { ts: now, actor: 'now', action: 'download', connection: 'web-2', outcome: 'started size=10' });
  // 晚于 24h 和 7d 窗口结束的记录（未来时间，范围外）
  insertAudit(db, { ts: w7.from + 7 * DAY_MS, actor: 'future', action: 'exec', connection: 'web-3', outcome: 'exit=0' });

  const b24 = summarize(db, w24).activity;
  assert.equal(b24.length, 24);
  assert.deepEqual(b24[0], { t: w24.from, ok: 0, fail: 1, running: 0 });
  assert.deepEqual(b24[23], { t: w24.from + 23 * HOUR_MS, ok: 1, fail: 0, running: 0 });
  assert.deepEqual(sumTotals(b24), { ok: 1, fail: 1, running: 0 });

  const b7 = summarize(db, w7).activity;
  assert.equal(b7.length, 7);
  assert.deepEqual(b7[0], { t: w7.from, ok: 1, fail: 0, running: 0 });
  assert.deepEqual(sumTotals(b7), { ok: 2, fail: 1, running: 0 });

  const b30 = summarize(db, w30).activity;
  assert.equal(b30.length, 30);
  assert.deepEqual(sumTotals(b30), { ok: 3, fail: 1, running: 0 });
  db.close();
});

// ---------- 排行与合并 ----------

console.log('\n排行、baseActor 合并与最近失败截断');

t('排行里 a、a/mcp、a(x@y.z)、a(x@y.z)/mcp 合并成同一个身份', () => {
  const db = makeDb();
  const now = Date.UTC(2026, 11, 1, 12, 0, 0);
  const w = rangeWindow('7d', now);

  insertAudit(db, { ts: now - 5000, actor: 'a', action: 'exec', connection: 'm1', outcome: 'exit=0' });
  insertAudit(db, { ts: now - 4000, actor: 'a/mcp', action: 'exec', connection: 'm1', outcome: 'error 412: 主机公钥未登记' });
  insertAudit(db, { ts: now - 3000, actor: 'a(x@y.z)', action: 'download', connection: 'm2', outcome: 'started size=1' });
  insertAudit(db, { ts: now - 2000, actor: 'a(x@y.z)/mcp', action: 'exec', connection: null, outcome: 'timeout' });
  insertAudit(db, { ts: now - 1000, actor: 'b', action: 'exec', connection: 'm2', outcome: 'exit=0' });

  const sum = summarize(db, w);
  const actors = sum.topActors;
  assert.deepEqual(actors, [
    { name: 'a', count: 4, fail: 2 },
    { name: 'b', count: 1, fail: 0 },
  ]);

  // connection 为空的不计入 topMachines
  const machines = sum.topMachines;
  assert.deepEqual(machines, [
    { name: 'm1', count: 2, fail: 1 },
    { name: 'm2', count: 2, fail: 0 },
  ]);

  const actions = sum.topActions;
  assert.deepEqual(actions, [
    { action: 'exec', count: 4 },
    { action: 'download', count: 1 },
  ]);
  db.close();
});

t('recentFailures：最多 10 条、按 id 倒序、不带 detail、outcome 截断到 200 字', () => {
  const db = makeDb();
  const now = Date.UTC(2026, 11, 1, 12, 0, 0);
  const w = rangeWindow('7d', now);
  const longErr = 'error 502: ' + 'x'.repeat(300);

  for (let i = 1; i <= 12; i++) {
    insertAudit(db, {
      ts: now - (13 - i) * 1000,
      actor: `u${i}`,
      action: 'exec',
      connection: i % 2 === 0 ? `m${i}` : null,
      detail: 'SECRET_LONG_DETAIL_SHOULD_NOT_APPEAR',
      outcome: i === 12 ? longErr : `error 500: fail-${i}`,
    });
  }

  const rows = runAll(db, recentFailuresSql(w, 10));
  assert.equal(rows.length, 10);
  assert.equal(rows[0].actor, 'u12');
  assert.equal(rows[9].actor, 'u3');
  assert.equal(rows[0].outcome.length, 200);
  assert.equal(rows[0].outcome, longErr.slice(0, 200));
  assert.equal('detail' in rows[0], false);
  db.close();
});

// ---------- 机器与令牌统计 ----------

console.log('\n机器数与令牌统计');

t('空库时 machinesCount 和 tokenStats 全为 0（不是 null）', () => {
  const db = makeDb();
  const now = Date.UTC(2026, 11, 1, 12, 0, 0);
  assert.equal(Number(runOne(db, machinesCountSql()).total), 0);
  assert.deepEqual(Object.assign({}, runOne(db, tokenStatsSql(now))), {
    active: 0,
    expiringSoon: 0,
    nearLimit: 0,
    exhausted: 0,
    expired: 0,
    revoked: 0,
  });
  db.close();
});

t('令牌统计：有效、7 天内到期、快用完（80%）、用完、已过期、已吊销各造一个，数对', () => {
  const db = makeDb();
  const now = Date.UTC(2026, 11, 1, 12, 0, 0);

  // 1. 普通有效（30 天后到期、用量 79% 不算快用完）
  insertToken(db, { id: 't_ok', name: 'normal', expiresAt: now + 30 * DAY_MS, maxUses: 100, useCount: 79 });
  // 2. 7 天内到期（正好 7 天边界，仍有效）
  insertToken(db, { id: 't_soon', name: 'soon', expiresAt: now + TOKEN_EXPIRING_SOON_MS });
  // 3. 快用完（正好 80%，仍有效）
  insertToken(db, { id: 't_near', name: 'near', maxUses: 10, useCount: 8 });
  // 4. 已用完（即使 3 天后到期也不算有效 / 即将到期 / 快用完）
  insertToken(db, { id: 't_exh', name: 'exhausted', expiresAt: now + 3 * DAY_MS, maxUses: 10, useCount: 10 });
  // 5. 已过期（正好 <= now；即使次数用完也归已过期）
  insertToken(db, { id: 't_exp', name: 'expired', expiresAt: now, maxUses: 10, useCount: 10 });
  // 6. 已吊销（即使同时过期和用完，也只归已吊销）
  insertToken(db, { id: 't_rev', name: 'revoked', revokedAt: now - 1000, expiresAt: now - 500, maxUses: 10, useCount: 10 });

  const stats = Object.assign({}, runOne(db, tokenStatsSql(now)));
  assert.deepEqual(stats, {
    active: 3, // normal + soon + near
    expiringSoon: 1, // soon
    nearLimit: 1, // near
    exhausted: 1, // exhausted
    expired: 1, // expired
    revoked: 1, // revoked
  });
  db.close();
});

// ---------- id 边界 ----------

console.log('\nid 边界与索引计划');

t('id 边界：ts 与 id 同序时，带边界和不带边界的查询结果完全一致且走 audit_top 索引', () => {
  const db = makeDb();
  const now = Date.UTC(2026, 11, 1, 12, 0, 0);
  const w = rangeWindow('7d', now);

  // 1) 早于 from - slack 的大量历史记录（带一些终端子记录）
  for (let i = 0; i < 40; i++) {
    const ts = w.from - AUDIT_TS_SLACK - (40 - i) * 60_000;
    const id = insertAudit(db, {
      ts,
      actor: i % 2 === 0 ? 'old-a' : 'old-b/mcp',
      action: i % 3 === 0 ? 'shell' : 'exec',
      connection: `old-${i % 3}`,
      outcome: i % 5 === 0 ? 'error 500: old' : 'exit=0',
    });
    if (i % 3 === 0) {
      insertAudit(db, { ts: ts + 500, actor: 'old-a', action: 'shell.cmd', connection: `old-${i % 3}`, outcome: 'cmd', parentId: id });
    }
  }
  // 2) 在 [from - slack, from) 余量区间内的记录（应被 ts >= from 过滤掉）
  for (let i = 0; i < 10; i++) {
    insertAudit(db, {
      ts: w.from - AUDIT_TS_SLACK + (i + 1) * 30_000,
      actor: 'slack-user',
      action: 'exec',
      connection: 'slack-m',
      outcome: 'error 502: slack',
    });
  }
  // 3) 在窗口 [from, now] 内的记录（含轻微时钟抖动，在 slack 范围内）
  const actors = ['alice', 'alice/mcp', 'alice(a@b.c)', 'bob', 'carol(c@d.e)/mcp', 'dave', 'erin', 'frank'];
  const actions = ['exec', 'download', 'upload', 'shell', 'test', 'probe', 'mkdirp'];
  for (let i = 0; i < 60; i++) {
    const jitter = (i % 3 - 1) * 5_000;
    const ts = Math.max(w.from, Math.min(now, w.from + Math.floor((i / 60) * (now - w.from)) + jitter));
    const action = actions[i % actions.length];
    const outcome = i % 7 === 0 ? `error 403: denied-${i}` : i % 11 === 0 ? 'started' : action === 'shell' ? 'exit=130 in=1 out=2 cmds=1' : 'exit=0';
    const id = insertAudit(db, {
      ts,
      actor: actors[i % actors.length],
      action,
      connection: i % 9 === 0 ? null : `srv-${i % 6}`,
      outcome,
    });
    if (action === 'shell') {
      insertAudit(db, { ts: ts + 100, actor: actors[i % actors.length], action: 'shell.cmd', connection: `srv-${i % 6}`, outcome: 'cmd', parentId: id });
    }
  }

  // 逐一比较带 id 边界与不带 id 边界的结果
  assert.deepEqual(summarize(db, w, true), summarize(db, w, false));
  assert.deepEqual(runAll(db, recentFailuresSql(w, 10, true)), runAll(db, recentFailuresSql(w, 10, false)));

  // 确认查询计划确实走 audit_top + audit_ts，且 recentFailures 不用 temp B-tree 排序
  for (const [name, q] of [
    ['windowStats', windowStatsSql(w, true)],
    ['recentFailures', recentFailuresSql(w, 10, true)],
  ]) {
    const plan = db
      .prepare('EXPLAIN QUERY PLAN ' + q.sql)
      .all(...q.binds)
      .map((r) => String(r.detail))
      .join('\n');
    assert.match(plan, /USING INDEX audit_top/, `${name} 应走 audit_top 索引:\n${plan}`);
    assert.match(plan, /USING INDEX audit_ts/, `${name} 的边界子查询应走 audit_ts 索引:\n${plan}`);
    // 任务记录走 audit_run 部分索引，不再扫一遍顶层记录
    assert.match(plan, /USING INDEX audit_run/, `${name} 找任务应走 audit_run 索引:\n${plan}`);
    if (name === 'recentFailures') {
      // 顶层那段沿 audit_top 按 id 倒序扫、不额外排序；任务步骤那段条数少，可以排序
      const left = plan.split('\nRIGHT')[0];
      assert.ok(!/USE TEMP B-TREE FOR ORDER BY/.test(left), `recentFailures 的顶层记录不应额外排序:\n${plan}`);
    }
  }
  db.close();
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
