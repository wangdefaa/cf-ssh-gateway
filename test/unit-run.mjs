// 任务（src/run.ts）纯逻辑的单元测试：能不能挂步骤、自动结束的时间、结果的格式。不需要启动网关。
// 用法：node test/unit-run.mjs
import assert from 'node:assert/strict';
import {
  RUN_IDLE_MS,
  RUN_MAX_MS,
  RUN_MAX_STEPS,
  RUN_PURPOSE_MAX,
  parseRunOutcome,
  runDeadline,
  runDuration,
  runOutcome,
  runOverdue,
  runPurpose,
  runRejects,
} from '../src/run.ts';
import { RUN_SPAN_MS } from '../src/overview.ts';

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
const run = (over = {}) => ({
  id: 7,
  ts: T0,
  actor: 'laptop',
  action: 'run',
  connection: 'web-1',
  outcome: 'started',
  last_ts: null,
  steps: 0,
  ...over,
});

t('时限：空闲 15 分钟、最长 4 小时、最多 500 步；总览往前找任务的时长和最长时长一致', () => {
  assert.equal(RUN_IDLE_MS, 15 * 60_000);
  assert.equal(RUN_MAX_MS, 4 * 3_600_000);
  assert.equal(RUN_MAX_STEPS, 500);
  assert.equal(RUN_SPAN_MS, RUN_MAX_MS);
});

t('能挂：同一个身份、同一台机器、还在进行、没超时、步数没满', () => {
  assert.equal(runRejects(run(), 'laptop', 'web-1', T0 + 1000), null);
  assert.equal(runRejects(run({ last_ts: T0 + 10 * 60_000, steps: 3 }), 'laptop', 'web-1', T0 + 20 * 60_000), null);
});

t('不存在、不是任务、不是这个身份开的：一律 404，不透露别人的任务', () => {
  for (const [r, actor] of [
    [null, 'laptop'],
    [run({ action: 'exec' }), 'laptop'],
    [run(), 'laptop/mcp'],
    [run(), 'other'],
  ]) {
    const bad = runRejects(r, actor, 'web-1', T0);
    assert.equal(bad.status, 404, JSON.stringify(r));
    assert.equal(bad.error, '任务不存在，或者不是这个身份开的');
  }
});

t('换机器、已结束、空闲超时、超过总时长、步数满了：409，原因各不相同', () => {
  assert.deepEqual(runRejects(run(), 'laptop', 'db-1', T0), { status: 409, error: '任务是在 web-1 上开的，不能用在 db-1 上' });
  assert.deepEqual(runRejects(run({ outcome: 'steps=1 failed=0 denied=0' }), 'laptop', 'web-1', T0), {
    status: 409,
    error: '任务已经结束，请重新开一个',
  });
  assert.match(runRejects(run(), 'laptop', 'web-1', T0 + RUN_IDLE_MS).error, /空闲超过 15 分钟/);
  // 一直有步骤，空闲不到期，但总时长到了
  const busy = run({ last_ts: T0 + RUN_MAX_MS - 60_000 });
  assert.equal(runRejects(busy, 'laptop', 'web-1', T0 + RUN_MAX_MS - 1), null);
  assert.match(runRejects(busy, 'laptop', 'web-1', T0 + RUN_MAX_MS).error, /超过 4 小时/);
  assert.match(runRejects(run({ steps: RUN_MAX_STEPS }), 'laptop', 'web-1', T0).error, /最多 500 步/);
});

t('自动结束的时间：空闲从最后一步算（没有步骤从开任务算），和总时长取早的', () => {
  assert.deepEqual(runDeadline(run()), { at: T0 + RUN_IDLE_MS, reason: 'idle' });
  assert.deepEqual(runDeadline(run({ last_ts: T0 + 60_000 })), { at: T0 + 60_000 + RUN_IDLE_MS, reason: 'idle' });
  assert.deepEqual(runDeadline(run({ last_ts: T0 + RUN_MAX_MS - 1000 })), { at: T0 + RUN_MAX_MS, reason: 'expired' });
  assert.equal(runOverdue(run(), T0 + RUN_IDLE_MS - 1), false);
  assert.equal(runOverdue(run(), T0 + RUN_IDLE_MS), true);
  assert.equal(runOverdue(run({ outcome: 'steps=0 failed=0 denied=0 idle' }), T0 + RUN_MAX_MS), false, '已经结束的不算');
});

t('结果的格式：主动结束不带后缀，自动结束带 idle / expired；能原样解析回来；早先没有 nonzero 的也能解析', () => {
  assert.equal(runOutcome({ steps: 3, failed: 1, denied: 0, nonzero: 2 }, 'end'), 'steps=3 failed=1 denied=0 nonzero=2');
  assert.equal(runOutcome({ steps: 0, failed: 0, denied: 0, nonzero: 0 }, 'idle'), 'steps=0 failed=0 denied=0 nonzero=0 idle');
  assert.deepEqual(parseRunOutcome('steps=12 failed=0 denied=2 nonzero=5 expired'), {
    steps: 12,
    failed: 0,
    denied: 2,
    nonzero: 5,
    reason: 'expired',
  });
  assert.deepEqual(parseRunOutcome('steps=3 failed=1 denied=0 nonzero=1'), { steps: 3, failed: 1, denied: 0, nonzero: 1, reason: 'end' });
  // 早先写下的汇总
  assert.deepEqual(parseRunOutcome('steps=12 failed=0 denied=2 expired'), { steps: 12, failed: 0, denied: 2, nonzero: 0, reason: 'expired' });
  assert.deepEqual(parseRunOutcome('steps=3 failed=1 denied=0'), { steps: 3, failed: 1, denied: 0, nonzero: 0, reason: 'end' });
  for (const c of [
    { steps: 4, failed: 0, denied: 0, nonzero: 2 },
    { steps: 7, failed: 1, denied: 3, nonzero: 0 },
  ]) {
    for (const reason of ['end', 'idle', 'expired']) assert.deepEqual(parseRunOutcome(runOutcome(c, reason)), { ...c, reason });
  }
  for (const bad of [
    'started',
    'exit=0',
    'steps=1 failed=0',
    'steps=1 failed=0 denied=0 later',
    'steps=1 failed=0 denied=0 nonzero=',
    'steps=1 failed=0 denied=0 idle nonzero=1',
    null,
    3,
  ]) {
    assert.equal(parseRunOutcome(bad), null);
  }
});

t('时长：主动结束算到这一刻；空闲结束算到最后一步做完；超时就是总时长', () => {
  const r = { ts: T0 };
  assert.equal(runDuration(r, 'end', T0 + 5000, T0 + 3000), 5000);
  assert.equal(runDuration(r, 'idle', T0 + RUN_IDLE_MS + 9000, T0 + 9000), 9000);
  assert.equal(runDuration(r, 'idle', T0 + RUN_IDLE_MS, null), 0, '没有步骤');
  assert.equal(runDuration(r, 'expired', T0 + RUN_MAX_MS + 5, T0 + 100), RUN_MAX_MS);
});

t('有步骤还在跑时不算空闲：长命令、后台命令跑到一半任务不结束，只看总时长', () => {
  const T = 1_700_000_000_000;
  // 一步在 T+1 分钟开始、还没结束（last_ts 就是它的开始时间），现在过去了 40 分钟
  const running = { ts: T, last_ts: T + 60_000, busy: 1, outcome: 'started' };
  assert.deepEqual(runDeadline(running), { at: T + RUN_MAX_MS, reason: 'expired' });
  assert.equal(runOverdue(running, T + 40 * 60_000), false);
  assert.equal(runOverdue(running, T + RUN_MAX_MS), true);
  // 它跑完了（last_ts 是做完的时间）：空闲从做完那一刻算起
  const done = { ts: T, last_ts: T + 41 * 60_000, busy: 0, outcome: 'started' };
  assert.deepEqual(runDeadline(done), { at: T + 41 * 60_000 + RUN_IDLE_MS, reason: 'idle' });
  assert.equal(runOverdue(done, T + 41 * 60_000 + RUN_IDLE_MS - 1), false);
  assert.equal(runOverdue(done, T + 41 * 60_000 + RUN_IDLE_MS), true);
  const state = { id: 1, ts: T, actor: 'ci', action: 'run', connection: 'web', outcome: 'started', last_ts: T + 60_000, steps: 1, busy: 1 };
  assert.equal(runRejects(state, 'ci', 'web', T + 40 * 60_000), null);
  assert.equal(runRejects({ ...state, busy: 0 }, 'ci', 'web', T + 40 * 60_000)?.status, 409);
});

t('吊销后同名重发的令牌不继承旧任务：比令牌签发时间早开的任务当不存在', () => {
  const T = 1_700_000_000_000;
  const state = { id: 1, ts: T, actor: 'ci', action: 'run', connection: 'web', outcome: 'started', last_ts: null, steps: 0 };
  assert.equal(runRejects(state, 'ci', 'web', T + 1000, T - 1), null);
  assert.equal(runRejects(state, 'ci', 'web', T + 1000, T), null);
  assert.deepEqual(runRejects(state, 'ci', 'web', T + 1000, T + 1), { status: 404, error: '任务不存在，或者不是这个身份开的' });
  // 没有签发时间的身份（管理 token、Worker Secret 里的令牌、SSO）不受影响
  assert.equal(runRejects(state, 'ci', 'web', T + 1000), null);
});

t('目的：空白合成一个、去掉首尾；空的当没写；太长截到 120 字', () => {
  assert.equal(runPurpose('  升级\n  nginx\t到 1.27 '), '升级 nginx 到 1.27');
  assert.equal(runPurpose('   '), undefined);
  assert.equal(runPurpose(undefined), undefined);
  assert.equal(runPurpose('长'.repeat(RUN_PURPOSE_MAX + 30)).length, RUN_PURPOSE_MAX);
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
