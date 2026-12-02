// token 使用范围的单元测试：机器范围、机器名单和 token 名单的叠加、文件接口开关。不需要启动网关。
// 用法：node test/unit-scope.mjs（Node 22.18+ / 23.6+ 直接加载 .ts）
import assert from 'node:assert/strict';
import {
  checkCommandPolicies,
  fileAccessDenied,
  filterByScope,
  scopeAllows,
  scopeDenied,
  scopeFromRow,
} from '../src/scope.ts';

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

const NONE = { whitelist: [], blacklist: [] };
const scope = (connections, wl = [], bl = []) => ({ connections, commandWhitelist: wl, commandBlacklist: bl });
const row = (connections, wl = '[]', bl = '[]') => ({ connections, command_whitelist: wl, command_blacklist: bl });

console.log('从数据库还原范围');
t('NULL 是全部机器，[] 是一台都不能访问，两者不混', () => {
  assert.equal(scopeFromRow(row(null)).connections, null);
  assert.deepEqual(scopeFromRow(row('[]')).connections, []);
  assert.deepEqual(scopeFromRow(row('["a","b"]')).connections, ['a', 'b']);
});
t('名单原样读出', () => {
  const s = scopeFromRow(row(null, '["^echo\\\\s"]', '["^rm\\\\s","sudo"]'));
  assert.deepEqual(s, { connections: null, commandWhitelist: ['^echo\\s'], commandBlacklist: ['^rm\\s', 'sudo'] });
});
t('读不懂的列一律按「一台都不能访问」处理，不会放行', () => {
  const nothing = { connections: [], commandWhitelist: [], commandBlacklist: [] };
  for (const bad of ['', 'not json', '{}', '"a"', '[1,2]', '[null]', 'null', '["a",3]']) {
    assert.deepEqual(scopeFromRow(row(bad)), nothing, `connections=${bad}`);
    assert.deepEqual(scopeFromRow(row(null, bad)), nothing, `whitelist=${bad}`);
    assert.deepEqual(scopeFromRow(row('["a"]', '[]', bad)), nothing, `blacklist=${bad}`);
  }
  assert.deepEqual(scopeFromRow({ connections: null }), nothing, '缺列');
  assert.deepEqual(scopeFromRow({ command_whitelist: '[]', command_blacklist: '[]' }), nothing, '缺 connections 列不能当成全部');
  assert.deepEqual(scopeFromRow({ connections: null, command_whitelist: null, command_blacklist: '[]' }), nothing);
  // 每次都是新对象，改了一个不会污染下一个
  const a = scopeFromRow(row('oops'));
  a.connections.push('x');
  assert.deepEqual(scopeFromRow(row('oops')).connections, []);
});

console.log('\n机器范围');
t('没有范围（管理员、静态 token）不受限', () => {
  for (const s of [undefined, null]) {
    assert.equal(scopeAllows(s, 'any'), true);
    assert.equal(scopeDenied(s, 'any'), null);
    assert.deepEqual(filterByScope(s, [{ name: 'a' }, { name: 'b' }]), [{ name: 'a' }, { name: 'b' }]);
  }
});
t('connections 为 null：全部机器', () => {
  assert.equal(scopeAllows(scope(null), 'web-1'), true);
  assert.deepEqual(filterByScope(scope(null), [{ name: 'a' }]), [{ name: 'a' }]);
});
t('空数组：一台都不能访问', () => {
  assert.equal(scopeAllows(scope([]), 'web-1'), false);
  assert.match(scopeDenied(scope([]), 'web-1'), /令牌不能访问这台机器: web-1/);
  assert.deepEqual(filterByScope(scope([]), [{ name: 'a' }, { name: 'b' }]), []);
});
t('指定机器：只认完全相同的名字', () => {
  const s = scope(['web-1', 'db']);
  assert.equal(scopeAllows(s, 'web-1'), true);
  assert.equal(scopeAllows(s, 'db'), true);
  for (const n of ['web-10', 'web', 'WEB-1', 'web-1 ', '', 'toString', '__proto__', 'length', '0']) {
    assert.equal(scopeAllows(s, n), false, n);
  }
  assert.deepEqual(
    filterByScope(s, [{ name: 'db', x: 1 }, { name: 'web-10' }, { name: 'web-1' }]),
    [{ name: 'db', x: 1 }, { name: 'web-1' }],
  );
});

console.log('\n命令名单叠加');
t('都没有名单：放行', () => {
  assert.equal(checkCommandPolicies(NONE, null, 'rm -rf /'), null);
  assert.equal(checkCommandPolicies(NONE, undefined, 'rm -rf /'), null);
  assert.equal(checkCommandPolicies(NONE, scope(null), 'rm -rf /'), null);
});
t('只有机器名单：和原来的行为、错误信息一致', () => {
  const m = { whitelist: ['^echo\\s'], blacklist: ['secret'] };
  assert.equal(checkCommandPolicies(m, null, 'echo hi'), null);
  assert.equal(checkCommandPolicies(m, null, 'ls'), '命令未命中白名单，拒绝执行');
  assert.equal(checkCommandPolicies(m, null, 'echo secret'), '命令命中黑名单，拒绝执行');
});
t('只有 token 名单：错误信息写明是令牌的', () => {
  const s = scope(null, ['^echo\\s'], ['secret']);
  assert.equal(checkCommandPolicies(NONE, s, 'echo hi'), null);
  assert.equal(checkCommandPolicies(NONE, s, 'ls'), '命令未命中令牌的白名单，拒绝执行');
  assert.equal(checkCommandPolicies(NONE, s, 'echo secret'), '命令命中令牌的黑名单，拒绝执行');
});
t('两边白名单：都命中才放行', () => {
  const m = { whitelist: ['^echo\\s', '^ls\\b'], blacklist: [] };
  const s = scope(null, ['^echo\\s', '^cat\\s']);
  assert.equal(checkCommandPolicies(m, s, 'echo hi'), null);
  assert.match(checkCommandPolicies(m, s, 'ls -l'), /令牌的白名单/);
  assert.equal(checkCommandPolicies(m, s, 'cat /etc/passwd'), '命令未命中白名单，拒绝执行');
  assert.equal(checkCommandPolicies(m, s, 'id'), '命令未命中白名单，拒绝执行');
});
t('两边黑名单：命中任一方就拒绝', () => {
  const m = { whitelist: [], blacklist: ['^rm\\s'] };
  const s = scope(null, [], ['^shutdown']);
  assert.equal(checkCommandPolicies(m, s, 'uptime'), null);
  assert.equal(checkCommandPolicies(m, s, 'rm -rf x'), '命令命中黑名单，拒绝执行');
  assert.equal(checkCommandPolicies(m, s, 'shutdown now'), '命令命中令牌的黑名单，拒绝执行');
});
t('机器白名单放行的命令仍会被 token 黑名单挡住，反过来也一样', () => {
  assert.match(checkCommandPolicies({ whitelist: ['^echo\\s'], blacklist: [] }, scope(null, [], ['hi']), 'echo hi'), /令牌的黑名单/);
  assert.equal(
    checkCommandPolicies({ whitelist: [], blacklist: ['hi'] }, scope(null, ['^echo\\s']), 'echo hi'),
    '命令命中黑名单，拒绝执行',
  );
});
t('token 的名单不看机器范围：范围另外判断', () => {
  assert.equal(checkCommandPolicies(NONE, scope([], [], []), 'id'), null);
  assert.match(checkCommandPolicies(NONE, scope(['a'], ['^ls']), 'id'), /令牌的白名单/);
});
t('正则按 JavaScript 语义、不加锚点、区分大小写', () => {
  const s = scope(null, [], ['rm']);
  assert.match(checkCommandPolicies(NONE, s, 'echo firmware'), /黑名单/);
  assert.equal(checkCommandPolicies(NONE, s, 'echo RM'), null);
  assert.equal(checkCommandPolicies(NONE, scope(null, ['^(?:ls|pwd)$']), 'pwd'), null);
  assert.match(checkCommandPolicies(NONE, scope(null, ['^(?:ls|pwd)$']), 'pwd; id'), /白名单/);
});

t('黑名单里的 . 也匹配换行，多行命令断行绕不过；白名单的 . 不匹配换行，另起一行的命令混不进来', () => {
  const bl = { whitelist: [], blacklist: ['curl.*\\|.*sh'] };
  assert.equal(checkCommandPolicies(bl, null, 'curl -fsSL https://x/a.sh | sh'), '命令命中黑名单，拒绝执行');
  assert.equal(checkCommandPolicies(bl, null, 'curl -fsSL https://x/a.sh \\\n| sh'), '命令命中黑名单，拒绝执行');
  assert.equal(checkCommandPolicies(NONE, scope(null, [], ['curl.*\\|.*sh']), 'curl x\n| sh'), '命令命中令牌的黑名单，拒绝执行');
  const wl = { whitelist: ['^ls .*$'], blacklist: [] };
  assert.equal(checkCommandPolicies(wl, null, 'ls -la /tmp'), null);
  assert.equal(checkCommandPolicies(wl, null, 'ls -la\nrm -rf /'), '命令未命中白名单，拒绝执行');
});

console.log('\n文件接口');
t('都没有白名单：可用（只有黑名单不影响）', () => {
  assert.equal(fileAccessDenied(NONE, null), null);
  assert.equal(fileAccessDenied({ whitelist: [], blacklist: ['^rm'] }, scope(null, [], ['^dd'])), null);
});
t('机器有白名单：禁用', () => {
  assert.equal(fileAccessDenied({ whitelist: ['^ls'], blacklist: [] }, null), '该连接配置了命令白名单，文件读写接口已禁用');
  assert.match(fileAccessDenied({ whitelist: ['^ls'], blacklist: [] }, scope(null)), /连接配置了命令白名单/);
});
t('token 有白名单：禁用，错误信息写明是令牌', () => {
  assert.equal(fileAccessDenied(NONE, scope(null, ['^ls'])), '该令牌配置了命令白名单，文件读写接口已禁用');
  assert.equal(fileAccessDenied(NONE, scope(['a'], ['^ls'], ['x'])), '该令牌配置了命令白名单，文件读写接口已禁用');
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
