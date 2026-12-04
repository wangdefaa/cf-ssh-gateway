// 身份别名：网关的校验和比对（src/aliases.ts）、页面上查显示名（public/app/aliases.js）。不需要启动网关。
// 用法：node test/unit-aliases.mjs
import assert from 'node:assert/strict';
import {
  ACTOR_ALIAS_MAX,
  RESERVED_ACTOR_NAMES,
  actorNameKey,
  diffActorAliases,
  looksLikeIdentity,
  parseActorAliases,
  validateActorAliases,
} from '../src/aliases.ts';
import { aliasOf, setActorAliases } from '../public/app/aliases.js';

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

const SVC = 'fb7c73ccd7dec3bb1f34a1fde90693bd.access';

t('邮箱和服务令牌 ID 都能映射；去首尾空白，身份转小写，按身份排序', () => {
  assert.deepEqual(
    validateActorAliases([
      { identity: ` ${SVC} `, name: ' CI 流水线 ' },
      { identity: 'Alice@Example.com', name: '小王' },
    ]),
    [
      { identity: 'alice@example.com', name: '小王' },
      { identity: SVC, name: 'CI 流水线' },
    ],
  );
  assert.deepEqual(validateActorAliases([]), []);
});

t('身份只认邮箱和 .access 结尾的 ID：令牌名、admin、带括号斜杠空白的都不行', () => {
  for (const identity of ['admin', 'mac', 'mac/mcp', 'a b@x.com', 'a@b@c', 'mac(a@x.com)', 'a@x.com/mcp', '.access', '@x.com', 'a@', '', `${'a'.repeat(125)}@x.c`]) {
    assert.match(validateActorAliases([{ identity, name: '名字' }]), /^身份须为邮箱/, JSON.stringify(identity));
  }
  assert.equal(typeof validateActorAliases([{ identity: `${'a'.repeat(124)}@x.c`, name: '名字' }]), 'object', '正好 128 个字符可以');
});

t('显示名 1-32 个字符（按字算，不按字节），不能有括号、斜杠和不可见字符', () => {
  const bad = (name) => validateActorAliases([{ identity: 'a@x.com', name }]);
  for (const name of ['', '   ', '王(管理员)', '王（a)', 'a/mcp', 'a\nb', 'a\u200bb', 'a\u202eb', 'a\u0007', '字'.repeat(33)]) {
    assert.match(bad(name), /^显示名须为 1–32 个字符/, JSON.stringify(name));
  }
  assert.equal(typeof bad('字'.repeat(32)), 'object');
  assert.equal(typeof bad('😀'.repeat(32)), 'object', '一个表情算一个字符');
  assert.equal(typeof bad('Wang Defa'), 'object', '中间可以有空格');
  assert.equal(typeof bad('王（管理员）'), 'object', '全角括号可以');
});

t('显示名不能让人认错成别的主体：不能叫 admin、system，不能像邮箱或服务令牌 ID（不分大小写）；几个身份可以同名', () => {
  const one = (name) => validateActorAliases([{ identity: 'a@x.com', name }]);
  for (const name of ['admin', 'Admin', ' ADMIN ', 'system', 'System']) {
    assert.match(one(name), /^显示名不能用 .+：这是网关自己的身份名$/, JSON.stringify(name));
  }
  for (const name of ['bob@example.com', 'Bob@Example.com', 'x@y', `${'f'.repeat(20)}.access`, 'CI.Access']) {
    assert.match(one(name), /^显示名不能是邮箱或服务令牌 ID 的样子: /, JSON.stringify(name));
  }
  assert.equal(typeof one('administrator'), 'object', '只是以 admin 开头的可以');
  // oauth: 开头的是 OAuth 授权在审计里的身份名
  for (const name of ['oauth:claude-ai', 'OAuth:x', ' OAUTH:ops ']) {
    assert.match(one(name), /^显示名不能以 oauth: 开头: /, JSON.stringify(name));
  }
  assert.equal(typeof one('oauth'), 'object', '不带冒号的可以');
  // 已经存下的旧映射照样读得出来，不因为新规则整份作废
  assert.equal(validateActorAliases([{ identity: 'a@x.com', name: 'oauth:old' }], true).length, 1);
  assert.match(one('小王@运维'), /^显示名不能是邮箱或服务令牌 ID 的样子: /, '带一个 @ 的都按邮箱的样子算');
  // 一个人有邮箱和服务令牌两种身份，可以起同一个名字
  assert.equal(
    validateActorAliases([
      { identity: 'a@x.com', name: '小王' },
      { identity: SVC, name: '小王' },
    ]).length,
    2,
  );
  assert.equal(RESERVED_ACTOR_NAMES.includes(actorNameKey(' System ')), true);
  assert.equal(looksLikeIdentity('小王'), false);
});

t('不是数组、缺字段、类型不对、身份重复（不分大小写）、超过上限都拒绝', () => {
  assert.equal(validateActorAliases({ 'a@x.com': '小王' }), 'actorAliases 必须是数组');
  assert.equal(validateActorAliases(null), 'actorAliases 必须是数组');
  for (const item of [null, 'a@x.com', {}, { identity: 'a@x.com' }, { identity: 1, name: 'x' }, { identity: 'a@x.com', name: 1 }]) {
    assert.equal(validateActorAliases([item]), 'actorAliases 的每一项要有 identity 和 name', JSON.stringify(item));
  }
  assert.equal(
    validateActorAliases([
      { identity: 'a@x.com', name: '甲' },
      { identity: 'A@X.com', name: '乙' },
    ]),
    '身份重复: a@x.com',
  );
  const many = Array.from({ length: ACTOR_ALIAS_MAX + 1 }, (_, i) => ({ identity: `u${i}@x.com`, name: `u${i}` }));
  assert.equal(validateActorAliases(many), `身份别名最多 ${ACTOR_ALIAS_MAX} 条`);
  assert.equal(validateActorAliases(many.slice(1)).length, ACTOR_ALIAS_MAX);
});

t('存下的映射读不懂时当成没有，不抛错', () => {
  assert.deepEqual(parseActorAliases(null), []);
  assert.deepEqual(parseActorAliases(''), []);
  assert.deepEqual(parseActorAliases('{'), []);
  assert.deepEqual(parseActorAliases('{"a@x.com":"甲"}'), []);
  assert.deepEqual(parseActorAliases('[{"identity":"admin","name":"甲"}]'), []);
  assert.deepEqual(parseActorAliases('[{"identity":"a@x.com","name":"甲"}]'), [{ identity: 'a@x.com', name: '甲' }]);
  // 后来才加的显示名规矩不追溯：旧数据里有一条叫 admin 的，整份映射照样读得出来（保存时才要求改掉）
  assert.deepEqual(parseActorAliases('[{"identity":"a@x.com","name":"admin"},{"identity":"b@x.com","name":"c@d.com"}]'), [
    { identity: 'a@x.com', name: 'admin' },
    { identity: 'b@x.com', name: 'c@d.com' },
  ]);
});

t('比对两份映射：添加、删除、改名各算一条，没变的不算，按身份排序', () => {
  const before = [
    { identity: 'a@x.com', name: '甲' },
    { identity: 'b@x.com', name: '乙' },
    { identity: 'c@x.com', name: '丙' },
  ];
  const after = [
    { identity: 'a@x.com', name: '甲' },
    { identity: 'c@x.com', name: '丙丙' },
    { identity: SVC, name: 'CI' },
  ];
  assert.deepEqual(diffActorAliases(before, after), [
    { kind: 'remove', identity: 'b@x.com', name: '乙' },
    { kind: 'rename', identity: 'c@x.com', name: '丙丙', before: '丙' },
    { kind: 'add', identity: SVC, name: 'CI' },
  ]);
  assert.deepEqual(diffActorAliases(before, [...before].reverse()), [], '只是顺序不同不算改动');
  assert.deepEqual(diffActorAliases([], []), []);
});

t('页面上查显示名：身份不分大小写；没有映射返回 null；换一份映射后旧的不再生效', () => {
  setActorAliases([
    { identity: 'alice@example.com', name: '小王' },
    { identity: SVC, name: 'CI' },
  ]);
  assert.equal(aliasOf('alice@example.com'), '小王');
  assert.equal(aliasOf('Alice@Example.COM'), '小王');
  assert.equal(aliasOf(SVC), 'CI');
  assert.equal(aliasOf('bob@example.com'), null);
  assert.equal(aliasOf('admin'), null);
  assert.equal(aliasOf(''), null);
  assert.equal(aliasOf(undefined), null);
  setActorAliases([{ identity: 'bob@example.com', name: '老张' }]);
  assert.equal(aliasOf('alice@example.com'), null);
  assert.equal(aliasOf('bob@example.com'), '老张');
});

t('页面上收到的映射不完整时跳过坏的项，不是数组当成没有', () => {
  setActorAliases([null, { identity: 'a@x.com' }, { identity: '', name: 'x' }, { identity: 'b@x.com', name: '  ' }, { identity: ' C@x.com ', name: ' 丙 ' }]);
  assert.equal(aliasOf('a@x.com'), null);
  assert.equal(aliasOf('b@x.com'), null);
  assert.equal(aliasOf('c@x.com'), '丙');
  setActorAliases(undefined);
  assert.equal(aliasOf('c@x.com'), null);
  setActorAliases({ 'a@x.com': '甲' });
  assert.equal(aliasOf('a@x.com'), null);
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
