// 读取系统信息（src/sysinfo.ts）：os-release、uname -m 的解析，存进数据库的格式。不需要启动网关。
// 用法：node test/unit-sysinfo.mjs
import assert from 'node:assert/strict';
import { parseArch, parseOsRelease, sysinfoFromColumn } from '../src/sysinfo.ts';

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

t('常见发行版的 os-release', () => {
  assert.deepEqual(
    parseOsRelease('PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nNAME="Debian GNU/Linux"\nVERSION_ID="13"\nID=debian\n'),
    { id: 'debian', idLike: [], name: 'Debian GNU/Linux', version: '13', pretty: 'Debian GNU/Linux 13 (trixie)' },
  );
  const rocky = parseOsRelease('NAME="Rocky Linux"\nVERSION_ID="9.4"\nID="rocky"\nID_LIKE="rhel centos fedora"\n');
  assert.equal(rocky.id, 'rocky');
  assert.deepEqual(rocky.idLike, ['rhel', 'centos', 'fedora']);
  assert.equal(rocky.pretty, 'Rocky Linux 9.4', '没有 PRETTY_NAME 时用 NAME + VERSION_ID');
  assert.equal(parseOsRelease("NAME='Alpine Linux'\nID=alpine\r\nVERSION_ID=3.20.3\r\n").version, '3.20.3');
});

t('引号和转义、注释和空行、重复的键取第一个', () => {
  const r = parseOsRelease('# comment\n\nID=ubuntu\nID=other\nPRETTY_NAME="Ubuntu \\"Noble\\" 24.04"\n');
  assert.equal(r.id, 'ubuntu');
  assert.equal(r.pretty, 'Ubuntu "Noble" 24.04');
});

t('认不出时返回 null；ID 不合规时当 linux，控制字符去掉、长度截断', () => {
  assert.equal(parseOsRelease(''), null);
  assert.equal(parseOsRelease('FOO=bar\n'), null);
  const r = parseOsRelease(`ID="Bad ID!"\nNAME="x\u0007y"\nPRETTY_NAME="${'a'.repeat(500)}"\n`);
  assert.equal(r.id, 'linux');
  assert.equal(r.name, 'x y');
  assert.equal(r.pretty.length, 120);
});

t('uname -m 只认一行字母数字', () => {
  assert.equal(parseArch('x86_64\n'), 'x86_64');
  assert.equal(parseArch('aarch64'), 'aarch64');
  assert.equal(parseArch(''), null);
  assert.equal(parseArch('x86_64\nextra'), null);
  assert.equal(parseArch('<script>'), null);
});

t('数据库里的 JSON：格式不对当没有，多余的字段丢掉', () => {
  assert.equal(sysinfoFromColumn(null), null);
  assert.equal(sysinfoFromColumn('not json'), null);
  assert.equal(sysinfoFromColumn('{"os":null}'), null, '没有 at');
  assert.deepEqual(sysinfoFromColumn('{"os":null,"arch":null,"archNote":"denied","at":1,"x":2}'), {
    os: null,
    arch: null,
    archNote: 'denied',
    at: 1,
  });
  assert.deepEqual(sysinfoFromColumn('{"os":{"id":"debian"},"arch":"x86_64","archNote":"weird","at":5}'), {
    os: { id: 'debian' },
    arch: 'x86_64',
    at: 5,
  });
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
