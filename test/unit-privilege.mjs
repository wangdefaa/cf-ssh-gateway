// sudo / su 提权命令构造与输出状态机的单元测试。不需要启动网关。
// 用法：node test/unit-privilege.mjs
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  PrivilegeFilter,
  buildPrivilegedCommand,
  isValidUnixUser,
  shQuote,
  startMarker,
  sudoPrompt,
} from '../src/privilege.ts';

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
const dec = new TextDecoder();
const b = (s) => enc.encode(s);
const cat = (chunks) => {
  const len = chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(len);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
};

const NONCE = '0123456789abcdef';
const P = sudoPrompt(NONCE);
const S = startMarker(NONCE);

function makeHarness(overrides = {}) {
  const spec = {
    kind: 'sudo',
    user: 'root',
    password: 'S3cret!Pass',
    command: 'id -un',
    pty: false,
    nonce: NONCE,
    ...overrides,
  };
  const writes = [];
  let startedCount = 0;
  const aborts = [];
  const events = [];
  const outChunks = [];
  const errChunks = [];
  const actions = {
    write(data) {
      writes.push(data);
      events.push(['write', data]);
    },
    started() {
      startedCount++;
      events.push(['started']);
    },
    abort(err) {
      aborts.push(err);
      events.push(['abort', err.code]);
    },
  };
  const filter = new PrivilegeFilter(spec, actions);
  return {
    spec,
    filter,
    writes,
    aborts,
    events,
    get startedCount() {
      return startedCount;
    },
    feedOut(input) {
      const chunk = typeof input === 'string' ? b(input) : input;
      const r = filter.stdout(chunk);
      if (r.length) outChunks.push(r);
      return r;
    },
    feedErr(input) {
      const chunk = typeof input === 'string' ? b(input) : input;
      const r = filter.stderr(chunk);
      if (r.length) errChunks.push(r);
      return r;
    },
    finish(exitCode = 0) {
      const fin = filter.finish(exitCode);
      if (fin.stdout.length) outChunks.push(fin.stdout);
      if (fin.stderr.length) errChunks.push(fin.stderr);
      return {
        ...fin,
        stdoutBytes: cat(outChunks),
        stderrBytes: cat(errChunks),
        stdoutText: dec.decode(cat(outChunks)),
        stderrText: dec.decode(cat(errChunks)),
      };
    },
  };
}

// ---------- 1. 辅助函数与命令构造 ----------

console.log('用户名校验与转义、命令构造');

t('isValidUnixUser：合法与非法用户名边界', () => {
  for (const ok of ['root', 'a', '_', '_apt', 'www-data', 'app.user_1', 'A_9.-z', 'a'.repeat(32)]) {
    assert.equal(isValidUnixUser(ok), true, `应合法: ${ok}`);
  }
  for (const bad of [
    '',
    'a'.repeat(33),
    '0root',
    '-root',
    '.root',
    'root$',
    'user name',
    'root\n',
    'root;id',
    '用户',
    'root/1',
  ]) {
    assert.equal(isValidUnixUser(bad), false, `应非法: ${JSON.stringify(bad)}`);
  }
  assert.equal(isValidUnixUser(null), false);
  assert.equal(isValidUnixUser(undefined), false);
});

t('sudoPrompt 与 startMarker 格式精确', () => {
  assert.equal(sudoPrompt('abc1234567890def'), '[cfssh-sudo-abc1234567890def]');
  assert.equal(startMarker('abc1234567890def'), 'cfssh-start-abc1234567890def');
});

t('shQuote：单引号、$、反引号、换行等特殊字符经 sh -c 还原完全一致', () => {
  assert.equal(shQuote('abc'), "'abc'");
  assert.equal(shQuote("a'b"), "'a'\\''b'");
  assert.equal(shQuote(''), "''");

  const samples = [
    '',
    'abc',
    "'",
    "'''",
    "it's $HOME `id` $(uname -a)",
    'line1\nline2\r\nline3\t"quoted"\\backslash\\n%s',
    'cd -- \'/var/log/app\'\\\'\'s dir\' && echo "$PATH" `whoami` 中文 🚀',
    '!#&*?;|<>(){}[]~ ',
  ];
  for (const s of samples) {
    const out = execFileSync('sh', ['-c', 'printf %s ' + shQuote(s)], { encoding: 'utf8' });
    assert.equal(out, s, `sh -c 还原不一致: ${JSON.stringify(s)}`);
  }
});

t('buildPrivilegedCommand：三种命令精确字符串及 PTY 一致性', () => {
  // 内层先打标记，再把用户命令当参数交给另一个 sh 解析：标记总在命令解析之前输出
  const innerExpected = `unset LC_ALL; exec </dev/null; printf '\\n%s\\n' 'cfssh-start-0123456789abcdef'; exec sh -c "$1"`;
  const runExpected = `sh -c ${shQuote(innerExpected)} cfssh 'uptime'`;
  const sudoWithPw = buildPrivilegedCommand({
    kind: 'sudo',
    user: 'root',
    password: 'pw',
    command: 'uptime',
    pty: false,
    nonce: NONCE,
  });
  assert.equal(
    sudoWithPw,
    `env LC_ALL=C sudo -S -p '[cfssh-sudo-0123456789abcdef]' -u 'root' -- ${runExpected}`,
  );
  // PTY 模式下命令完全相同
  assert.equal(
    buildPrivilegedCommand({
      kind: 'sudo',
      user: 'root',
      password: 'pw',
      command: 'uptime',
      pty: true,
      nonce: NONCE,
    }),
    sudoWithPw,
  );

  const sudoNoPw = buildPrivilegedCommand({
    kind: 'sudo',
    user: 'deploy',
    password: null,
    command: 'uptime',
    pty: false,
    nonce: NONCE,
  });
  assert.equal(sudoNoPw, `env LC_ALL=C sudo -n -u 'deploy' -- ${runExpected}`);

  const suWithPw = buildPrivilegedCommand({
    kind: 'su',
    user: 'oracle',
    password: 'pw',
    command: 'uptime',
    pty: false,
    nonce: NONCE,
  });
  const suExpected = `env LC_ALL=C su -c ${shQuote(runExpected)} 'oracle'`;
  assert.equal(suWithPw, suExpected);

  const suNoPw = buildPrivilegedCommand({
    kind: 'su',
    user: 'oracle',
    password: null,
    command: 'uptime',
    pty: true,
    nonce: NONCE,
  });
  assert.equal(suNoPw, suExpected);
});

t('buildPrivilegedCommand：复杂命令（单引号、$、反引号、换行）多层转义经 sh -c 解析无误', () => {
  const complexCmd = "cd -- '/tmp/a'\\''b' && printf '%s\\n' \"$USER\" '`not_sub`' '\n多行\n'";
  const inner = `unset LC_ALL; exec </dev/null; printf '\\n%s\\n' ${shQuote(S)}; exec sh -c "$1"`;

  // 验证 su 外层 sh -c 参数被外层 shell 剥掉一层引号后恰好等于 `sh -c <q(inner)>`
  const suCmd = buildPrivilegedCommand({
    kind: 'su',
    user: 'root',
    password: 'pw',
    command: complexCmd,
    pty: false,
    nonce: NONCE,
  });
  const outerArg = suCmd.slice('env LC_ALL=C su -c '.length, suCmd.length - " 'root'".length);
  const unwrappedOnce = execFileSync('sh', ['-c', 'printf %s ' + outerArg], { encoding: 'utf8' });
  assert.equal(unwrappedOnce, `sh -c ${shQuote(inner)} cfssh ${shQuote(complexCmd)}`);

  const unwrappedTwice = execFileSync('sh', ['-c', 'printf %s ' + shQuote(inner)], { encoding: 'utf8' });
  assert.equal(unwrappedTwice, inner);
  // 用户命令作为参数原样到达最内层的 sh
  const viaArg = execFileSync('sh', ['-c', 'printf %s "$1"', 'x', complexCmd], { encoding: 'utf8' });
  assert.equal(viaArg, complexCmd);
});

// ---------- 2–7. sudo 状态机测试 ----------

console.log('\nsudo 状态机');

t('sudo 正常流程：看到精确提示才发一次密码 → 识别标记 → 透传输出，结果无提示无标记无密码', () => {
  const h = makeHarness({ password: 'MySudoPassword!' });
  assert.equal(h.filter.started, false);
  assert.equal(h.writes.length, 0);

  // 普通 Password: 文本不算 sudo 提示，绝不能发密码
  assert.equal(h.feedErr('Password: ').length, 0);
  assert.equal(h.writes.length, 0);

  // 出现精确 nonce 提示后才发一次密码
  assert.equal(h.feedErr(P).length, 0);
  assert.deepEqual(h.writes, ['MySudoPassword!\n']);
  assert.equal(h.filter.started, false);

  // 识别开始标记，同块后续字节直接作为 stdout 返回
  const firstOut = h.feedOut(`${S}\nroot\n`);
  assert.equal(dec.decode(firstOut), 'root\n');
  assert.equal(h.filter.started, true);
  assert.equal(h.startedCount, 1);

  // 后续输出原样透传（提权阶段 stderr 里的普通文本 'Password: ' 在首次 stderr 调用时一并交出）
  assert.equal(dec.decode(h.feedOut('line2\n')), 'line2\n');
  assert.equal(dec.decode(h.feedErr('err-after\n')), 'Password: err-after\n');

  const res = h.finish(0);
  assert.equal(res.error, undefined);
  assert.equal(res.stdoutText, 'root\nline2\n');
  assert.ok(!res.stdoutText.includes(P));
  assert.ok(!res.stderrText.includes(P));
  assert.ok(!res.stdoutText.includes(S));
  assert.ok(!res.stderrText.includes('MySudoPassword!'));
  assert.equal(h.writes.length, 1);
});

t('sudo 正常流程（无额外噪声时 stderr 为空）', () => {
  const h = makeHarness({ password: 'MySudoPassword!' });
  h.feedErr(`${P}\n`);
  assert.deepEqual(h.writes, ['MySudoPassword!\n']);
  h.feedOut(`${S}\nok\n`);
  const res = h.finish(0);
  assert.equal(res.error, undefined);
  assert.equal(res.stdoutText, 'ok\n');
  assert.equal(res.stderrText, '');
});

t('sudo 免密（缓存凭据 / NOPASSWD）：即使配置了密码也绝不调用 write', () => {
  const h = makeHarness({ password: 'UnusedPassword' });
  h.feedOut(`${S}\nwww-data\n`);
  const res = h.finish(0);
  assert.equal(h.writes.length, 0);
  assert.equal(h.startedCount, 1);
  assert.equal(res.error, undefined);
  assert.equal(res.stdoutText, 'www-data\n');
  assert.equal(res.stderrText, '');
});

t('sudo 密码错误：提示出现两次 → abort wrong_password，只 write 过一次', () => {
  const h = makeHarness({ password: 'badpw' });
  h.feedErr(P);
  assert.deepEqual(h.writes, ['badpw\n']);
  assert.equal(h.aborts.length, 0);

  h.feedErr(`\nSorry, try again.\n${P}`);
  assert.equal(h.writes.length, 1);
  assert.equal(h.aborts.length, 1);
  assert.equal(h.aborts[0].code, 'wrong_password');

  const res = h.finish(1);
  assert.strictEqual(res.error, h.aborts[0]);
  assert.equal(res.stdoutText, '');
  // 发过密码后，失败结果里不带远端原话（防止「删掉密码」成为判断密码的线索）
  assert.equal(res.stderrText, '');
  assert.ok(!res.error.message.includes('Sorry'));
  assert.ok(!res.stderrText.includes(P));
  assert.ok(!res.stderrText.includes('badpw'));
});

t('sudo 提示跨 stdout 与 stderr 各出现一次也算两次 → wrong_password', () => {
  const h = makeHarness({ password: 'badpw' });
  h.feedErr(P);
  assert.equal(h.writes.length, 1);
  h.feedOut(P);
  assert.equal(h.writes.length, 1);
  assert.equal(h.aborts.length, 1);
  assert.equal(h.aborts[0].code, 'wrong_password');
});

t('sudo 有提示但 password 为 null → password_required，不调用 write', () => {
  const h = makeHarness({ password: null });
  h.feedErr(P);
  assert.equal(h.writes.length, 0);
  assert.equal(h.aborts.length, 1);
  assert.equal(h.aborts[0].code, 'password_required');
});

t('sudo -n 需要密码：sudo: a password is required → password_required', () => {
  const h = makeHarness({ password: null });
  h.feedErr('sudo: a password is required\n');
  assert.equal(h.writes.length, 0);
  assert.equal(h.aborts.length, 1);
  assert.equal(h.aborts[0].code, 'password_required');
  const res = h.finish(1);
  assert.strictEqual(res.error, h.aborts[0]);
  assert.match(res.stderrText, /a password is required/);
});

t('不在 sudoers 或无权限：四种报错均识别为 not_allowed', () => {
  const messages = [
    'deploy is not in the sudoers file.  This incident will be reported.\n',
    "Sorry, user deploy is not allowed to execute '/bin/sh -c echo a password is required' as root on web-1.\n",
    'user deploy is not allowed to run sudo on web-1.\n',
    'Sorry, user deploy may not run sudo on db-1.\n',
  ];
  for (const msg of messages) {
    const h = makeHarness({ password: 'pw' });
    h.feedErr(P);
    h.feedErr(`\n${msg}`);
    assert.equal(h.aborts.length, 1, msg);
    assert.equal(h.aborts[0].code, 'not_allowed', msg);
    assert.equal(h.aborts[0].retryWithPty, undefined);
  }
});

t('requiretty：五种终端报错均识别为 need_tty，retryWithPty 仅在 spec.pty=false 时为 true', () => {
  const phrases = [
    'sudo: sorry, you must have a tty to run sudo\n',
    'sudo: no tty present and no askpass program specified\n',
    'sudo: a terminal is required to read the password\n',
    'su: must be run from a terminal\n',
    'standard in must be a tty\n',
  ];
  for (const msg of phrases) {
    const hNoPty = makeHarness({ pty: false });
    hNoPty.feedErr(msg);
    assert.equal(hNoPty.aborts.length, 1, msg);
    assert.equal(hNoPty.aborts[0].code, 'need_tty', msg);
    assert.equal(hNoPty.aborts[0].retryWithPty, true, msg);

    const hPty = makeHarness({ pty: true });
    hPty.feedOut(msg);
    assert.equal(hPty.aborts.length, 1, msg);
    assert.equal(hPty.aborts[0].code, 'need_tty', msg);
    assert.notEqual(hPty.aborts[0].retryWithPty, true, msg);
    assert.equal(hPty.aborts[0].retryWithPty, false, msg);
  }
});

// ---------- 8. su 状态机测试 ----------

console.log('\nsu 状态机');

t('su 正常流程（stderr 出 Password: ）及多语言提示识别', () => {
  const prompts = [
    'Password: ',
    'password:',
    'Password for oracle: ',
    '密码：',
    '密碼: ',
    'Passwort: ',
    'Mot de passe : ',
    'Contraseña: ',
    'Senha: ',
    'パスワード： ',
  ];
  for (const prompt of prompts) {
    const h = makeHarness({ kind: 'su', user: 'oracle', password: 'OraPassword1' });
    h.feedErr(prompt);
    assert.deepEqual(h.writes, ['OraPassword1\n'], `提示未触发发密码: ${prompt}`);
    h.feedOut(`${S}\noracle\n`);
    const res = h.finish(0);
    assert.equal(res.error, undefined, prompt);
    assert.equal(res.stdoutText, 'oracle\n', prompt);
    assert.equal(res.stderrText, '', `提示未删干净: ${prompt} -> ${JSON.stringify(res.stderrText)}`);
  }
});

t('su 提示出现在 stdout（含换行与紧邻开始标记无换行两种情况）', () => {
  // 提示后带换行
  const h1 = makeHarness({ kind: 'su', user: 'oracle', password: 'pw1' });
  h1.feedOut('Password: ');
  assert.deepEqual(h1.writes, ['pw1\n']);
  h1.feedOut(`\n${S}\nok1\n`);
  const r1 = h1.finish(0);
  assert.equal(r1.error, undefined);
  assert.equal(r1.stdoutText, 'ok1\n');
  assert.equal(r1.stderrText, '');

  // 非 PTY 下提示后没有换行、直接紧跟开始标记 S
  const h2 = makeHarness({ kind: 'su', user: 'oracle', password: 'pw2' });
  h2.feedOut('Password: ');
  assert.deepEqual(h2.writes, ['pw2\n']);
  h2.feedOut(`${S}\nok2\n`);
  const r2 = h2.finish(0);
  assert.equal(r2.error, undefined);
  assert.equal(r2.stdoutText, 'ok2\n');
  assert.equal(r2.stderrText, '');
});

t('su 密码错误：su: Authentication failure 与第二次提示两种情况', () => {
  // 情况 A：发过密码后报 Authentication failure
  const h1 = makeHarness({ kind: 'su', user: 'root', password: 'wrong' });
  h1.feedErr('Password: ');
  assert.equal(h1.writes.length, 1);
  h1.feedErr('\nsu: Authentication failure\n');
  assert.equal(h1.writes.length, 1);
  assert.equal(h1.aborts.length, 1);
  assert.equal(h1.aborts[0].code, 'wrong_password');
  const r1 = h1.finish(1);
  assert.strictEqual(r1.error, h1.aborts[0]);
  assert.equal(r1.stderrText, '', '发过密码后不带远端原话');

  // 情况 B：发过密码后出现第二次提示
  const h2 = makeHarness({ kind: 'su', user: 'root', password: 'wrong' });
  h2.feedErr('Password: ');
  assert.equal(h2.writes.length, 1);
  h2.feedErr('\nPassword: ');
  assert.equal(h2.writes.length, 1);
  assert.equal(h2.aborts.length, 1);
  assert.equal(h2.aborts[0].code, 'wrong_password');

  // 情况 C：还没发密码就直接报 Authentication failure → auth_failed
  const h3 = makeHarness({ kind: 'su', user: 'root', password: 'pw' });
  h3.feedErr('su: Authentication failure\n');
  assert.equal(h3.writes.length, 0);
  assert.equal(h3.aborts.length, 1);
  assert.equal(h3.aborts[0].code, 'auth_failed');
});

t('su 未配置密码遇到提示 → password_required；root 免密直接执行不发密码', () => {
  const hNeed = makeHarness({ kind: 'su', user: 'oracle', password: null });
  hNeed.feedErr('Password: ');
  assert.equal(hNeed.writes.length, 0);
  assert.equal(hNeed.aborts.length, 1);
  assert.equal(hNeed.aborts[0].code, 'password_required');

  const hRoot = makeHarness({ kind: 'su', user: 'oracle', password: 'configured-but-unused' });
  hRoot.feedOut(`${S}\nuid=1001(oracle)\n`);
  const rRoot = hRoot.finish(0);
  assert.equal(hRoot.writes.length, 0);
  assert.equal(rRoot.error, undefined);
  assert.equal(rRoot.stdoutText, 'uid=1001(oracle)\n');
});

// ---------- 9–15. PTY、切块、透传、64KiB、abort、脱敏、stdout 并入 stderr ----------

console.log('\nPTY、任意切块与安全边界');

t('PTY 模式：提示与回显换行丢弃，\\r\\n 结尾标记识别，命令输出 \\r\\n 原样保留', () => {
  const hSudo = makeHarness({ kind: 'sudo', pty: true, password: 'ptypw' });
  hSudo.feedOut(P);
  assert.deepEqual(hSudo.writes, ['ptypw\n']);
  hSudo.feedOut(`\r\n${S}\r\nfirst\r\nsecond\nthird\r\n`);
  const rSudo = hSudo.finish(0);
  assert.equal(rSudo.error, undefined);
  assert.equal(rSudo.stdoutText, 'first\r\nsecond\nthird\r\n');
  assert.equal(rSudo.stderrText, '');

  const hSu = makeHarness({ kind: 'su', pty: true, password: 'ptypw' });
  hSu.feedOut('Password: ');
  assert.deepEqual(hSu.writes, ['ptypw\n']);
  hSu.feedOut(`\r\n${S}\r\n你好\r\n世界\r\n`);
  const rSu = hSu.finish(0);
  assert.equal(rSu.error, undefined);
  assert.equal(rSu.stdoutText, '你好\r\n世界\r\n');
  assert.equal(rSu.stderrText, '');
});

t('任意切块：1 字节、2 字节、随机长度切块与整块喂入结果完全一致（含跨块标记、提示、中文多字节）', () => {
  function splitChunks(bytes, sizeOrRng) {
    const chunks = [];
    let i = 0;
    while (i < bytes.length) {
      const step = typeof sizeOrRng === 'function' ? sizeOrRng() : sizeOrRng;
      const end = Math.min(bytes.length, i + Math.max(1, step));
      chunks.push(bytes.subarray(i, end));
      i = end;
    }
    return chunks;
  }

  function makeRng(seed) {
    let s = seed >>> 0;
    return () => {
      s = (s * 1664525 + 1013904223) >>> 0;
      return (s % 13) + 1;
    };
  }

  // 场景 1：PTY 下 sudo 整段字节流（提示 + \r\n + 标记\r\n + 多字节中文 Emoji 输出）
  const sudoStream = b(`${P}\r\n${S}\r\n中文输出测试：你好世界 🌍\r\n第二行 αβγ\r\n`);
  function runSudoChunks(chunks, reuseScratch = false) {
    const h = makeHarness({ kind: 'sudo', pty: true, password: 'ChunkPw!' });
    const scratch = new Uint8Array(1);
    for (const c of chunks) {
      if (reuseScratch && c.length === 1) {
        scratch[0] = c[0];
        h.feedOut(scratch);
      } else {
        h.feedOut(c);
      }
    }
    const fin = h.finish(0);
    return {
      writes: h.writes,
      startedCount: h.startedCount,
      aborts: h.aborts,
      stdout: fin.stdoutBytes,
      stderr: fin.stderrBytes,
      error: fin.error,
    };
  }

  // 基准按真实 I/O 分两块：sudo 打完提示就停下等密码，标记不会和提示在同一块里到达
  //（同一块到达说明没在等输入，不发密码，见下一条测试）
  const baselineSudo = runSudoChunks([b(P), b(`\r\n${S}\r\n中文输出测试：你好世界 🌍\r\n第二行 αβγ\r\n`)]);
  assert.deepEqual(baselineSudo.writes, ['ChunkPw!\n']);
  assert.equal(baselineSudo.startedCount, 1);
  assert.equal(dec.decode(baselineSudo.stdout), '中文输出测试：你好世界 🌍\r\n第二行 αβγ\r\n');

  assert.deepEqual(runSudoChunks(splitChunks(sudoStream, 1), true), baselineSudo, 'sudo 1 字节复用缓冲切块');
  assert.deepEqual(runSudoChunks(splitChunks(sudoStream, 2)), baselineSudo, 'sudo 2 字节切块');
  assert.deepEqual(runSudoChunks(splitChunks(sudoStream, 3)), baselineSudo, 'sudo 3 字节切块');
  for (let seed = 1; seed <= 10; seed++) {
    assert.deepEqual(runSudoChunks(splitChunks(sudoStream, makeRng(seed))), baselineSudo, `sudo 随机切块 #${seed}`);
  }

  // 场景 2：su 中文提示「密码： 」+ 非 PTY 双流交互切块
  const suPromptBytes = b('su: 提示信息\n密码： ');
  const suAfterBytes = b(`${S}\n跨块多字节：🎉中文字节流测试🎉\n`);
  const suCmdErrBytes = b('命令标准错误：警告⚠️\n');

  function runSuChunks(splitter) {
    const h = makeHarness({ kind: 'su', pty: false, password: 'SuChunkPw' });
    for (const c of splitter(suPromptBytes)) h.feedErr(c);
    assert.deepEqual(h.writes, ['SuChunkPw\n']);
    for (const c of splitter(suAfterBytes)) h.feedOut(c);
    for (const c of splitter(suCmdErrBytes)) h.feedErr(c);
    const fin = h.finish(0);
    return {
      writes: h.writes,
      startedCount: h.startedCount,
      aborts: h.aborts,
      stdout: fin.stdoutBytes,
      stderr: fin.stderrBytes,
      error: fin.error,
    };
  }

  const baselineSu = runSuChunks((x) => [x]);
  assert.equal(dec.decode(baselineSu.stdout), '跨块多字节：🎉中文字节流测试🎉\n');
  assert.equal(dec.decode(baselineSu.stderr), 'su: 提示信息\n命令标准错误：警告⚠️\n');

  assert.deepEqual(runSuChunks((x) => splitChunks(x, 1)), baselineSu, 'su 1 字节切块');
  assert.deepEqual(runSuChunks((x) => splitChunks(x, 2)), baselineSu, 'su 2 字节切块');
  for (let seed = 1; seed <= 10; seed++) {
    const rng = makeRng(seed + 100);
    assert.deepEqual(runSuChunks((x) => splitChunks(x, rng)), baselineSu, `su 随机切块 #${seed}`);
  }
});

t('提示和开始标记在同一块里到达：提权程序没等输入，不发密码，直接进入执行阶段', () => {
  for (const [opts, data] of [
    [{ kind: 'sudo', pty: true }, `${P}\r\n${S}\r\nroot\r\n`],
    [{ kind: 'su', pty: true }, `Password: ${S}\r\nroot\r\n`],
    [{ kind: 'su', pty: false }, `Password: \n${S}\nroot\n`],
  ]) {
    const h = makeHarness({ ...opts, password: 'SameChunkPw' });
    const out = dec.decode(h.feedOut(data));
    assert.deepEqual(h.writes, [], JSON.stringify(opts));
    assert.equal(h.filter.started, true);
    assert.equal(out.replace(/\r/g, ''), 'root\n');
    const fin = h.finish(0);
    assert.equal(fin.error, undefined);
    assert.ok(!(fin.stdoutText + fin.stderrText).includes('SameChunkPw'));
  }
});

t('执行阶段输出出现 Password:、P、S 及报错字样：原样透传，绝不再发密码或 abort', () => {
  const h = makeHarness({ kind: 'sudo', password: 'TopSecretPassword' });
  h.feedErr(P);
  assert.equal(h.writes.length, 1);
  h.feedOut(`${S}\n`);
  assert.equal(h.filter.started, true);

  const trickyOut = `Password: \n${P}\n${S}\nsudo: a password is required\nTopSecretPassword\n`;
  const trickyErr = `Password: \n${P}\nsu: Authentication failure\nis not in the sudoers file\n`;
  assert.equal(dec.decode(h.feedOut(trickyOut)), trickyOut);
  assert.equal(dec.decode(h.feedErr(trickyErr)), trickyErr);

  const res = h.finish(0);
  assert.equal(h.writes.length, 1);
  assert.equal(h.startedCount, 1);
  assert.equal(h.aborts.length, 0);
  assert.equal(res.error, undefined);
  assert.equal(res.stdoutText, trickyOut);
  assert.equal(res.stderrText, trickyErr);
});

t('提权阶段输出超过 64 KiB → abort auth_failed；开始执行后的大输出不受 64 KiB 限制', () => {
  // stdout 超过 64 KiB
  const hOut = makeHarness();
  hOut.feedOut(new Uint8Array(64 * 1024));
  assert.equal(hOut.aborts.length, 0, '恰好 64 KiB 不应中止');
  hOut.feedOut(new Uint8Array(1));
  assert.equal(hOut.aborts.length, 1);
  assert.equal(hOut.aborts[0].code, 'auth_failed');

  // stderr 超过 64 KiB
  const hErr = makeHarness();
  hErr.feedErr(new Uint8Array(64 * 1024 + 1));
  assert.equal(hErr.aborts.length, 1);
  assert.equal(hErr.aborts[0].code, 'auth_failed');

  // 单个大块里前几十字节就是开始标记，后面跟 100 KiB 命令输出：正常开始并完整透传
  const hBigCmd = makeHarness({ password: null });
  const bigBody = 'X'.repeat(100 * 1024);
  const out = hBigCmd.feedOut(`${S}\n${bigBody}`);
  assert.equal(hBigCmd.aborts.length, 0);
  assert.equal(hBigCmd.filter.started, true);
  assert.equal(dec.decode(out), bigBody);
});

t('abort 之后继续喂数据：一律返回空数组、不再调用任何 action，finish 返回同一个 error 引用', () => {
  const h = makeHarness({ password: null });
  h.feedErr('sudo: a password is required\n');
  assert.equal(h.aborts.length, 1);
  const firstErr = h.aborts[0];
  const eventSnapshot = h.events.length;

  assert.equal(h.feedOut(`${P}\n${S}\nshould-not-pass\n`).length, 0);
  assert.equal(h.feedErr('Password: \nsorry, you must have a tty\n').length, 0);
  assert.equal(h.events.length, eventSnapshot);
  assert.equal(h.filter.started, false);

  const res = h.finish(1);
  assert.strictEqual(res.error, firstErr);
  assert.equal(res.stdoutBytes.length, 0);
});

t('提权阶段输出含密码明文（如远端回显）时，stderr 和 error.message 均完全剥离密码', () => {
  const pw = 'Hunter2#Secret';

  // 成功执行场景（非 PTY）
  const hOk = makeHarness({ kind: 'sudo', pty: false, password: pw });
  hOk.feedErr(`${P}${pw}\nsudo: lecture warning with ${pw}\n`);
  hOk.feedOut(`stdout echo ${pw}\n${S}\ncmd-ok\n`);
  const rOk = hOk.finish(0);
  assert.equal(rOk.error, undefined);
  assert.equal(rOk.stdoutText, 'cmd-ok\n');
  assert.ok(!rOk.stderrText.includes(pw), `stderr 泄露密码: ${rOk.stderrText}`);
  assert.match(rOk.stderrText, /sudo: lecture warning with /);

  // 失败中止场景（su 回显密码后认证失败）：提示和回显分两块到达，和真实 I/O 一样
  const hFail = makeHarness({ kind: 'su', pty: true, password: pw });
  hFail.feedOut('Password: ');
  assert.equal(hFail.writes.length, 1);
  hFail.feedOut(`${pw}\r\nsu: Authentication failure (${pw})\r\n`);
  const rFail = hFail.finish(1);
  assert.ok(rFail.error);
  assert.ok(!rFail.error.message.includes(pw), `error.message 泄露密码: ${rFail.error.message}`);
  assert.ok(!rFail.stderrText.includes(pw), `stderr 泄露密码: ${rFail.stderrText}`);

  // 嵌套拼接构造（如 aabb 里删 ab 仍可能残余 ab）及密码与提示词部分重合（pass 与 mot de passe）
  const hNested = makeHarness({ kind: 'su', pty: false, password: 'pass' });
  hNested.feedErr('Mot de passe : ');
  hNested.feedErr('pappassss\nsu: Authentication failure\n');
  const rNested = hNested.finish(1);
  assert.equal(rNested.error?.code, 'wrong_password');
  assert.ok(!rNested.stderrText.includes('pass'), `嵌套密码残留: ${rNested.stderrText}`);
  assert.ok(!rNested.error.message.includes('pass'), `error.message 密码残留: ${rNested.error.message}`);
});

t('非 PTY 模式下，提权阶段 stdout 里的非提示内容并入 stderr 且顺序不丢', () => {
  // 命令后续也有 stderr 输出：在第一次 stderr() 时前置交出
  const h1 = makeHarness({ kind: 'sudo', pty: false, password: 'pw1' });
  h1.feedErr(`${P}\nstderr-lecture\n`);
  h1.feedOut(`stdout-banner\n${S}\ncmd-stdout\n`);
  const cmdErr = dec.decode(h1.feedErr('cmd-stderr\n'));
  assert.equal(cmdErr, 'stderr-lecture\nstdout-banner\ncmd-stderr\n');
  const r1 = h1.finish(0);
  assert.equal(r1.stdoutText, 'cmd-stdout\n');
  assert.equal(r1.stderr.length, 0);
  assert.equal(r1.stderrText, 'stderr-lecture\nstdout-banner\ncmd-stderr\n');

  // 命令后续没有 stderr 输出：在 finish() 时交出
  const h2 = makeHarness({ kind: 'sudo', pty: false, password: 'pw2' });
  h2.feedOut(`only-stdout-notice\n${S}\ncmd-stdout\n`);
  const r2 = h2.finish(0);
  assert.equal(r2.error, undefined);
  assert.equal(r2.stdoutText, 'cmd-stdout\n');
  assert.equal(r2.stderrText, 'only-stdout-notice\n');
});

// ---------- 16. 额外边界情况 ----------

console.log('\n额外边界情况');

t('未开始也未触发已知报错就关闭通道：finish 返回 auth_failed 且说明没能确认命令开始执行', () => {
  // 远端报未知错误退出（如 sudo 未安装）
  const h1 = makeHarness({ password: 'SecretX' });
  h1.feedErr(`sh: 1: sudo: not found (SecretX)\n`);
  const r1 = h1.finish(127);
  assert.equal(r1.error?.code, 'auth_failed');
  assert.match(r1.error.message, /没能确认命令开始执行/);
  assert.match(r1.error.message, /sudo: not found/);
  // 没发过密码：远端原话原样附带，不做「删掉密码」（否则远端回显的候选串少了哪段就暴露了密码）
  assert.match(r1.error.message, /sudo: not found \(SecretX\)/);
  assert.equal(r1.stdoutText, '');
  assert.equal(r1.stderrText, 'sh: 1: sudo: not found (SecretX)\n');

  // 标记不完整（缺少结尾换行）或不在行首：不能误判为已开始执行
  const h2 = makeHarness({ password: null });
  h2.feedOut(`echo ${S}\n${S}`);
  assert.equal(h2.filter.started, false);
  const r2 = h2.finish(1);
  assert.equal(r2.error?.code, 'auth_failed');
  assert.match(r2.error.message, /没能确认命令开始执行/);
});

t('su 遇到以换行结尾的说明文字（非挂起提示）不提前发密码', () => {
  const h = makeHarness({ kind: 'su', password: 'RootPw' });
  h.feedErr('Warning: your password will expire soon:\n');
  assert.equal(h.writes.length, 0);
  h.feedErr('Password: ');
  assert.deepEqual(h.writes, ['RootPw\n']);
  h.feedOut(`${S}\nok\n`);
  const res = h.finish(0);
  assert.equal(res.error, undefined);
  assert.equal(res.stdoutText, 'ok\n');
});

t('回调函数同步重入：在 write 回调里同步喂入开始标记，状态机不乱序', () => {
  const writes = [];
  let startedCount = 0;
  let aborted = null;
  const outParts = [];
  let filter;
  filter = new PrivilegeFilter(
    { kind: 'sudo', user: 'root', password: 'pw', command: 'id', pty: false, nonce: NONCE },
    {
      write(d) {
        writes.push(d);
        outParts.push(filter.stdout(b(`${S}\nreentrant-ok\n`)));
      },
      started() {
        startedCount++;
      },
      abort(err) {
        aborted = err;
      },
    },
  );
  outParts.push(filter.stderr(b(P)));
  const fin = filter.finish(0);
  assert.deepEqual(writes, ['pw\n']);
  assert.equal(startedCount, 1);
  assert.equal(aborted, null);
  assert.equal(dec.decode(cat(outParts)), 'reentrant-ok\n');
  assert.equal(fin.error, undefined);
});

t('执行阶段二进制与非法 UTF-8 字节逐字节无损透传', () => {
  const h = makeHarness({ password: null });
  const rawBinary = new Uint8Array([0x00, 0xff, 0xfe, 0x80, 0xc3, 0x28, 0x0a, 0x1b, 0x5b]);
  const r1 = h.feedOut(cat([b(`${S}\n`), rawBinary.subarray(0, 4)]));
  const r2 = h.feedOut(rawBinary.subarray(4));
  const fin = h.finish(0);
  assert.equal(fin.error, undefined);
  assert.deepEqual(cat([r1, r2, fin.stdout]), rawBinary);
});

t('长文本不含冒号时 su 提示匹配无正则回溯卡顿（64 KiB）', () => {
  const h = makeHarness({ kind: 'su', password: 'pw' });
  const chunk = 'password '.repeat(7000); // ~63 KB
  const t0 = Date.now();
  h.feedErr(chunk);
  const elapsed = Date.now() - t0;
  assert.ok(elapsed < 500, `耗时过长: ${elapsed}ms`);
  assert.equal(h.writes.length, 0);
});

t('sudo 提示出现在 stdout 且无换行紧接开始标记（即使密码是提示串子串 sudo）', () => {
  const h = makeHarness({ kind: 'sudo', pty: false, password: 'sudo' });
  h.feedOut(P);
  assert.deepEqual(h.writes, ['sudo\n']);
  h.feedOut(`sudo${S}\ndone\n`);
  const res = h.finish(0);
  assert.equal(res.error, undefined);
  assert.equal(res.stdoutText, 'done\n');
  assert.equal(res.stderrText, '');
});

console.log(`\n${passed} 通过，${failures.length} 失败`);
if (failures.length) {
  for (const f of failures) console.log(`  ✗ ${f}`);
  process.exit(1);
}
