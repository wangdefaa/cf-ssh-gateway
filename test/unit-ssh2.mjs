// 收进仓库的 ssh2（vendor/ssh2）里改过的地方：合进来的上游修复和 cfssh 补丁，见 vendor/ssh2/README.md。
// 在本机起 ssh2 自带的服务端来测，不需要网关和 sshd。和真实 OpenSSH 的握手在 e2e 里测。
// 用法：node test/unit-ssh2.mjs
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { Server, Client, utils } = require('ssh2');
const { MESSAGE, DISCONNECT_REASON } = require('ssh2/lib/protocol/constants.js');
const { sendPacket, writeUInt32BE } = require('ssh2/lib/protocol/utils.js');
const handlers = require('ssh2/lib/protocol/handlers.misc.js');

const HOST_KEY = generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
}).privateKey;
const TIMEOUT = 5000;

let passed = 0;
const failures = [];
async function t(name, fn) {
  let timer;
  try {
    await Promise.race([
      fn(),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error(`超过 ${TIMEOUT} 毫秒没有结果`)), TIMEOUT);
      }),
    ]);
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (e) {
    failures.push(name);
    console.log(`  ✗ ${name}\n    ${String(e.stack || e).split('\n').slice(0, 6).join('\n    ')}`);
  } finally {
    clearTimeout(timer);
  }
}

/** 起一个接受任何登录的 ssh2 服务端，连上以后返回两端；onServer 拿到服务端这边的连接 */
function connect(onServer, setupClient) {
  return new Promise((resolve, reject) => {
    const server = new Server({ hostKeys: [HOST_KEY] }, (conn) => {
      conn.on('error', () => {});
      conn.on('authentication', (ctx) => ctx.accept());
      conn.on('ready', () => onServer?.(conn));
    });
    server.listen(0, '127.0.0.1', () => {
      const client = new Client();
      setupClient?.(client);
      client.on('error', () => {});
      client.once('ready', () => resolve({ client, server }));
      client.once('close', () => reject(new Error('连接在就绪前关闭')));
      client.connect({ host: '127.0.0.1', port: server.address().port, username: 'u', password: 'p' });
    });
  });
}

function done({ client, server }) {
  client.destroy();
  server.close();
}

/** 服务端开 SFTP 子系统，sftp 交给 onSftp；die() 模拟服务器突然断线 */
function sftpServer(onSftp) {
  return (conn) =>
    conn.on('session', (accept) =>
      accept().on('sftp', (acceptSftp) => onSftp(acceptSftp(), () => conn._sock.destroy())),
    );
}

const clientSftp = (client) => new Promise((resolve, reject) => client.sftp((err, s) => (err ? reject(err) : resolve(s))));

console.log('上游修复');

await t('exit-status 排在 EOF 后面也能拿到退出码（#1532）', async () => {
  const ends = await connect((conn) =>
    conn.on('session', (accept) =>
      accept().on('exec', (acceptExec) => {
        const stream = acceptExec();
        stream.resume();
        // OpenSSH 在命令的输出关掉时就发 EOF，等收回进程才发退出码
        stream.on('end', () => {
          stream.write('out\n');
          stream.eof();
          setTimeout(() => {
            stream._client._protocol.exitStatus(stream.outgoing.id, 100);
            stream.close();
          }, 100);
        });
      }),
    ),
  );
  try {
    const closeArgs = await new Promise((resolve, reject) =>
      ends.client.exec('true', (err, stream) => {
        if (err) return reject(err);
        stream.resume();
        stream.on('close', (...args) => resolve(args));
        // 网关跑不分配 PTY 的命令时一开始就关 stdin
        stream.end();
      }),
    );
    assert.deepEqual(closeArgs, [100]);
  } finally {
    done(ends);
  }
});

await t('服务器先关 SFTP 通道时，客户端回一个关闭（#1528）', async () => {
  const ends = await connect(sftpServer((sftp) => setTimeout(() => sftp.end(), 50)));
  try {
    const closed = [];
    const proto = ends.client._protocol;
    const channelClose = proto.channelClose;
    proto.channelClose = function (id) {
      closed.push(id);
      return channelClose.call(this, id);
    };
    const s = await clientSftp(ends.client);
    await new Promise((resolve) => s.once('close', resolve));
    assert.deepEqual(closed, [s.outgoing.id]);
  } finally {
    done(ends);
  }
});

await t('对方给的通道包长为 0 时直接断开，不进死循环（#1517）', async () => {
  for (const type of ['CHANNEL_OPEN', 'CHANNEL_OPEN_CONFIRMATION']) {
    for (const packetSize of [0, 32768]) {
      const prefix =
        type === 'CHANNEL_OPEN'
          ? Buffer.from([MESSAGE[type], 0, 0, 0, 7, ...Buffer.from('session')])
          : Buffer.from([MESSAGE[type], 0, 0, 0, 1]);
      const fields = Buffer.alloc(12);
      fields.writeUInt32BE(2, 0);
      fields.writeUInt32BE(1024, 4);
      fields.writeUInt32BE(packetSize, 8);
      const calls = { handler: 0, disconnect: [] };
      const protocol = {
        _handlers: { [type]: () => calls.handler++ },
        disconnect: (reason) => calls.disconnect.push(reason),
        _destruct: () => {},
        _onError: () => {},
      };
      handlers[MESSAGE[type]](protocol, Buffer.concat([prefix, fields]));
      const label = `${type} packetSize=${packetSize}`;
      if (packetSize === 0) {
        assert.equal(calls.handler, 0, label);
        assert.deepEqual(calls.disconnect, [DISCONNECT_REASON.PROTOCOL_ERROR], label);
      } else {
        assert.equal(calls.handler, 1, label);
        assert.deepEqual(calls.disconnect, [], label);
      }
    }
  }
});

await t('超出接收窗口的数据丢掉，窗口不会变成负数（#1518）', async () => {
  const ends = await connect();
  try {
    for (const name of ['CHANNEL_DATA', 'CHANNEL_EXTENDED_DATA']) {
      for (const window of [0, 1, 4]) {
        for (const length of [0, 1, 4, 5]) {
          let received = 0;
          const push = () => {
            received++;
            return false;
          };
          const channel = { incoming: { window }, push, stderr: { push } };
          const id = ends.client._chanMgr.add(channel);
          try {
            ends.client._protocol._handlers[name](ends.client._protocol, id, Buffer.alloc(length), 1);
            const accepted = window > 0 && length <= window;
            const label = `${name} window=${window} length=${length}`;
            assert.equal(received, accepted ? 1 : 0, label);
            assert.equal(channel.incoming.window, accepted ? window - length : window, label);
          } finally {
            // 假通道不能留在表里，关连接时 ssh2 会去清理它
            ends.client._chanMgr.remove(id);
          }
        }
      }
    }
  } finally {
    done(ends);
  }
});

console.log('cfssh 补丁');

await t('SFTP：列目录时服务器断线，readdir 照样回调错误（cfssh-sftp-patch，上游 #1490）', async () => {
  const ends = await connect(
    sftpServer((sftp, die) => {
      sftp.on('OPENDIR', (reqid) => sftp.handle(reqid, Buffer.from('d')));
      sftp.on('READDIR', () => die());
    }),
  );
  try {
    const s = await clientSftp(ends.client);
    const err = await new Promise((resolve) => s.readdir('/x', (e) => resolve(e)));
    assert.match(String(err?.message), /No response from server/);
  } finally {
    done(ends);
  }
});

await t('SFTP：断线以后再关句柄也会回调错误，不会一直挂着（cfssh-sftp-patch）', async () => {
  const ends = await connect(
    sftpServer((sftp, die) => {
      sftp.on('OPEN', (reqid) => sftp.handle(reqid, Buffer.from('f')));
      sftp.on('READ', () => die());
    }),
  );
  try {
    const s = await clientSftp(ends.client);
    const handle = await new Promise((resolve, reject) => s.open('/f', 'r', (e, h) => (e ? reject(e) : resolve(h))));
    const readErr = await new Promise((resolve) => s.read(handle, Buffer.alloc(4), 0, 4, 0, (e) => resolve(e)));
    assert.ok(readErr instanceof Error);
    // 和网关 finally 里关句柄一样：等上一步的错误处理完了才发
    await new Promise((resolve) => setTimeout(resolve, 20));
    const closeErr = await new Promise((resolve) => s.close(handle, (e) => resolve(e)));
    assert.match(String(closeErr?.message), /No response from server/);
  } finally {
    done(ends);
  }
});

/** 服务端发 hostkeys-00@openssh.com：自己的 RSA 公钥，加一把 ssh2 不认识的 ssh-mldsa44-ed25519 */
function sendHostKeys(proto) {
  const str = (b) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(b.length);
    return Buffer.concat([len, b]);
  };
  const name = Buffer.from('hostkeys-00@openssh.com');
  const blobs = Buffer.concat([
    str(utils.parseKey(HOST_KEY).getPublicSSH()),
    str(Buffer.concat([str(Buffer.from('ssh-mldsa44-ed25519')), str(Buffer.alloc(1312 + 32, 7))])),
  ]);
  let p = proto._packetRW.write.allocStart;
  const packet = proto._packetRW.write.alloc(1 + 4 + name.length + 1 + blobs.length);
  packet[p] = MESSAGE.GLOBAL_REQUEST;
  writeUInt32BE(packet, name.length, ++p);
  name.copy(packet, (p += 4));
  packet[(p += name.length)] = 0;
  blobs.copy(packet, ++p);
  sendPacket(proto, proto._packetRW.write.finalize(packet));
}

for (const listen of [false, true]) {
  const name = listen
    ? 'hostkeys：监听了 hostkeys 事件才请服务器证明（cfssh-hostkeys-patch）'
    : 'hostkeys：没人监听就不请服务器证明，混着不认识的公钥类型也不断开（cfssh-hostkeys-patch，上游 #1524）';
  await t(name, async () => {
    let proved = 0;
    let failed;
    const ends = await connect(
      (conn) => {
        conn.on('session', (accept) =>
          accept().on('exec', (acceptExec) => {
            const stream = acceptExec();
            stream.exit(0);
            stream.end();
          }),
        );
        setTimeout(() => sendHostKeys(conn._protocol), 50);
      },
      (client) => {
        if (listen) client.on('hostkeys', () => {});
        client.on('error', (e) => (failed = e));
        client.once('ready', () => {
          const prove = client._protocol.openssh_hostKeysProve;
          client._protocol.openssh_hostKeysProve = function (...args) {
            proved++;
            return prove.apply(this, args);
          };
        });
      },
    );
    try {
      await new Promise((resolve) => setTimeout(resolve, 300));
      assert.equal(failed, undefined);
      assert.equal(proved, listen ? 1 : 0);
      // 连接还能用
      const code = await new Promise((resolve, reject) =>
        ends.client.exec('true', (err, stream) => {
          if (err) return reject(err);
          stream.resume();
          stream.on('close', (c) => resolve(c));
        }),
      );
      assert.equal(code, 0);
    } finally {
      done(ends);
    }
  });
}

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
