// 收进仓库的 ssh2（vendor/ssh2）里改过的地方：合进来的上游修复和 cfssh 补丁，见 vendor/ssh2/README.md。
// 在本机起 ssh2 自带的服务端来测，不需要网关和 sshd。和真实 OpenSSH 的握手在 e2e 里测。
// 用法：node test/unit-ssh2.mjs
import assert from 'node:assert/strict';
import crypto, { generateKeyPairSync } from 'node:crypto';
import { createRequire } from 'node:module';
import net from 'node:net';

const require = createRequire(import.meta.url);
const { Server, Client, utils } = require('ssh2');
const {
  MESSAGE,
  DISCONNECT_REASON,
  DEFAULT_KEX,
  SUPPORTED_KEX,
  DEFAULT_SERVER_HOST_KEY,
  SUPPORTED_SERVER_HOST_KEY,
} = require('ssh2/lib/protocol/constants.js');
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

// ---------- 后量子密钥交换和 OpenSSH 证书 ----------
// ssh2 自带的服务端不会 mlkem768x25519-sha256，也不会出示主机证书，所以这里用手写的假服务端陪客户端握手。
// 服务端的 ML-KEM 用 Node 自带的实现（OpenSSL）；交换哈希和密钥派生照 draft-ietf-sshm-mlkem-hybrid-kex、
// RFC 4253、RFC 8731 在这里另写一份，不调 ssh2 的代码，免得同一段代码自己验自己。

const PQ = 'mlkem768x25519-sha256';

const sshStr = (b) => {
  b = Buffer.isBuffer(b) ? b : Buffer.from(b);
  const len = Buffer.alloc(4);
  len.writeUInt32BE(b.length);
  return Buffer.concat([len, b]);
};
/** 无符号大端整数按 mpint 编码：去掉前导零，最高位是 1 时补一个零 */
const sshMpint = (b) => {
  let i = 0;
  while (i < b.length && b[i] === 0) i++;
  b = b.subarray(i);
  return sshStr(b.length && b[0] & 0x80 ? Buffer.concat([Buffer.from([0]), b]) : b);
};
const nameList = (a) => sshStr(a.join(','));
const u32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};
const u64 = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(n);
  return b;
};
/** 从 buf 的 pos 处读一个 string，返回 [内容, 下一个位置] */
function readStr(buf, pos) {
  const len = buf.readUInt32BE(pos);
  if (pos + 4 + len > buf.length) throw new RangeError('string 越界');
  return [buf.subarray(pos + 4, pos + 4 + len), pos + 4 + len];
}

/** 不加密的 SSH 包（块长 8） */
function plainPacket(payload) {
  let pad = 8 - ((5 + payload.length) % 8);
  if (pad < 4) pad += 8;
  return Buffer.concat([u32(1 + payload.length + pad), Buffer.from([pad]), payload, crypto.randomBytes(pad)]);
}

const X25519_SPKI = Buffer.from('302a300506032b656e032100', 'hex');
const MLKEM768_SPKI = Buffer.from('308204b2300b0609608648016503040402038204a100', 'hex');
const MLKEM768_CT = 1088;
const MLKEM768_PK = 1184;

/** 服务端这边的 ML-KEM-768 封装：用 Node 自带的实现，和客户端的 @noble/post-quantum 互相印证 */
function mlkemEncapsulate(publicKey) {
  if (typeof crypto.encapsulate === 'function') {
    const key = crypto.createPublicKey({ key: Buffer.concat([MLKEM768_SPKI, publicKey]), format: 'der', type: 'spki' });
    const r = crypto.encapsulate(key);
    return { cipherText: Buffer.from(r.ciphertext), sharedSecret: Buffer.from(r.sharedKey) };
  }
  // Node 太老没有原生 ML-KEM 时退回 noble（和客户端同一个库，只剩交换哈希和密钥派生是独立写的）
  const { ml_kem768 } = require('@noble/post-quantum/ml-kem.js');
  const r = ml_kem768.encapsulate(publicKey);
  return { cipherText: Buffer.from(r.cipherText), sharedSecret: Buffer.from(r.sharedSecret) };
}

const EC_SPEC = {
  p256: { type: 'ecdsa-sha2-nistp256', curve: 'nistp256', node: 'prime256v1', hash: 'sha256', size: 32 },
  p384: { type: 'ecdsa-sha2-nistp384', curve: 'nistp384', node: 'secp384r1', hash: 'sha384', size: 48 },
  p521: { type: 'ecdsa-sha2-nistp521', curve: 'nistp521', node: 'secp521r1', hash: 'sha512', size: 66 },
};
const RSA_SIG_HASH = { 'rsa-sha2-512': 'sha512', 'rsa-sha2-256': 'sha256', 'ssh-rsa': 'sha1' };

/** ECDSA 签名从 SSH 格式（mpint r、mpint s）转成定长的 r || s */
function ecdsaSshToP1363(raw, size) {
  const [r, p] = readStr(raw, 0);
  const [s] = readStr(raw, p);
  const fix = (x) => {
    x = x.subarray(Math.max(0, x.length - size));
    return Buffer.concat([Buffer.alloc(size - x.length), x]);
  };
  return Buffer.concat([fix(r), fix(s)]);
}

/**
 * 服务端（或 CA）的密钥：type、去掉类型名的公钥字段 fields、公钥 blob，
 * sign(data, sigType, hash) 返回 SSH 格式的签名（算法名 + 签名值）；hash 只给 RSA 用来故意签错
 */
function sshKeyPair(kind) {
  const ec = EC_SPEC[kind];
  const { privateKey, publicKey } =
    kind === 'rsa'
      ? generateKeyPairSync('rsa', { modulusLength: 2048 })
      : kind === 'ed25519'
        ? generateKeyPairSync('ed25519')
        : generateKeyPairSync('ec', { namedCurve: ec.node });
  const jwk = publicKey.export({ format: 'jwk' });
  const b = (s) => Buffer.from(s, 'base64url');
  const type = kind === 'rsa' ? 'ssh-rsa' : kind === 'ed25519' ? 'ssh-ed25519' : ec.type;
  const fields =
    kind === 'rsa'
      ? Buffer.concat([sshMpint(b(jwk.e)), sshMpint(b(jwk.n))])
      : kind === 'ed25519'
        ? sshStr(b(jwk.x))
        : Buffer.concat([sshStr(ec.curve), sshStr(Buffer.concat([Buffer.from([4]), b(jwk.x), b(jwk.y)]))]);
  return {
    type,
    fields,
    blob: Buffer.concat([sshStr(type), fields]),
    sign(data, sigType = kind === 'rsa' ? 'rsa-sha2-512' : type, hash) {
      let raw;
      if (kind === 'ed25519') raw = crypto.sign(null, data, privateKey);
      else if (kind === 'rsa') raw = crypto.sign(hash ?? RSA_SIG_HASH[sigType], data, privateKey);
      else {
        const rs = crypto.sign(ec.hash, data, { key: privateKey, dsaEncoding: 'ieee-p1363' });
        raw = Buffer.concat([sshMpint(rs.subarray(0, ec.size)), sshMpint(rs.subarray(ec.size))]);
      }
      return Buffer.concat([sshStr(sigType), sshStr(raw)]);
    },
  };
}

/**
 * 用 ca 给 key 签一张 OpenSSH 证书（PROTOCOL.certkeys；certType 2 是主机、1 是用户）。
 * ssh2 不核对证书内容（那是网关 src/sshcert.ts 的事），字段照常填，只为结构和真证书一样
 */
function makeCert(key, ca, certType = 2) {
  const body = Buffer.concat([
    sshStr(`${key.type}-cert-v01@openssh.com`),
    sshStr(crypto.randomBytes(32)), // nonce
    key.fields,
    u64(1n), // serial
    u32(certType),
    sshStr('unit-ssh2'), // key id
    sshStr(sshStr('127.0.0.1')), // principals
    u64(0n), // valid after
    u64(0xffffffffffffffffn), // valid before
    sshStr(''), // critical options
    sshStr(''), // extensions
    sshStr(''), // reserved
    sshStr(ca.blob),
  ]);
  return Buffer.concat([body, sshStr(ca.sign(body))]);
}

/**
 * 手写的 SSH 服务端，陪 ssh2 客户端走完一次密钥交换，再用自己派生的密钥解开客户端的第一个加密包。
 * o.serverKex：服务端提出的密钥交换算法（支持 mlkem768x25519-sha256、curve25519-sha256）；
 * o.hostKeyAlgos：服务端提出的主机公钥算法；o.hostKey：KEX_ECDH_REPLY 里的 K_S（公钥或证书）；
 * o.sign(H)：对交换哈希的签名；o.reply(cipherText, x25519)：改写后量子应答，用来造坏数据；
 * o.clientAlgorithms：客户端的 algorithms 配置。
 * 返回 { error: 客户端报的第一个错, negotiated: hostVerifier 被调时协商到的算法, verified: hostVerifier 收到的 K_S,
 *       cInitLength, kexInits: 客户端发了几次 KEXINIT, service: 第一个加密包解开且 MAC 对得上时的服务名, serverError }
 */
function fakeHandshake(o) {
  return new Promise((resolve) => {
    const res = { verified: [], kexInits: 0 };
    let sock;
    const server = net.createServer((s) => {
      sock = s;
      const V_S = 'SSH-2.0-unit-ssh2-fake';
      sock.write(`${V_S}\r\n`);
      sock.on('error', () => {});
      let buf = Buffer.alloc(0);
      let stage = 'ident';
      let seqIn = 0;
      let V_C, I_C, I_S, keys;
      const step = () => {
        for (;;) {
          if (stage === 'ident') {
            const i = buf.indexOf('\r\n');
            if (i === -1) return;
            V_C = buf.subarray(0, i).toString();
            buf = buf.subarray(i + 2);
            stage = 'plain';
            I_S = Buffer.concat([
              Buffer.from([MESSAGE.KEXINIT]),
              crypto.randomBytes(16),
              nameList(o.serverKex),
              nameList(o.hostKeyAlgos),
              nameList(['aes128-ctr']),
              nameList(['aes128-ctr']),
              nameList(['hmac-sha2-256']),
              nameList(['hmac-sha2-256']),
              nameList(['none']),
              nameList(['none']),
              nameList([]),
              nameList([]),
              Buffer.from([0]),
              u32(0),
            ]);
            sock.write(plainPacket(I_S));
            continue;
          }
          if (stage === 'plain') {
            if (buf.length < 4 || buf.length < 4 + buf.readUInt32BE(0)) return;
            const len = buf.readUInt32BE(0);
            const payload = Buffer.from(buf.subarray(5, 4 + len - buf[4]));
            buf = buf.subarray(4 + len);
            seqIn++;
            if (payload[0] === MESSAGE.KEXINIT) {
              I_C = payload;
              res.kexInits++;
            } else if (payload[0] === MESSAGE.KEXDH_INIT) {
              // 照 RFC 4253 7.1：选客户端列表里第一个服务端也支持的
              const kex = readStr(I_C, 17)[0].toString().split(',').find((a) => o.serverKex.includes(a));
              const [C_INIT] = readStr(payload, 1);
              res.cInitLength = C_INIT.length;
              const eph = generateKeyPairSync('x25519');
              const ephPub = eph.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
              const K_CL = crypto.diffieHellman({
                privateKey: eph.privateKey,
                publicKey: crypto.createPublicKey({
                  key: Buffer.concat([X25519_SPKI, C_INIT.subarray(-32)]),
                  format: 'der',
                  type: 'spki',
                }),
              });
              let S_REPLY, K;
              if (kex === PQ) {
                // C_INIT = ML-KEM-768 公钥 || X25519 公钥；S_REPLY = ML-KEM 密文 || X25519 公钥
                const { cipherText, sharedSecret } = mlkemEncapsulate(C_INIT.subarray(0, MLKEM768_PK));
                S_REPLY = o.reply ? o.reply(cipherText, ephPub) : Buffer.concat([cipherText, ephPub]);
                // K = SHA-256(K_PQ || K_CL)，按 string 编码（不是 mpint）
                K = sshStr(crypto.createHash('sha256').update(sharedSecret).update(K_CL).digest());
              } else {
                // curve25519-sha256（RFC 8731）：K 是 X25519 共享值，按 mpint 编码
                S_REPLY = ephPub;
                K = sshMpint(K_CL);
              }
              const H = crypto
                .createHash('sha256')
                .update(Buffer.concat([sshStr(V_C), sshStr(V_S), sshStr(I_C), sshStr(I_S), sshStr(o.hostKey)]))
                .update(Buffer.concat([sshStr(C_INIT), sshStr(S_REPLY), K]))
                .digest();
              sock.write(
                plainPacket(
                  Buffer.concat([Buffer.from([MESSAGE.KEXDH_REPLY]), sshStr(o.hostKey), sshStr(S_REPLY), sshStr(o.sign(H))]),
                ),
              );
              sock.write(plainPacket(Buffer.from([MESSAGE.NEWKEYS])));
              // RFC 4253 7.2：客户端到服务端的 IV 是 A、密钥是 C、MAC 密钥是 E；第一次交换的会话 id 就是 H
              const derive = (c, n) => crypto.createHash('sha256').update(K).update(H).update(c).update(H).digest().subarray(0, n);
              keys = { iv: derive('A', 16), key: derive('C', 16), mac: derive('E', 32) };
            } else if (payload[0] === MESSAGE.NEWKEYS) {
              stage = 'enc';
            }
            continue;
          }
          // 客户端验过交换哈希的签名才会发加密包（第一个是 SERVICE_REQUEST）
          if (buf.length < 16) return;
          const dec = crypto.createDecipheriv('aes-128-ctr', keys.key, keys.iv);
          const first = dec.update(buf.subarray(0, 16));
          const len = first.readUInt32BE(0);
          if (len > 35000 || (len + 4) % 16 !== 0) return sock.destroy();
          if (buf.length < 4 + len + 32) return;
          const packet = Buffer.concat([first, dec.update(buf.subarray(16, 4 + len))]);
          const mac = crypto.createHmac('sha256', keys.mac).update(u32(seqIn)).update(packet).digest();
          const payload = packet.subarray(5, 4 + len - packet[4]);
          if (mac.equals(buf.subarray(4 + len, 4 + len + 32)) && payload[0] === MESSAGE.SERVICE_REQUEST)
            res.service = readStr(payload, 1)[0].toString();
          return sock.destroy();
        }
      };
      sock.on('data', (d) => {
        buf = Buffer.concat([buf, d]);
        try {
          step();
        } catch (e) {
          res.serverError = e;
          sock.destroy();
        }
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const client = new Client();
      client.on('error', (e) => (res.error ??= e));
      client.on('close', () => {
        sock?.destroy();
        server.close();
        resolve(res);
      });
      client.connect({
        host: '127.0.0.1',
        port: server.address().port,
        username: 'u',
        password: 'p',
        readyTimeout: 3000,
        algorithms: o.clientAlgorithms,
        hostVerifier: (key) => {
          res.verified.push(Buffer.from(key));
          res.negotiated = { ...client._protocol._kex.negotiated };
          return true;
        },
      });
    });
  });
}

const ED = sshKeyPair('ed25519');
const OTHER_ED = sshKeyPair('ed25519');
const CA = sshKeyPair('ed25519');
const RSA = sshKeyPair('rsa');
const P256 = sshKeyPair('p256');
const P384 = sshKeyPair('p384');
const P521 = sshKeyPair('p521');

console.log('cfssh 补丁：后量子密钥交换');

await t('后量子和主机证书算法只在明确提出时协商，不进默认列表（cfssh-pq-patch、cfssh-cert-patch）', async () => {
  // 进了默认列表，ssh2 当服务端时也会提出 mlkem（它只实现了客户端），别的调用方也会意外协商到证书
  assert.ok(SUPPORTED_KEX.includes(PQ));
  assert.ok(!DEFAULT_KEX.includes(PQ));
  for (const algo of [
    'ssh-ed25519-cert-v01@openssh.com',
    'ecdsa-sha2-nistp256-cert-v01@openssh.com',
    'ecdsa-sha2-nistp384-cert-v01@openssh.com',
    'ecdsa-sha2-nistp521-cert-v01@openssh.com',
    'rsa-sha2-512-cert-v01@openssh.com',
    'rsa-sha2-256-cert-v01@openssh.com',
  ]) {
    assert.ok(SUPPORTED_SERVER_HOST_KEY.includes(algo), algo);
    assert.ok(!DEFAULT_SERVER_HOST_KEY.includes(algo), algo);
  }
});

const PQ_CLIENT = { kex: [PQ, 'curve25519-sha256'], serverHostKey: ['ssh-ed25519'] };
const pqHandshake = (reply) =>
  fakeHandshake({
    serverKex: [PQ, 'curve25519-sha256'],
    hostKeyAlgos: ['ssh-ed25519'],
    hostKey: ED.blob,
    sign: (H) => ED.sign(H),
    reply,
    clientAlgorithms: PQ_CLIENT,
  });

/** 握手失败的共同要求：报 handshake 级的错、没发出加密包、没有重新协商（悄悄换成 curve25519） */
function assertPqFailed(res, message, label) {
  assert.equal(res.serverError, undefined, label);
  assert.equal(res.negotiated?.kex, PQ, label);
  assert.equal(res.error?.level, 'handshake', label);
  assert.match(String(res.error?.message), message, label);
  assert.equal(res.service, undefined, label);
  assert.equal(res.kexInits, 1, label);
}

await t('后量子：mlkem768x25519-sha256 握手成功，客户端派生的密钥和服务端独立算的一致（cfssh-pq-patch）', async () => {
  const res = await pqHandshake();
  assert.equal(res.serverError, undefined);
  // 两边都支持时选它，而不是 curve25519
  assert.equal(res.negotiated?.kex, PQ);
  // C_INIT = ML-KEM-768 公钥（1184 字节）|| X25519 公钥（32 字节）
  assert.equal(res.cInitLength, MLKEM768_PK + 32);
  // 服务端用自己派生的密钥解开了客户端第一个加密包、MAC 也对：K 的编码（string 不是 mpint）、交换哈希、密钥派生都和对端一致
  assert.equal(res.service, 'ssh-userauth');
});

await t('后量子：服务端应答长度不对（少一字节、多一字节、为空）就断开（cfssh-pq-patch）', async () => {
  const cases = [
    ['少一字节', (ct, x) => Buffer.concat([ct, x.subarray(0, 31)]), MLKEM768_CT + 31],
    ['多一字节', (ct, x) => Buffer.concat([ct, x, Buffer.from([0])]), MLKEM768_CT + 33],
    ['为空', () => Buffer.alloc(0), 0],
  ];
  for (const [label, reply, len] of cases) {
    const res = await pqHandshake(reply);
    assertPqFailed(res, new RegExp(`Invalid server reply length: ${len}$`), label);
  }
});

await t('后量子：服务端的 X25519 公钥是全零或小阶点就断开（cfssh-pq-patch）', async () => {
  // 这类公钥算出的共享值是全零，等于 X25519 那一半没有贡献密钥
  const cases = [
    ['全零', (ct) => Buffer.concat([ct, Buffer.alloc(32)])],
    ['小阶点 1', (ct) => Buffer.concat([ct, Buffer.from([1]), Buffer.alloc(31)])],
  ];
  for (const [label, reply] of cases) {
    const res = await pqHandshake(reply);
    assertPqFailed(res, /Error while computing DH secret \(mlkem768x25519\)/, label);
  }
});

await t('后量子：ML-KEM 密文被改就握手失败，不会回退到 curve25519（cfssh-pq-patch）', async () => {
  // ML-KEM 解封装失败时不报错、而是给一个伪随机的共享值（隐式拒绝），要靠交换哈希的签名对不上来发现
  const cases = [
    [
      '翻一位',
      (ct, x) => {
        const c = Buffer.from(ct);
        c[10] ^= 1;
        return Buffer.concat([c, x]);
      },
    ],
    ['全是 0xff', (ct, x) => Buffer.concat([Buffer.alloc(ct.length, 0xff), x])],
  ];
  for (const [label, reply] of cases) {
    const res = await pqHandshake(reply);
    assertPqFailed(res, /signature verification failed/, label);
  }
});

console.log('cfssh 补丁：OpenSSH 证书');

const CERT_CLIENT_HOST_KEYS = [
  'rsa-sha2-512-cert-v01@openssh.com',
  'rsa-sha2-256-cert-v01@openssh.com',
  'ecdsa-sha2-nistp384-cert-v01@openssh.com',
  'ecdsa-sha2-nistp521-cert-v01@openssh.com',
  'ssh-ed25519-cert-v01@openssh.com',
  'ecdsa-sha2-nistp256-cert-v01@openssh.com',
  'rsa-sha2-512',
  'rsa-sha2-256',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'ssh-ed25519',
  'ecdsa-sha2-nistp256',
];

/** 服务端只提出 algo、出示 hostKey、用 signer 按 sigType 签交换哈希；密钥交换用 curve25519，和后量子的用例分开 */
const certHandshake = ({ algo, hostKey, signer, sigType, hash, clientHostKeys = CERT_CLIENT_HOST_KEYS }) =>
  fakeHandshake({
    serverKex: ['curve25519-sha256'],
    hostKeyAlgos: [algo],
    hostKey,
    sign: (H) => signer.sign(H, sigType, hash),
    clientAlgorithms: { kex: ['curve25519-sha256'], serverHostKey: clientHostKeys },
  });

/** 握手失败的共同要求：报 handshake 级的错、没发出加密包；mustNotVerify 时 hostVerifier 根本没被调 */
function assertCertFailed(res, message, label, mustNotVerify) {
  assert.equal(res.serverError, undefined, label);
  assert.equal(res.error?.level, 'handshake', label);
  assert.match(String(res.error?.message), message, label);
  assert.equal(res.service, undefined, label);
  if (mustNotVerify) assert.equal(res.verified.length, 0, label);
}

await t('主机证书：Ed25519、ECDSA、RSA 证书握手成功，hostVerifier 拿到整张证书（cfssh-cert-patch）', async () => {
  const cases = [
    ['ssh-ed25519-cert-v01@openssh.com', ED],
    ['ecdsa-sha2-nistp256-cert-v01@openssh.com', P256],
    ['ecdsa-sha2-nistp384-cert-v01@openssh.com', P384],
    ['ecdsa-sha2-nistp521-cert-v01@openssh.com', P521],
    // RSA 证书的 blob 类型一直是 ssh-rsa-cert-v01，签名算法按协商的走
    ['rsa-sha2-512-cert-v01@openssh.com', RSA, 'rsa-sha2-512'],
    ['rsa-sha2-256-cert-v01@openssh.com', RSA, 'rsa-sha2-256'],
  ];
  for (const [algo, key, sigType] of cases) {
    const cert = makeCert(key, CA);
    const res = await certHandshake({ algo, hostKey: cert, signer: key, sigType });
    assert.equal(res.serverError, undefined, algo);
    assert.equal(res.error, undefined, algo);
    assert.equal(res.negotiated?.serverHostKey, algo);
    // 网关要在 hostVerifier 里核对 CA 签名、主机名和有效期，拿到的必须是证书本身
    assert.equal(res.verified.length, 1, algo);
    assert.ok(res.verified[0].equals(cert), algo);
    // 用证书里那把公钥验过了交换哈希的签名，客户端才会往下发加密包
    assert.equal(res.service, 'ssh-userauth', algo);
  }
});

await t('主机证书：交换哈希不是证书里那把公钥签的就失败（cfssh-cert-patch）', async () => {
  const cert = makeCert(ED, CA);
  // 别的 Ed25519 密钥；以及证书末尾那把 CA 公钥（解析证书时取错字段就会拿它来验）
  for (const [label, signer] of [
    ['别的密钥', OTHER_ED],
    ['CA 的密钥', CA],
  ]) {
    const res = await certHandshake({ algo: 'ssh-ed25519-cert-v01@openssh.com', hostKey: cert, signer });
    assertCertFailed(res, /signature verification failed/, label);
  }
});

await t('主机证书：协商的公钥类型和出示的不符就失败，hostVerifier 都不调（cfssh-cert-patch）', async () => {
  // 登记过公钥的主机只协商普通公钥；这时收下证书，网关的 hostVerifier 就会被喂进一张没要过的证书
  const cases = [
    ['rsa-sha2-512', makeCert(RSA, CA), RSA],
    ['rsa-sha2-256', makeCert(RSA, CA), RSA, 'rsa-sha2-256'],
    ['ssh-ed25519', makeCert(ED, CA), ED],
    ['ecdsa-sha2-nistp256', makeCert(P256, CA), P256],
    // 反过来：协商了证书却只给裸公钥，或者给的是别的类型的证书
    ['ssh-ed25519-cert-v01@openssh.com', ED.blob, ED],
    ['rsa-sha2-512-cert-v01@openssh.com', RSA.blob, RSA],
    ['ecdsa-sha2-nistp384-cert-v01@openssh.com', makeCert(ED, CA), ED],
  ];
  for (const [algo, hostKey, signer, sigType] of cases) {
    const res = await certHandshake({ algo, hostKey, signer, sigType });
    assertCertFailed(res, /Host key does not match negotiated type/, algo, true);
  }
});

await t('主机证书：交换哈希的签名算法和协商的不符就失败（cfssh-cert-patch）', async () => {
  const rsaCert = makeCert(RSA, CA);
  const cases = [
    // 降级到 SHA-1
    ['rsa-sha2-512-cert-v01@openssh.com', rsaCert, RSA, 'ssh-rsa'],
    ['rsa-sha2-256-cert-v01@openssh.com', rsaCert, RSA, 'rsa-sha2-512'],
    // 签名算法名应该是内层公钥的，不是证书的
    ['rsa-sha2-512-cert-v01@openssh.com', rsaCert, RSA, 'rsa-sha2-512-cert-v01@openssh.com', 'sha512'],
    ['ssh-ed25519-cert-v01@openssh.com', makeCert(ED, CA), ED, 'ssh-ed25519-cert-v01@openssh.com'],
    ['ecdsa-sha2-nistp256-cert-v01@openssh.com', makeCert(P256, CA), P256, 'ecdsa-sha2-nistp384'],
  ];
  for (const [algo, hostKey, signer, sigType, hash] of cases) {
    const res = await certHandshake({ algo, hostKey, signer, sigType, hash });
    assertCertFailed(res, /Wrong signature type/, `${algo} / ${sigType}`);
  }
  // 名字写对了，但实际用 SHA-256 签：验签的哈希要按协商的证书算法取 SHA-512
  const res = await certHandshake({
    algo: 'rsa-sha2-512-cert-v01@openssh.com',
    hostKey: rsaCert,
    signer: RSA,
    sigType: 'rsa-sha2-512',
    hash: 'sha256',
  });
  assertCertFailed(res, /signature verification failed/, 'rsa-sha2-512 名字配 SHA-256 签名');
});

/** 用带证书的私钥登录 ssh2 服务端，返回服务端收到的带签名的那次 publickey 请求 */
function certLogin(certKey) {
  return new Promise((resolve, reject) => {
    let signed;
    const server = new Server({ hostKeys: [HOST_KEY] }, (conn) => {
      conn.on('error', () => {});
      conn.on('authentication', (ctx) => {
        if (ctx.method !== 'publickey') return ctx.reject(['publickey']);
        // 先问「这把公钥行不行」（不带签名），回 PK_OK 让客户端签名
        if (!ctx.signature) return ctx.accept();
        signed = { algo: ctx.key.algo, data: Buffer.from(ctx.key.data), signature: Buffer.from(ctx.signature), blob: Buffer.from(ctx.blob) };
        // 签名在用例里核对；这里放行，让连接尽快结束
        ctx.accept();
      });
    });
    server.listen(0, '127.0.0.1', () => {
      const client = new Client();
      let tried = false;
      client.on('error', () => {});
      client.once('ready', () => {
        client.end();
        server.close();
        resolve(signed);
      });
      client.once('close', () => {
        server.close();
        reject(new Error('连接在就绪前关闭'));
      });
      client.connect({
        host: '127.0.0.1',
        port: server.address().port,
        username: 'u',
        // 和网关 src/session.ts 一样：authHandler 直接给出带证书的私钥
        authHandler: () => (tried ? false : ((tried = true), { type: 'publickey', username: 'u', key: certKey })),
      });
    });
  });
}

await t('用户证书：登录签名写内层公钥的算法名，签名值按内层公钥的格式编码（cfssh-cert-patch）', async () => {
  const cases = [
    ['ed25519', undefined],
    ['ecdsa', { bits: 256 }, 'sha256', 32],
    ['ecdsa', { bits: 384 }, 'sha384', 48],
    ['ecdsa', { bits: 521 }, 'sha512', 66],
  ];
  for (const [kind, opts, hash, size] of cases) {
    const key = utils.parseKey(utils.generateKeyPairSync(kind, opts).private);
    const pub = key.getPublicSSH();
    const cert = makeCert({ type: key.type, fields: pub.subarray(4 + pub.readUInt32BE(0)) }, CA, 1);
    const certType = `${key.type}-cert-v01@openssh.com`;
    // 和网关 src/sshcert.ts 的 certifiedKey 一样：类型和公钥换成证书，签名还用原来的私钥
    const certKey = Object.create(key, {
      type: { value: certType, enumerable: true },
      getPublicSSH: { value: () => cert },
    });
    const signed = await certLogin(certKey);
    assert.ok(signed, key.type);
    // 请求里的公钥算法和 blob 是证书
    assert.equal(signed.algo, certType);
    assert.ok(signed.data.equals(cert), key.type);
    // 签名里的算法名是内层公钥的（OpenSSH 只认这个），不是证书的
    const [sigAlgo, p] = readStr(signed.signature, 0);
    const [raw] = readStr(signed.signature, p);
    assert.equal(sigAlgo.toString(), key.type);
    // 签名值按内层公钥的 SSH 格式编码（ECDSA 是 mpint r、mpint s，不是 DER），用内层公钥验得过
    const publicKey = crypto.createPublicKey(key.getPublicPEM());
    const ok =
      kind === 'ed25519'
        ? crypto.verify(null, signed.blob, publicKey, raw)
        : crypto.verify(hash, signed.blob, { key: publicKey, dsaEncoding: 'ieee-p1363' }, ecdsaSshToP1363(raw, size));
    assert.ok(ok, key.type);
  }
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
