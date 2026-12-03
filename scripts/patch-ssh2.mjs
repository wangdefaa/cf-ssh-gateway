// 给 ssh2 1.17.0 打补丁（wrangler dev / deploy 前和 npm install 后自动执行）：
// - 主机证书：可以协商 *-cert-v01@openssh.com 主机公钥算法，握手签名用证书里面的公钥核对。
//   证书本身（CA 签名、主机名、有效期）由网关的 hostVerifier 核对（src/sshcert.ts），ssh2 不看。
// - 用户证书：用 ssh-ed25519、ECDSA 证书登录时，签名里写里面那把公钥的算法名，而不是证书的算法名。
// - 后量子密钥交换：mlkem768x25519-sha256（ML-KEM-768 + X25519 混合，OpenSSH 9.9 起支持），只实现客户端。
//   ssh2 的握手是同步的，运行时的 ML-KEM 只有异步的 WebCrypto，所以 ML-KEM 用 @noble/post-quantum。
// 补丁按原文锚点替换，锚点对不上（ssh2 换了版本、文件被改过）就报错退出，不会悄悄带着没打补丁的 ssh2 上线。
// 已经打过的不重复打。新补丁只能追加，不要改已有补丁替换成的内容：已经打过补丁的 node_modules 会对不上锚点。
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DIR = path.join(ROOT, 'node_modules', 'ssh2');
const VERSION = '1.17.0';
const MARK = 'cfssh-cert-patch';
const PQ_MARK = 'cfssh-pq-patch';

const PATCHES = {
  'lib/protocol/constants.js': [
    [
      `const SUPPORTED_SERVER_HOST_KEY = DEFAULT_SERVER_HOST_KEY.concat([
  'ssh-dss',
]);`,
      `const SUPPORTED_SERVER_HOST_KEY = DEFAULT_SERVER_HOST_KEY.concat([
  'ssh-dss',
  // ${MARK}: OpenSSH host certificates, only negotiated when listed explicitly
  'ssh-ed25519-cert-v01@openssh.com',
  'ecdsa-sha2-nistp256-cert-v01@openssh.com',
  'ecdsa-sha2-nistp384-cert-v01@openssh.com',
  'ecdsa-sha2-nistp521-cert-v01@openssh.com',
  'rsa-sha2-512-cert-v01@openssh.com',
  'rsa-sha2-256-cert-v01@openssh.com',
]);`,
    ],
    [
      `const SUPPORTED_KEX = DEFAULT_KEX.concat([
`,
      `const SUPPORTED_KEX = DEFAULT_KEX.concat([
  // ${PQ_MARK}: ML-KEM-768 + X25519 hybrid, only negotiated when listed explicitly
  'mlkem768x25519-sha256',
`,
    ],
  ],
  'lib/protocol/kex.js': [
    [
      `const { parseDERKey } = require('./keyParser.js');
`,
      `const { parseDERKey } = require('./keyParser.js');
// ${MARK}: host certificate algorithm -> certificate blob type, inner key type,
// signature type and hash used for the exchange hash signature
const CFSSH_HOST_CERTS = {
  'ssh-ed25519-cert-v01@openssh.com': {
    blob: 'ssh-ed25519-cert-v01@openssh.com', key: 'ssh-ed25519',
    sig: 'ssh-ed25519', hash: undefined,
  },
  'ecdsa-sha2-nistp256-cert-v01@openssh.com': {
    blob: 'ecdsa-sha2-nistp256-cert-v01@openssh.com', key: 'ecdsa-sha2-nistp256',
    sig: 'ecdsa-sha2-nistp256', hash: undefined,
  },
  'ecdsa-sha2-nistp384-cert-v01@openssh.com': {
    blob: 'ecdsa-sha2-nistp384-cert-v01@openssh.com', key: 'ecdsa-sha2-nistp384',
    sig: 'ecdsa-sha2-nistp384', hash: undefined,
  },
  'ecdsa-sha2-nistp521-cert-v01@openssh.com': {
    blob: 'ecdsa-sha2-nistp521-cert-v01@openssh.com', key: 'ecdsa-sha2-nistp521',
    sig: 'ecdsa-sha2-nistp521', hash: undefined,
  },
  'rsa-sha2-512-cert-v01@openssh.com': {
    blob: 'ssh-rsa-cert-v01@openssh.com', key: 'ssh-rsa',
    sig: 'rsa-sha2-512', hash: 'sha512',
  },
  'rsa-sha2-256-cert-v01@openssh.com': {
    blob: 'ssh-rsa-cert-v01@openssh.com', key: 'ssh-rsa',
    sig: 'rsa-sha2-256', hash: 'sha256',
  },
};
`,
    ],
    [
      `        if (sigType !== negotiated.serverHostKey) {`,
      `        const cfsshSig = CFSSH_HOST_CERTS[negotiated.serverHostKey]; // ${MARK}
        if (sigType !== (cfsshSig ? cfsshSig.sig : negotiated.serverHostKey)) {`,
    ],
    [
      `          bufferParser.init(this._hostKey, 0);
          const name = bufferParser.readString(true);
          const hostKey = this._hostKey.slice(bufferParser.pos());`,
      `          bufferParser.init(this._hostKey, 0);
          let name = bufferParser.readString(true);
          // ${MARK}: a host certificate signs with its inner key: skip the nonce,
          // the key fields follow (anything after them is ignored by parseDERKey)
          const cfsshCert = CFSSH_HOST_CERTS[negotiated.serverHostKey];
          if (cfsshCert && name === cfsshCert.blob) {
            bufferParser.readString();
            name = cfsshCert.key;
          }
          const hostKey = this._hostKey.slice(bufferParser.pos());`,
    ],
    [
      `        switch (this.negotiated.serverHostKey) {
          case 'rsa-sha2-256': hashAlgo = 'sha256'; break;
          case 'rsa-sha2-512': hashAlgo = 'sha512'; break;
        }

        this._protocol._debug
          && this._protocol._debug('Verifying signature ...');`,
      `        switch (this.negotiated.serverHostKey) {
          case 'rsa-sha2-256': hashAlgo = 'sha256'; break;
          case 'rsa-sha2-512': hashAlgo = 'sha512'; break;
        }
        if (cfsshSig) // ${MARK}
          hashAlgo = cfsshSig.hash;

        this._protocol._debug
          && this._protocol._debug('Verifying signature ...');`,
    ],
    [
      `                case 'rsa-sha2-256':
                case 'rsa-sha2-512':
                  if (hostPubKeyType === 'ssh-rsa')
                    break;
                // FALLTHROUGH
                default:`,
      `                case 'rsa-sha2-256':
                case 'rsa-sha2-512':
                  if (hostPubKeyType === 'ssh-rsa')
                    break;
                // FALLTHROUGH
                case 'rsa-sha2-256-cert-v01@openssh.com':
                case 'rsa-sha2-512-cert-v01@openssh.com':
                  // ${MARK}: RSA certificates keep the ssh-rsa-cert blob type
                  if (hostPubKeyType === 'ssh-rsa-cert-v01@openssh.com'
                      && CFSSH_HOST_CERTS[this.negotiated.serverHostKey])
                    break;
                // FALLTHROUGH
                default:`,
    ],
    [
      `  class ECDHExchange extends KeyExchange {
`,
      `  // ${PQ_MARK}: mlkem768x25519-sha256 (draft-ietf-sshm-mlkem-hybrid-kex), client side only.
  // C_INIT = ML-KEM-768 public key || X25519 public key
  // S_REPLY = ML-KEM-768 ciphertext || X25519 public key
  // K = SHA-256(ML-KEM shared secret || X25519 shared secret), encoded as a string (not an mpint),
  // which is what finish() and the key derivation produce for a raw buffer.
  const { ml_kem768: CFSSH_MLKEM768 } = require('@noble/post-quantum/ml-kem.js');
  // DER SubjectPublicKeyInfo prefix of a raw X25519 public key
  const CFSSH_X25519_SPKI = Buffer.from('302a300506032b656e032100', 'hex');
  class MlKem768X25519Exchange extends KeyExchange {
    constructor(hashName, ...args) {
      super(...args);

      this.type = 'mlkem768x25519';
      this.hashName = hashName;
      this._keys = null;
    }
    generateKeys() {
      if (this._keys)
        return;
      const kem = CFSSH_MLKEM768.keygen();
      const ecdh = generateKeyPairSync('x25519');
      const ecdhPublic =
        ecdh.publicKey.export({ type: 'spki', format: 'der' }).slice(-32);
      this._keys = {
        kem,
        ecdh,
        public: Buffer.concat([Buffer.from(kem.publicKey), ecdhPublic]),
      };
    }
    getPublicKey() {
      this.generateKeys();
      return this._keys.public;
    }
    convertPublicKey(key) {
      return key;
    }
    computeSecret(serverReply) {
      this.generateKeys();

      try {
        const ctLen = CFSSH_MLKEM768.lengths.cipherText;
        if (serverReply.length !== ctLen + 32)
          throw new Error('Invalid server reply length: ' + serverReply.length);
        const kemSecret = CFSSH_MLKEM768.decapsulate(
          serverReply.subarray(0, ctLen),
          this._keys.kem.secretKey
        );
        const ecdhSecret = diffieHellman({
          privateKey: this._keys.ecdh.privateKey,
          publicKey: createPublicKey({
            key: Buffer.concat([CFSSH_X25519_SPKI, serverReply.subarray(ctLen)]),
            type: 'spki',
            format: 'der',
          }),
        });
        if (ecdhSecret.length !== 32 || ecdhSecret.every((b) => b === 0))
          throw new Error('Invalid X25519 shared secret');
        return createHash(this.hashName)
                 .update(kemSecret)
                 .update(ecdhSecret)
                 .digest();
      } catch (ex) {
        return ex;
      }
    }
  }

  class ECDHExchange extends KeyExchange {
`,
    ],
    [
      `        case 'ecdh-sha2-nistp256':
          return new ECDHExchange('prime256v1', 'sha256', ...args);`,
      `        // ${PQ_MARK}: client only (args[1] is the protocol)
        case 'mlkem768x25519-sha256':
          if (args[1]._server)
            break;
          return new MlKem768X25519Exchange('sha256', ...args);

        case 'ecdh-sha2-nistp256':
          return new ECDHExchange('prime256v1', 'sha256', ...args);`,
    ],
  ],
  'lib/protocol/Protocol.js': [
    [
      `  writeUInt32BE,
} = require('./utils.js');
`,
      `  writeUInt32BE,
} = require('./utils.js');
// ${MARK}: user certificate algorithm -> signature algorithm of its inner key
const CFSSH_USER_CERT_SIG = {
  'ssh-ed25519-cert-v01@openssh.com': 'ssh-ed25519',
};
`,
    ],
    [
      `    cbSign(packet, (signature) => {
      signature = convertSignature(signature, keyType);
      if (signature === false)
        throw new Error('Error while converting handshake signature');

      const sigLen = signature.length;
      p = this._packetRW.write.allocStart;
      packet = this._packetRW.write.alloc(
        1 + 4 + userLen + 4 + 14 + 4 + 9 + 1 + 4 + algoLen + 4 + pubKeyLen + 4
          + 4 + algoLen + 4 + sigLen
      );`,
      `    cbSign(packet, (signature) => {
      // ${MARK}
      const sigAlgo = CFSSH_USER_CERT_SIG[keyAlgo] || keyAlgo;
      const sigAlgoLen = Buffer.byteLength(sigAlgo);
      signature = convertSignature(signature, CFSSH_USER_CERT_SIG[keyType] || keyType);
      if (signature === false)
        throw new Error('Error while converting handshake signature');

      const sigLen = signature.length;
      p = this._packetRW.write.allocStart;
      packet = this._packetRW.write.alloc(
        1 + 4 + userLen + 4 + 14 + 4 + 9 + 1 + 4 + algoLen + 4 + pubKeyLen + 4
          + 4 + sigAlgoLen + 4 + sigLen
      );`,
    ],
    [
      `      writeUInt32BE(packet, 4 + algoLen + 4 + sigLen, p += pubKeyLen);

      writeUInt32BE(packet, algoLen, p += 4);
      packet.utf8Write(keyAlgo, p += 4, algoLen);

      writeUInt32BE(packet, sigLen, p += algoLen);
      packet.set(signature, p += 4);`,
      `      writeUInt32BE(packet, 4 + sigAlgoLen + 4 + sigLen, p += pubKeyLen);

      writeUInt32BE(packet, sigAlgoLen, p += 4); // ${MARK}
      packet.utf8Write(sigAlgo, p += 4, sigAlgoLen);

      writeUInt32BE(packet, sigLen, p += sigAlgoLen);
      packet.set(signature, p += 4);`,
    ],
    [
      `const CFSSH_USER_CERT_SIG = {
  'ssh-ed25519-cert-v01@openssh.com': 'ssh-ed25519',
};
`,
      `const CFSSH_USER_CERT_SIG = {
  'ssh-ed25519-cert-v01@openssh.com': 'ssh-ed25519',
};
// ${PQ_MARK}: the gateway signs short-lived user certificates for P-384 keys
Object.assign(CFSSH_USER_CERT_SIG, {
  'ecdsa-sha2-nistp256-cert-v01@openssh.com': 'ecdsa-sha2-nistp256',
  'ecdsa-sha2-nistp384-cert-v01@openssh.com': 'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521-cert-v01@openssh.com': 'ecdsa-sha2-nistp521',
});
`,
    ],
  ],
};

function fail(msg) {
  console.error(`ssh2 补丁：${msg}`);
  process.exit(1);
}

const pkgFile = path.join(DIR, 'package.json');
if (!fs.existsSync(pkgFile)) fail('缺少 node_modules/ssh2，请先执行 npm install');
const version = JSON.parse(fs.readFileSync(pkgFile, 'utf8')).version;
if (version !== VERSION) fail(`补丁是给 ssh2 ${VERSION} 写的，装的是 ${version}。升级 ssh2 要先核对并更新 scripts/patch-ssh2.mjs`);

let applied = 0;
for (const [rel, list] of Object.entries(PATCHES)) {
  const file = path.join(DIR, rel);
  let text = fs.readFileSync(file, 'utf8');
  let changed = false;
  for (const [from, to] of list) {
    if (text.includes(to)) continue;
    const n = text.split(from).length - 1;
    if (n !== 1) fail(`${rel} 里的锚点出现了 ${n} 次（应该正好 1 次），文件和预期的不一样，没有改动它`);
    text = text.replace(from, () => to);
    changed = true;
    applied++;
  }
  if (changed) fs.writeFileSync(file, text);
}
if (applied) console.log(`ssh2 补丁：改了 ${applied} 处`);
