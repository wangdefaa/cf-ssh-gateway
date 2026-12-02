// 给 ssh2 1.17.0 打补丁，让它认 OpenSSH 证书（wrangler dev / deploy 前和 npm install 后自动执行）：
// - 主机证书：可以协商 *-cert-v01@openssh.com 主机公钥算法，握手签名用证书里面的公钥核对。
//   证书本身（CA 签名、主机名、有效期）由网关的 hostVerifier 核对（src/sshcert.ts），ssh2 不看。
// - 用户证书：用 ssh-ed25519 证书登录时，签名里写 ssh-ed25519，而不是证书的算法名。
// 补丁按原文锚点替换，锚点对不上（ssh2 换了版本、文件被改过）就报错退出，不会悄悄带着没打补丁的 ssh2 上线。
// 已经打过的不重复打。
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DIR = path.join(ROOT, 'node_modules', 'ssh2');
const VERSION = '1.17.0';
const MARK = 'cfssh-cert-patch';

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
