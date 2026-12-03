# vendor/ssh2

网关用的 SSH 库，收进仓库自己维护。

原版是 [mscdex/ssh2](https://github.com/mscdex/ssh2) 1.17.0，MIT 许可，见 `LICENSE`。取自 npm 包 `ssh2@1.17.0`（解开的目录是 `mscdex-ssh2-5c506eb`，integrity `sha512-wPldCk3asibAjQ/kziWQQt1Wh3PgDFpC0XpwclzKcdT1vql6KeYxf5LIt4nlFkUeR8WuphYMKqUA56X4rjbfgQ==`）。2026-12-03 收进来。

为什么收进来：上游只有一位维护者，最后一个版本是 2025-08-20 发的，别人提的修复一直没合；网关又要用它没有的功能（OpenSSH 证书、后量子密钥交换）。以前是 `npm install` 之后用 `scripts/patch-ssh2.mjs` 按源码锚点打补丁，现在直接改源码。

根目录的 `package.json` 用 `"ssh2": "file:vendor/ssh2"` 引用，`node_modules/ssh2` 是指向这里的软链，代码里照旧写 `import ... from 'ssh2'`。类型仍然用 `@types/ssh2`。

## 和原版的区别

只留了 `lib/` 和 `LICENSE`。

- 删了原生加速模块的源码（`lib/protocol/crypto/src/`、`lib/protocol/crypto/binding.gyp`）和安装脚本。Workers 上用不了它们，`crypto.js` 在 try 里加载编译好的模块，找不到就用纯 JS。
- `package.json` 去掉了可选依赖 `cpu-features`、`nan`，加了 `@noble/post-quantum`。
- `poly1305.js` 和 `cpu-features` 在 `wrangler.jsonc` 里换成 `src/shims/` 的替身，`agent.js` 用到的 `__dirname` 由 `define` 注入。这些没改源码。

改过的代码都带注释标记，`grep -rn cfssh- vendor/ssh2/lib` 能列全：

- `cfssh-cert-patch`：OpenSSH 证书。
  - `protocol/constants.js`：`SUPPORTED_SERVER_HOST_KEY` 加上 6 种主机证书算法。不进默认列表，网关明确提出才协商。
  - `protocol/kex.js`：主机证书算法和证书类型、内层公钥、签名算法的对照表；握手签名用证书里的公钥核对。证书本身（CA 签名、主机名、有效期）由网关的 `src/sshcert.ts` 在 hostVerifier 里核对。
  - `protocol/Protocol.js`：用证书登录时，签名里写内层公钥的算法名，而不是证书的算法名。Ed25519、P-256、P-384、P-521 都有。
- `cfssh-pq-patch`：后量子密钥交换。
  - `protocol/constants.js`：`SUPPORTED_KEX` 加上 `mlkem768x25519-sha256`，同样不进默认列表。
  - `protocol/kex.js`：`MlKem768X25519Exchange`，只实现客户端。ML-KEM-768 用 `@noble/post-quantum`：ssh2 的握手是同步的，而 Workers 的 WebCrypto ML-KEM 是异步的。X25519 用运行时的 `crypto`。

## 和原版比对

```bash
npm pack ssh2@1.17.0
tar xzf ssh2-1.17.0.tgz
diff -ru mscdex-ssh2-5c506eb/lib vendor/ssh2/lib
```

除了上面删掉的两项，差异应该只有带 `cfssh-` 标记的地方。

## 维护规则

- 改动照原版的风格写（CommonJS、2 空格缩进、英文注释），每处加 `cfssh-` 开头的标记。新功能用新的标记名，并补进上面的清单。
- 改完跑 `npm run test:unit` 和 `npm run test:e2e`。和真实 OpenSSH 的握手只在 e2e 里测。
- 网关读了几处内部字段：`src/algorithms.ts` 的 `negotiatedKex`（`_protocol._kex.negotiated`），`src/session.ts` 发信号用的 `_protocol.signal`。改 `Protocol` 或 `kex` 的结构时一起核对。
- 合上游的修复按提交挑着合，合了就从下面的清单里挪到「已合入」。

## 上游待评估的修复

截至 2026-12-03 上游还没合、可能和网关有关的 PR，还没核对对网关有没有影响：

- [mscdex/ssh2#1525](https://github.com/mscdex/ssh2/pull/1525)：通道窗口调整后写入卡住。
- [mscdex/ssh2#1528](https://github.com/mscdex/ssh2/pull/1528)：对方关闭 SFTP 通道时没回应。
- [mscdex/ssh2#1530](https://github.com/mscdex/ssh2/pull/1530)：OpenSSH 10.6 下的 RSA 公钥认证。标题写的是服务端和协议层，要看客户端有没有受影响。
- [mscdex/ssh2#1532](https://github.com/mscdex/ssh2/pull/1532)：半开通道等服务器关闭。
- [mscdex/ssh2#1533](https://github.com/mscdex/ssh2/pull/1533)：首字节为 0 的 Ed25519 公钥。

已合入：暂无。
