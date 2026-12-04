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

改过的代码都带注释标记，`grep -rn cfssh- vendor/ssh2/lib` 能列全。合进来的上游修复标 `cfssh-upstream`，见文末。

- `cfssh-cert-patch`：OpenSSH 证书。
  - `protocol/constants.js`：`SUPPORTED_SERVER_HOST_KEY` 加上 6 种主机证书算法。不进默认列表，网关明确提出才协商。
  - `protocol/kex.js`：主机证书算法和证书类型、内层公钥、签名算法的对照表；握手签名用证书里的公钥核对。证书本身（CA 签名、主机名、有效期）由网关的 `src/sshcert.ts` 在 hostVerifier 里核对。
  - `protocol/Protocol.js`：用证书登录时，签名里写内层公钥的算法名，而不是证书的算法名。Ed25519、P-256、P-384、P-521 都有。
- `cfssh-pq-patch`：后量子密钥交换。
  - `protocol/constants.js`：`SUPPORTED_KEX` 加上 `mlkem768x25519-sha256`，同样不进默认列表。
  - `protocol/kex.js`：`MlKem768X25519Exchange`，只实现客户端。ML-KEM-768 用 `@noble/post-quantum`：ssh2 的握手是同步的，而 Workers 的 WebCrypto ML-KEM 是异步的。X25519 用运行时的 `crypto`。
- `cfssh-sftp-patch`：连接断了以后 SFTP 回调不丢。`protocol/SFTP.js` 在收不到回复以后（`push(null)`），先标记不可读再清理挂起的请求；之后再发的请求直接在下一个 tick 回调「No response from server」。原版里这种请求的回调永远不会被调用：清理时同步补发的（上游 #1490，比如 `readdir(path)` 内部的 `close`），以及 `await` 之后才发的（比如网关在 `finally` 里关句柄，路径锁会一直不放）。
- `cfssh-hostkeys-patch`：`client.js` 收到 `hostkeys-00@openssh.com` 时，只有监听了 `hostkeys` 事件才发 `hostkeys-prove-00` 请服务器证明。网关不监听，所以不发。有的设备收到这个请求会直接断开（上游 #1524，FortiSwitchOS 7.4.9）。

## 和原版比对

```bash
npm pack ssh2@1.17.0
tar xzf ssh2-1.17.0.tgz
diff -ru mscdex-ssh2-5c506eb/lib vendor/ssh2/lib
```

除了删掉的原生模块目录（`lib/protocol/crypto/src/`、`lib/protocol/crypto/binding.gyp`），差异应只有带 `cfssh-` 标记的地方。

## 维护规则

- 改动照原版的风格写（CommonJS、2 空格缩进、英文注释），每处加 `cfssh-` 开头的标记。新功能用新的标记名，并补进上面的清单。
- `package.json` 的 `version` 会拼进 SSH 标识串（`SSH-2.0-ssh2js<version>`），RFC 4253 规定这一段不能带减号，所以保持 `1.17.0`，不要写成 `1.17.0-xxx`。
- 每处改动在 `test/unit-ssh2.mjs` 补一个用例（在本机起 ssh2 自带的服务端，先确认改之前会失败）。改完跑 `npm run test:unit` 和 `npm run test:e2e`，和真实 OpenSSH 的握手只在 e2e 里测。
- 网关读了几处内部字段：`src/algorithms.ts` 的 `negotiatedKex`（`_protocol._kex.negotiated`），`src/session.ts` 发信号用的 `_protocol.signal`。改 `Protocol` 或 `kex` 的结构时一起核对。
- 合上游的修复按提交挑着合，合了就从下面的清单里挪到「已合入」。合之前用上游自己的测试验一遍：把 `lib/` 和 `package.json` 拷到解开的上游包旁边，套上 PR 里的测试，确认合之前失败、合之后通过，再跑网关的单测和 e2e。

## 上游的修复

2026-12-03 核对了上游当时开着的全部 issue 和 PR，以及 2025 年以来关掉的 issue。1.17.0 之后 master 上只合了原生模块、CI、测试和删 pageant 的提交，`lib/` 里没有要补的修复。

已合入（标 `cfssh-upstream`）：

- [mscdex/ssh2#1532](https://github.com/mscdex/ssh2/pull/1532)：`Channel` 关掉 `autoDestroy`。网关跑不分配 PTY 的命令时一开始就关了 stdin，服务器的 EOF 一到，Node 的 `autoDestroy` 就让 ssh2 抢先关掉通道；OpenSSH 的 `exit-status` 有时排在 EOF 之后，于是退出码丢失，结果被记成「异常终止」。改在 `lib/Channel.js`。
- [mscdex/ssh2#1528](https://github.com/mscdex/ssh2/pull/1528)：服务器先关 SFTP 通道时也回一个关闭。不回的话服务器那边的通道一直半开，网关缓存的连接会白占 `MaxSessions` 的名额。改在 `lib/utils.js`。
- [mscdex/ssh2#1517](https://github.com/mscdex/ssh2/pull/1517)：拒绝包长为 0 的通道。恶意服务器给 0 时，往通道写数据会死循环，DO 的 CPU 跑满（上游 #1504）。改在 `lib/protocol/handlers.misc.js`。
- [mscdex/ssh2#1518](https://github.com/mscdex/ssh2/pull/1518) 的客户端部分：超出接收窗口的数据丢掉，跟 OpenSSH 一样。原版只拦窗口正好为 0 的情况，恶意服务器可以无视窗口一直发，网关暂停读取时（终端发送缓冲满）数据会无限堆在内存里（上游 #1505）。改在 `lib/client.js`。没合服务端的部分和顺带的 #1508 改动（`close()` 等待未写完的数据），网关用不到。

都验过：PR 自带的测试（#1518 只取客户端部分）合之前失败、合之后通过，上游其余测试合入前后结果一致。这几处和 `cfssh-sftp-patch`、`cfssh-hostkeys-patch` 的回归用例都在 `test/unit-ssh2.mjs`，在收进来时的版本上会失败。

不合：

- [mscdex/ssh2#1525](https://github.com/mscdex/ssh2/pull/1525)：通道窗口调整后写入卡住或重复。要服务端往 stderr 写数据才会触发；网关是客户端，客户端的 stderr 只读，残留的那块数据也会被下一次等待覆盖。
- [mscdex/ssh2#1530](https://github.com/mscdex/ssh2/pull/1530)：OpenSSH 10.6 下的 RSA 公钥认证。改的是 ssh2 当服务器时发的 `USERAUTH_PK_OK` 和 `server-sig-algs`，网关不当服务器。
- [mscdex/ssh2#1533](https://github.com/mscdex/ssh2/pull/1533)：`keygen` 生成的 Ed25519 公钥首字节为 0 时出错。网关生成密钥用 WebCrypto（`src/keys.ts`），没用 ssh2 的 `keygen`。
- [mscdex/ssh2#1491](https://github.com/mscdex/ssh2/pull/1491)：只管清理时同步补发的请求，`cfssh-sftp-patch` 已经包括这种情况，还管得更全。
- [mscdex/ssh2#1473](https://github.com/mscdex/ssh2/pull/1473)（#1472）：华为交换机的 ECDSA 签名里 r、s 多补了前导零，P-521 主机公钥验不过。是设备不守规范；网关优先协商 RSA 主机公钥，这台设备也有 ssh-rsa，碰不到。
- [mscdex/ssh2#1503](https://github.com/mscdex/ssh2/pull/1503)（#1488）：`sftp.read` 回调里的 position 不对。网关不用这个参数。
- [mscdex/ssh2#1510](https://github.com/mscdex/ssh2/pull/1510)：stdin 关了以后也能发信号。网关已经直接调 `_protocol.signal` 绕开了（`src/session.ts`）。
- [mscdex/ssh2#1509](https://github.com/mscdex/ssh2/pull/1509)、#1508：通道关了以后写入的回调不调用。网关往通道写数据（终端输入、提权密码）不等回调。
- [mscdex/ssh2#1483](https://github.com/mscdex/ssh2/pull/1483)：通道关了以后还发窗口调整。OpenSSH 收到只记一条日志。
- #1527：服务器回复了不要求回复的通道请求时，回复会错配到下一个请求上（russh 0.53 会这样）。网关只在 `env` 这类不要回复的请求后面才会踩到，网关不发 `env`。
- 只跟服务端、原生模块、Windows pageant、x11、ssh-agent 有关的，网关都用不到。

留意：

- #1534（2026-12-02）：有人说找不到私下报安全问题的渠道，没公开细节。上游出了修复要及时看。
- CVE-2025-70034（#1484、#1520）：只有编号，没有细节，维护者也没收到报告。有人猜是 `RE_IDENT` 之类的正则 ReDoS，我们核对过这几个正则，没有回溯问题。
- OpenSSH 10.6 默认会生成并加载 `ssh-mldsa44-ed25519` 主机公钥，会出现在 `hostkeys-00` 里。ssh2 解析时会跳过不认识的类型（`handlers.misc.js`），不影响连接，`test/unit-ssh2.mjs` 已覆盖验证。

上游以后有了新修复，照上面的办法评估，结果记在这里。
