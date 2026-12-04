# 开发与测试

中文 | [English](en/development.md)

## 本地运行

需要 Node.js 22+、Python 3.8+（跑 `cfssh`）和 Docker（测试 sshd）。

```bash
npm install
./test/sshd/up.sh            # 起测试 sshd（127.0.0.1:2222）并生成测试密钥
npm run db:migrate:local
./test/dev-setup.sh          # 生成 .dev.vars 和 test/fixtures/{client,admin}.json；已有 .dev.vars 时只补缺的 OAUTH_CIMD_FIXTURE
npm run dev                  # http://127.0.0.1:8787/
```

打开 `http://127.0.0.1:8787/`，用 `test/fixtures/admin.json` 里的 token 登录。

## 测试

改完代码下面几项都要通过：

```bash
npm run typecheck            # TypeScript 类型检查
npm run test:ui-lint         # CSP、禁 innerHTML、无外部资源、网页双语漏翻
npm run test:unit            # 全部纯逻辑单测、CLI 与网关报错双语（无需起网关，证书单测需本机 ssh-keygen）
npm run test:e2e             # 端到端与安全回归（需 sshd 和 dev server 在跑）
npm run test:e2e:ui          # 管理页接口与终端 WebSocket（需 sshd 和 dev server 在跑）
```

CLI 单测默认调 `python3`，验其他版本设 `CFSSH_PYTHON=/usr/bin/python3 node test/unit-cli.mjs`。`cfssh.py` 需保持兼容 Python 3.8。

## 目录

| 路径 | 内容 |
|---|---|
| `src/` | Worker 与 DO：入口/定时任务（`index.ts`）、鉴权/Access（`auth.ts`、`access.ts`）、管理/设置/身份别名/总览（`admin.ts`、`settings.ts`、`aliases.ts`、`overview.ts`）、`SshSession`（`session.ts`、`shell.ts`、`sftp.ts`、`jobbuf.ts`）、MCP（`mcp.ts`）、OAuth 授权（`oauth.ts`、`oauthroute.ts`）、策略/提权/加密/算法/证书/系统信息（`policy.ts`、`scope.ts`、`privilege.ts`、`crypto.ts`、`algorithms.ts`、`sshcert.ts`、`sysinfo.ts`）、审计/脱敏/归档/留存/录像/任务（`redact.ts`、`termaudit.ts`、`archive.ts`、`archiver.ts`、`execout.ts`、`execstore.ts`、`recording.ts`、`recstore.ts`、`run.ts`）、VPC 绑定与 Cloudflare API（`network.ts`、`cfapi.ts`、`vpc.ts`、`vpcroute.ts`） |
| `public/` | 原生 ES 模块前端，无构建步骤。页面在 `app/views/`（每页一文件）；公共模块在 `app/`：`dom.js`（组件与 DOM 构造）、`motion.js`（动效工具）、`ledger.js` / `audit-book.js` / `audit-export.js` / `actor.js` / `aliases.js`（审计展示与导出、身份的显示名）、`exec-output.js`（命令输出查看）、`replay.js` / `run-replay.js` / `run-script.js`（录像与任务回放）、`term-theme.js` / `csi-guard.js`（终端样式与 CSI 限流）、`os-icons.js`（发行版图标） |
| `migrations/` | D1 迁移，按编号递增，只增不改（最新 `0014_oauth.sql`） |
| `skills/cf-ssh-gateway/` | Agent Skill：`SKILL.md` 和命令行 `scripts/cfssh.py` |
| `vendor/ssh2/` | 收进仓库维护的 ssh2（基于 1.17.0，补了 OpenSSH 证书、后量子密钥交换、SFTP 断线回调、hostkeys 兼容和若干上游修复），出处和改动见其中的 `README.md` |
| `test/` | 单测（`unit-*.mjs`）、端到端（`e2e.mjs`、`e2e-ui.mjs`）、`ui-lint.mjs` 和测试 `sshd/` |

## 实现要点

### Workers 适配与 CPU 限额

- `ssh2` 用仓库里的 `vendor/ssh2/`（基于 1.17.0），`package.json` 以 `file:` 引用。`poly1305.js`（运行时编 Wasm）和原生模块 `cpu-features` 在 `wrangler.jsonc` alias 到 `src/shims/`；Workers 无 `chacha20`，ssh2 自动退回 `aes-gcm` / `aes-ctr`；`agent.js` 顶层的 `__dirname` 由 `define` 注入。
- 免费版 Worker 单请求仅 10ms CPU，DO 有 30 秒。生成密钥、解析口令私钥（`prepareKey`）、保存前试连（`test-draft` / `trust-draft`）以及读取留存输出/录像块，都用 `newUniqueId()` 拉起一次性 `SshSession` 处理不落盘，遇平台偶发错误换实例重试一次。定时归档的序列化、SHA-256、gzip 及 R2 清理放在 `AuditArchiver` DO（`archiver.ts`），纯逻辑拆在 `archive.ts` / `execout.ts` / `recording.ts` 以便单测。
- 命令输出留存在执行命令的 DO 里用 `ctx.waitUntil` 后台异步压缩加密（`recordExecOutput`），不拖慢 `exec`；读取由一次性 DO 拼好 JSON 字节，Worker 不解析直接转交。
- 终端录像由 `runShell` 里的 `Recorder` 攒事件，满 60 秒、估压缩后 64 KiB 或压缩前 1 MiB 切块，单飞写入，写不过来时合并积压，单块最多等 30 秒。录像调用全包在独立 try/catch 里，不走会断连的 `guard()`。回放时 DO 解密后原样转交 gzip 给浏览器解压。

### 会话、跳板、VPC 与证书

- 每个连接名对应一个 DO，SSH 连接空闲 180 秒关闭；`exec` 仅在确认命令未发出（通道拒开、连接已断）时换连接重试。
- 跳板在 `session.ts` 逐跳握手，首跳 TCP、后续用上一跳 `forwardOut`。首跳配了 VPC 时，`ssh/socket.ts` 走 VPC 绑定的 `connect()`：它会先成功，隧道侧不可达只表现为零字节断流，据此转为 502「经网络 X 连不上」。
- 本地测 VPC：复制一份 `wrangler.jsonc` 加 `vpc_networks` 并设 `"remote": true`，用 `wrangler dev -c` 启动（需 `wrangler login`，且 Worker 名对应的 `workers.dev` 地址不能套 Access，换个临时名即可）。
- 网页改 VPC 绑定（`cfapi.ts` / `vpc.ts` / `vpcroute.ts`）：API 地址和 `fetch` 仅支持代码注入供 `unit-vpc.mjs` 单测，线上写死 `api.cloudflare.com`；修改前凭 `version_metadata` 绑定（`CF_VERSION_METADATA`）核对 `CF_SCRIPT_NAME` 指向自身。本地无 Access，`e2e.mjs` 只测只读和 403；真实修改需上线在自己账号实测新增、连内网、删除、核对审计 `version=`/`from=` 以及部署后的「重新应用」。
- `vendor/ssh2/` 改动：在 1.17.0 基础上直接改了源码——补上 OpenSSH 证书（协商证书算法、用证书公钥验握手、用户证书签名写回内层公钥算法名）和 `mlkem768x25519-sha256` 后量子客户端（ML-KEM 来自 `@noble/post-quantum`），修复断线后 SFTP 回调丢失与 `hostkeys-00` 兼容问题，并挑合若干上游修复。改动处均带 `cfssh-` 注释；SFTP、hostkeys 与上游修复的回归用例在 `test/unit-ssh2.mjs`，证书与后量子握手在 `e2e.mjs` 验证；与上游差异、比对方法和评估记录见 `vendor/ssh2/README.md`。
- 算法偏好与证书实现：密钥交换和主机公钥偏好分别在 `algorithms.ts`、`hostkey.ts`，取舍见 [security.md](security.md#ssh-算法)。用户证书用 `certifiedKey` 包装临时私钥对象，仅覆写 `type` 和 `getPublicSSH()` 返回证书，通过 `authHandler` 交由 ssh2 签名；证书解析、校验与签发在 `sshcert.ts`，单测用本机 `ssh-keygen` 交叉验证。
- 提权逻辑拆在纯函数 `privilege.ts`。网页终端每标签独立连接，发送缓冲超 8 MiB 时暂停读远端输出。

### OAuth

- 协议和存储在 `oauth.ts`：不带运行时 import，`unit-oauth.mjs` 直接加载它，用 `node:sqlite` 跑真实迁移当 D1。HTTP 入口在 `oauthroute.ts`，授权页是 `public/app/views/authorize.js`（`main.js` 按路径 `/oauth/authorize` 进独立页，不画侧栏）。
- 授权码、刷新令牌都靠一条条件 `UPDATE … WHERE used_at IS NULL RETURNING` 抢占，抢不到的一方按重用处理并吊销授权。这条 UPDATE 和发新令牌的插入在同一个 `batch`（一个事务）里，插入以它改到了行为条件（`consumeAndIssue`）。只用 SHA-256，令牌接口不进 DO。
- 本地取不到 claude.ai 的客户端元数据文档：`.dev.vars` 的 `OAUTH_CIMD_FIXTURE` 放一份文档内容代替联网，只在请求打到回环地址时生效，`client_id` 和回调地址的允许列表不因此放宽。线上不要配。
- 授权页由 Worker 取 `/` 的静态资源再去掉 `Cross-Origin-Opener-Policy` 返回；拿不到带 `frame-ancestors 'none'` 的 CSP 就返 500，不出页面。

### 多语言

- 网页中文直接写进 `t('添加机器')`、`t('已删除 {n} 条', { n })`，英文放 `public/app/locales/en.js`（复数用 `{ one, other }`）。语言存 `localStorage` 的 `cfssh.lang`，切换时原地重画不刷新页面、不断开终端，因此 `t()` 须在渲染时调用，不能在模块顶层缓存。说明页正文单独维护中英两份。
- 网关报错和审计原文写中文，英文放 `src/locales/en.ts`（模板占位符按序 `{0}`、`{1}`）。网页带 `X-CFSSH-Lang: en`（终端 WebSocket 用查询参数 `lang=en`），`index.ts` 出口先整句后模板匹配并递归翻译嵌套占位符；CLI 和 MCP 不带标记，收到中文。
- `test:ui-lint` 和 `unit-i18n.mjs` 会查漏翻和占位符不匹配；只进日志不给用户看的中文加 `// i18n-skip`。

### 动效

- 时长与曲线全部使用 `public/app.css` `:root` 变量，脚本里不硬写毫秒（需要时用 `motion.js` 的 `cssMs('--t2')`）：
  - 时长：`--t1` 120ms（按下/颜色）、`--t2` 200ms（展开/淡入）、`--t3` 260ms（弹窗/整块进场）、`--t-out` 140ms（退场）、`--t-move`（滑块）、`--t-hl` 1400ms（高亮退去）、`--stagger` 24ms（错开）。
  - 曲线：`--ease-out`（别名 `--ease`）、`--ease-in`、`--ease-move`、`--spring`（`linear()` 弹簧，不支持时退回 `--ease-move`）。
  - 等待：`--busy-delay` 200ms、`--busy-min` 400ms、`--tip-delay` / `--tip-warm`。
- 常用约定：按钮忙碌用 `busyAfter` 并等 `await done()` 后再关弹窗或报错；报错位用 `alertSlot`（请求中不提前收起旧错）；长解释收进 `infoTip(content)` ⓘ，但安全提醒不收，不可用项禁灰加 `data-tip`；表格里次要的信息可收进带虚线的文字（`.tip-text` 加 `data-tip` 和 `tabindex="0"`，悬停或点一下显示）；折叠块间距写在 `.collapse-inner` 伪元素上；列表用 `loadInto` + `data-row-key`（翻页和换筛选传 `{ mark: false }`，总览换时间范围这类要重播进场的传 `{ enter: true }`）；退场加 `.is-leaving`/`.is-closing` 后用 `afterAnimations(el)` 移除；进场优先 `@starting-style`，一次性动画播完清类名；整页切换用 `withViewTransition(update, kind)` 且回调内同步换画面（如 `navigateNow`）。
- 减弱动态效果（`prefers-reduced-motion`）：去掉位移和缩放，保留淡入淡出和颜色变化。新增带位移的关键帧须在 `app.css` 该段补一份纯透明度同名版本。
- 终端页按会话增删标签，状态条过渡结束后才 `fit` 一次，避免向远端连发窗口尺寸。

### 文件传输、并发与审计

- SFTP 读写最多 32 个 32KB 在途请求。上传按 32 MiB 分块写同目录 `.<名>.cfssh-part` / `.cfssh-meta`，同路径串行、仅同源文件续传；递归下载客户端校验相对路径防穿越。
- 机器 `updated_at` 单调递增，`PUT` 带 `expectedUpdatedAt` 靠条件 `UPDATE` 判乐观锁冲突。
- 审计列表用 `before` 游标翻页、单次最多计 1000 条（`X-Total-More`），控 D1 读取额度。本地 `npm run dev` 带 `--test-scheduled`，访问 `/__scheduled?cron=0+19+*+*+*` 可手跑定时清理。
- 命令输出留存不逐行改库清理：在设置里记清理水位 `execOutput.lastPrune.through`，列表把更早的 `saved`/`truncated` 换算为 `expired`。本地 R2 可用 `npx wrangler r2 object get|put|delete cf-ssh-gateway-audit/<key> --local` 直接读写，与 `npm run dev` 共享状态。
- 测试 sshd 以 `--hostname cfssh-target` 启动，该主机名仅容器内可解析，须经 `127.0.0.1:2222` 跳板连；容器内 `nopw` 免密 sudo、`tester` 需密码、`su` 切 `admin2`。暂未实现 SOCKS 代理。

## 常见坑

- `wrangler dev` 静态资源 ETag 偶发卡旧 304，新加静态文件也会 404，直接重启 dev server。
- `test/e2e-ui.mjs` 末尾有清理段，新增用例写在 `// ---------- 清理 ----------` 之前。
- 加了 D1 迁移先跑 `npm run db:migrate:local`。
- `wrangler dev` / `deploy` 会自动先跑 `scripts/vendor.mjs`（生成不入库的 `public/vendor/`）。它和入库的 `vendor/ssh2/` 无关，后者是源码，改了要跑 e2e。
- 发行版图标在 `public/app/os-icons.js`，取自 Simple Icons（CC0-1.0）单色 path；新增发行版时从同版本取 SVG path 并在 `ALIASES` 映射 `os-release` 的 `ID`。
