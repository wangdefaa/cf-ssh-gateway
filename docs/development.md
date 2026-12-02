# 开发与测试

中文 | [English](en/development.md)

## 本地运行

需要 Node.js 22+、Python 3.8+（跑 `cfssh`）和 Docker（测试 sshd）。

```bash
npm install
./test/sshd/up.sh            # 起测试 sshd（127.0.0.1:2222）并生成测试密钥
npm run db:migrate:local
./test/dev-setup.sh          # 生成 .dev.vars 和 test/fixtures/{client,admin}.json
npm run dev                  # http://127.0.0.1:8787/
```

打开 `http://127.0.0.1:8787/`，用 `test/fixtures/admin.json` 里的 token 登录。

## 测试

改完代码下面几项都要过：

```bash
npm run typecheck            # TypeScript
npm run test:ui-lint         # CSP、禁 innerHTML、无外部资源、界面文字都有英文
npm run test:unit            # 脱敏、终端还原、审计导出、审计归档、命令输出留存、终端录像、总览统计、Access、令牌范围、提权、cfssh、报错英文（无需起网关）
npm run test:e2e             # 端到端与安全回归（需 sshd 和 dev server 在跑）
npm run test:e2e:ui          # 管理页接口：令牌、密钥库、安装公钥、终端 WS、命令审计、设置、命令输出留存、终端录像
```

CLI 单测默认调 `python3`，验证别的版本设 `CFSSH_PYTHON=/usr/bin/python3 node test/unit-cli.mjs`。`cfssh.py` 需保持兼容 Python 3.8。

## 目录

| 路径 | 内容 |
|---|---|
| `src/` | Worker 与 DO：路由和定时任务（`index.ts`）、鉴权（`auth.ts`、`access.ts`）、管理接口（`admin.ts`、`settings.ts`、`overview.ts`）、审计归档纯逻辑与 `AuditArchiver` DO（`archive.ts`、`archiver.ts`）、命令输出留存（纯逻辑 `execout.ts`，读写和清理 `execstore.ts`）、终端录像（纯逻辑 `recording.ts`，读写和清理 `recstore.ts`）、`SshSession`（`session.ts`、`shell.ts`、`sftp.ts`）、MCP（`mcp.ts`）、策略与范围（`policy.ts`、`scope.ts`）、提权（`privilege.ts`）、脱敏与终端还原（`redact.ts`、`termaudit.ts`）、加密（`crypto.ts`）、Workers VPC 网络绑定（`network.ts`）、在网页上配置 VPC 绑定（Cloudflare API 客户端 `cfapi.ts`，纯逻辑 `vpc.ts`，接口 `vpcroute.ts`） |
| `public/` | 管理网页，原生 ES 模块，无构建步骤，`app/views/` 每页一个文件（总览页在 `overview.js`）。公共部分在 `app/`：`dom.js`（构造 DOM 和各种组件）、`motion.js`（动效的底层工具）、`ledger.js`（审计时间线，机器详情页用；结果的说法、命令子记录这些审计页也共用）、`audit-book.js`（审计页的记录行和点开后的详情）、`exec-output.js`（查看留存的命令输出）、`replay.js`（终端录像播放器）、`term-theme.js`（终端配色和字体，终端页和播放器共用）、`csi-guard.js`（写进 xterm 前压住超大的序列参数，终端页和播放器共用）、`audit-export.js`（审计筛选和导出，纯函数） |
| `migrations/` | D1 迁移，按编号递增，只增不改（最新的是 `0009_exec_output.sql`） |
| `skills/cf-ssh-gateway/` | Agent Skill：`SKILL.md` 和命令行 `scripts/cfssh.py` |
| `test/` | 单测（`unit-*.mjs`，审计导出是 `unit-audit-export.mjs`，审计归档是 `unit-archive.mjs`，命令输出留存是 `unit-execout.mjs`，终端录像是 `unit-recording.mjs`，总览统计是 `unit-overview.mjs`，在网页上配置 VPC 绑定是 `unit-vpc.mjs`）、端到端、ui-lint 和测试 sshd |

## 实现要点

### Workers 适配与 CPU 限额

- `ssh2` 锁定在 `1.17.0`。`poly1305.js`（运行时编 Wasm）和原生模块 `cpu-features` 在 `wrangler.jsonc` 里 alias 到 `src/shims/`；Workers 无 `chacha20`，ssh2 自动回退到 `aes-gcm` / `aes-ctr`；`agent.js` 顶层用的 `__dirname` 由 `define` 注入。
- 免费版 Worker 单请求只有 10ms CPU，Durable Object 有 30 秒。生成密钥、解析带口令私钥（`prepareKey`）以及保存前测试（`test-draft` / `trust-draft`）用 `newUniqueId()` 拉起一次性 `SshSession` 处理，不写存储；DO 偶发平台错误换实例重试一次。定时归档审计时的 JSONL 序列化、SHA-256 和 gzip 压缩同样放进独立的 `AuditArchiver` DO（`src/archiver.ts`），核心纯逻辑拆在 `src/archive.ts` 方便直接单测。
- 命令输出留存也一样：gzip、AES-GCM 加解密都在 DO 里。写在执行命令的那个 `SshSession` 里，命令返回之后用 `ctx.waitUntil` 在后台做（`recordExecOutput`），不拖慢 exec；读用 `newUniqueId()` 开一次性实例（`readExecOutput`），拼好的 JSON 以字节返回，Worker 不解析直接转交；清理在 `AuditArchiver` 里。key、打包、截断、加密、清理的纯逻辑在 `src/execout.ts`。
- 终端录像同样在 DO 里压缩、加密：`runShell` 里的 `Recorder`（`src/recording.ts`）攒事件，满 60 秒、估计压缩后够 64 KiB（压缩比按上一块估）或压缩前满 1 MiB 打一块，一次只写一块，写不过来时把攒着的合成一块，每块最多等 30 秒。录像的调用都包在自己的 try/catch 里，不走 `guard()`（那会断开终端）。读用一次性实例：元数据接口只列对象，取块接口解密后原样返回 gzip，浏览器解压。

### 会话、跳板与提权

- 每个连接名对应一个 DO，缓存 SSH 连接（空闲 180 秒关闭）；`exec` 只在确认命令未发出（通道拒开、连接已断）时换连接重试。
- 跳板在 `session.ts` 逐跳握手，首跳 TCP、后续用上一跳的 `forwardOut`。首跳设了网络时，`ssh/socket.ts` 改用 VPC 绑定的 `connect()`：它总是先成功，隧道那头连不上只表现为流被关闭，所以对方没发过一个字节流就断了的，换成「经网络 X 连不上」。
- 本地验证 VPC：临时给 `wrangler.jsonc` 的副本加 `vpc_networks` 绑定并设 `"remote": true`，`wrangler dev -c` 指向它。远程绑定要 `wrangler login`，Worker 名字对应的 workers.dev 地址不能在 Access 后面（非交互环境拿不到 Access 凭据），换个名字即可。
- 在网页上配置 VPC 绑定（`GET` / `PUT /v1/admin/vpc`）：`cfapi.ts` 调 Cloudflare API，API 地址和 `fetch` 只能在代码里注入（给单测用），没有对应的环境变量，线上固定请求 `api.cloudflare.com`。校验、门槛、inherit 拼装、漂移和修改流程（`applyVpcUpdate`，外部动作全部注入）在 `vpc.ts`，`test/unit-vpc.mjs` 用假的 `fetch` 测，包括「审计写不进去就不 PATCH」的顺序、`base` 对不上、脚本名对不上、修改请求没收到结果后的重读。本地没配 Access，`test/e2e.mjs` 只能测到只读和 403；真的改绑定要部署后在自己的账号上实测：加一个隧道绑定、连一台内网机器、再删掉，顺便看一眼审计里的版本 id（`version=`、`from=`）和 `wrangler deploy` 之后的「重新应用」。`wrangler.jsonc` 里的 `version_metadata` 绑定（`CF_VERSION_METADATA`）给出当前版本的 id，修改前用它确认 `CF_SCRIPT_NAME` 指向的就是自己。
- 提权逻辑拆在纯函数 `privilege.ts`（单测 `test/unit-privilege.mjs`）。
- 网页终端每标签独立连接，发送缓冲超 8 MiB 时暂停读远端输出。

### 多语言

- 网页：代码里直接写中文原文 `t('添加机器')`、`t('已删除 {n} 条', { n })`，英文在 `public/app/locales/en.js`，单复数写成 `{ one, other }`。语言存在 `localStorage` 的 `cfssh.lang`，没选过就跟随浏览器。切换时原地重画当前页面，不刷新，打开的终端不断开；所以 `t()` 要在渲染时调用，不要在模块顶层算好存起来。说明页的大段内容中英各写一份。
- 网关：报错照常写中文，英文在 `src/locales/en.ts`，`${...}` 按顺序写成 `{0}`、`{1}`。网页请求带 `X-CFSSH-Lang: en`，`index.ts` 出口把 4xx/5xx 的 `error` 翻成英文，审计列表翻 `outcome` / `detail`，终端 WebSocket 用地址参数 `lang`。先整句匹配再按模板匹配，占位符抓到的内容递归再翻一次，所以套着别的报错的句子也能整句翻。命令行和 MCP 不带标记，收到中文。
- 检查：ui-lint 查网页里的中文都包在 `t()` 里、都有英文；`test/unit-i18n.mjs` 查网关里每条中文都有英文、占位符对得上。只写日志的中文在那一行加 `// i18n-skip`。

### 动效

- 时长和曲线都是 `public/app.css` 里 `:root` 的变量，脚本里不写毫秒数（要用时用 `motion.js` 的 `cssMs('--t2')` 读）。
  - 时长：`--t1` 120ms（按下、颜色）、`--t2` 200ms（展开、淡入）、`--t3` 260ms（弹窗、整块进场）、`--t-out` 140ms（退场，比进场快）、`--t-move` 滑块移动、`--t-hl` 1400ms（底色高亮退去）、`--stagger` 24ms（逐行错开）。
  - 曲线：`--ease-out`（进场，`--ease` 是它的别名）、`--ease-in`（退场）、`--ease-move`（位置移动）、`--spring`（滑块，用 `linear()` 写的弹簧；浏览器不认 `linear()` 时等于 `--ease-move`，时长也短一些）。
  - 等待：`--busy-delay` 200ms（过了这么久才显示忙碌、加载中、变淡）、`--busy-min` 400ms（忙碌态一旦出现至少停这么久）、`--tip-delay` / `--tip-warm`（悬停提示）。
- 几条规矩：
  - 请求期间按钮用 `busyAfter`，不要直接改按钮文字。等 `done()` 结束再关弹窗或报错。
  - 报错位用 `alertSlot`。请求进行中不要先收起旧报错，等有结果再 `show` / `hide`，页面才不会缩一下又撑开。
  - 较长的说明（配置方法、计数规则、背景解释）用 `infoTip(content)` 放在标签旁的 ⓘ 里，页面上只留标签；`content` 可以是返回节点的函数，显示时才算，能跟着状态变。必须一直看见的安全提醒不收。用不了的选项不藏，禁用并用 `data-tip` 说明原因。
  - 折叠块（`collapsible`、`alertSlot`）收起时不占地方，补回来的间距写在 `.collapse-inner` 的伪元素里，不要给 `.collapse-inner` 加内边距（收起后内边距还占着）。
  - 列表用 `loadInto` 加载。刷新不清空旧内容；行上写 `data-row-key`，新增和变了的行会亮一下。翻页、换筛选条件这类整批换数据的，调用时传 `{ mark: false }`。
  - 退场先加类名（`.is-leaving` / `.is-closing`），再 `afterAnimations(el)` 等播完才移除，不要 `setTimeout` 写死时长。
  - 进场用 `@starting-style` 加过渡（菜单、下拉、弹窗），中途可以打断；一次性的关键帧动画播完要去掉类名，不然重画时会重播。
  - 整页级的切换（语言、主题、登录和退出）用 `withViewTransition(update, kind)`，`kind` 写到 `<html data-vt>`，样式在 `app.css` 的「视图过渡」一段。浏览器不支持时直接切换。回调里要同步把画面换好（登录、退出用 `navigateNow`，不等 `hashchange`）。
- 减少动态效果（`prefers-reduced-motion`）：去掉位移和缩放，保留淡入淡出和颜色变化。`app.css` 里那一段把过渡限制在透明度和颜色上，带位移的关键帧换成只有透明度的版本，闪烁块停住，视图过渡只剩整页淡入淡出（语言、主题直接切换）。新加带位移的关键帧，要在那一段里补一个同名的版本。
- 终端页：标签按会话增删（不整排重建）。状态条展开、收起期间不重排终端，过渡结束后只 `fit` 一次，远端也只收到一次窗口大小。

### 文件传输、并发与审计

- SFTP 读写最多保持 32 个 32KB 在途请求。上传按 32 MiB 分块写同目录 `.<名>.cfssh-part` / `.cfssh-meta`，同路径串行、仅同源文件续传；递归下载客户端校验相对路径防穿越。
- 机器 `updated_at` 单调递增，`PUT` 带 `expectedUpdatedAt` 时靠条件 `UPDATE` 判冲突。
- 审计列表用 `before` 游标翻页，单次最多计 1000 条（`X-Total-More`），避免 D1 全表读计费。本地 `npm run dev` 带 `--test-scheduled`，访问 `/__scheduled?cron=0+19+*+*+*` 可手动跑审计清理。
- 命令输出留存：Worker 写完 `started` 把那一行的 `id` 和 `ts` 交给 DO（`audited()` 的回调参数），R2 的 key 由这两个值算出，查看时凭审计行就能找到对象。标记写在 `audit.exec_output` 一列，不动 `outcome`，结果筛选不用改。清理不逐行改库，只在设置里记一个时间点（`execOutput.lastPrune.through`），列表把更早的 `saved` / `truncated` 显示成 `expired`。本地的 R2 可以用 `npx wrangler r2 object get|put|delete cf-ssh-gateway-audit/<key> --local` 直接读写，和 `npm run dev` 是同一份状态（e2e 用它放过期对象、检查密文）。
- 测试 sshd 用 `--hostname cfssh-target` 启动，该名字仅容器内可解析，经 `127.0.0.1:2222` 跳板才能连到；容器内 `nopw` 免密 sudo，`tester` 需密码，`su` 切 `admin2`。暂未实现 SOCKS 代理。

## 常见坑

- `wrangler dev` 静态资源 ETag 偶发不更新，浏览器拿旧 304 强刷也没用，直接重启 dev server。
- `test/e2e-ui.mjs` 末尾有清理段，新用例写在 `// ---------- 清理 ----------` 之前。
- 加了新迁移先跑 `npm run db:migrate:local`。
- `wrangler dev` / `deploy` 会先跑 `scripts/vendor.mjs` 复制 xterm.js 到 `public/vendor/`（不进仓库）。
