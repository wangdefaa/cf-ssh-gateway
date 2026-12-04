# AGENTS.md

给在这个仓库里写代码的 AI 助手看。项目概况见 [README.md](README.md)，目录和实现细节见 [docs/development.md](docs/development.md)。

## 改完必须跑

```bash
npm run typecheck
npm run test:ui-lint
npm run test:unit
npm run test:e2e        # 需要 ./test/sshd/up.sh 和 npm run dev 在跑
npm run test:e2e:ui
```

全部通过才算完成。没跑或跑不了的，在报告里写明。

## 安全不变量

这些是安全模型的一部分，改动前先读 [docs/security.md](docs/security.md)，不要为了方便绕开：

- **管理 token 只放 sessionStorage**（`cfssh.adminToken`）。localStorage 只允许 `public/app/prefs.js` 和 `public/app/theme-boot.js` 读写 `cfssh.theme`、`cfssh.sidebar`、`cfssh.lang`，ui-lint 会检查。
- **网页不用 innerHTML**：用 `public/app/dom.js` 的 `h()` 构造 DOM，文字用 textContent。CSP 是 `script-src 'self'`，不能有内联脚本、不能引用外部资源。
- **先审计再执行**：exec、文件传输、登记指纹、开终端之前先写 `started`，写失败就拒绝（fail-closed）。终端命令写不进审计时断开终端。
- **凭据密文的附加数据**绑定机器名、host、port、username（密钥库绑定密钥 id）。改这些字段必须重新提供凭据，不要放宽。
- **主机指纹**：未登记不连（412），不一致不连（409），登记时指纹必须等于新握手看到的，不覆盖已有记录。
- **令牌不能开终端、不能登录管理网页**；终端票据只能用管理身份申请。
- **Access 单点登录**只认同源请求（`X-CFSSH-Web` 头 + `Origin` / `Sec-Fetch-Site`），只认 JWT 的 `email` 声明。
- **令牌范围**：机器和令牌的命令策略同时生效（AND）；任一方带白名单就关闭文件接口。令牌的机器范围 `null` 表示全部、`[]` 表示没有。
- **网页改 VPC 绑定**：只有经 Access 登录的人（JWT 带 `email`）从管理网页同源请求才能改，服务令牌和令牌都不行。先审计再调 Cloudflare API；Cloudflare API Token 只放 Worker Secret，不进日志、报错、审计、返回体。只动 `vpc_network` 绑定，其他绑定用 `inherit` 原样继承；PUT 带 `base` 防覆盖别人的改动；有机器在用的网络不能删。
- **OAuth 授权**（claude.ai 连接器）：只认写死的那一个客户端元数据地址和回调地址，不开动态注册、不认回环地址；批准只能由管理身份在授权页做，先审计再发授权码，机器范围和有效期必须写明（授权页不预选「全部机器」）；授权码、访问令牌、刷新令牌只存哈希，PKCE 只认 S256；访问令牌只在 `/mcp` 上认，执行机器操作前再核对一次授权还有效；用过的授权码或刷新令牌再出现就吊销整条授权，作废旧凭据和发新令牌放在同一个事务里。除两份发现文档和 `/oauth/token` 外，不给任何路径免 Access 校验。
- 不在日志、报错、审计里输出明文凭据或 token。

## 前端约定

- 原生 ES 模块，没有构建步骤，不引入框架和外部依赖。
- 颜色、间距用 `public/app.css` 里的设计变量，同时照顾浅色和深色主题、375px 窄屏。
- 列表用 `pageState` / `pager` 分页，下拉框会被自动增强，弹窗用 `openModal` / `confirmModal`。
- 交互要有过渡：分段切换用 `.radio-group`（自动加滑块），展开收起用 `collapsible`，换一块内容用 `swapContent`，命令名单用 `regexListField`，都在 `dom.js`。
- 等待和报错也用现成的（`dom.js`）：报错位用 `alertSlot`（`show` / `hide`，展开收起有过渡）；请求期间的按钮用 `busyAfter`（很快就不闪，`await done()` 之后再关弹窗或报错）；加载列表用 `loadInto`（刷新不清空旧内容，行上写 `data-row-key`，变了的行会亮一下）；等结果时让旧内容变淡用 `dimWhileBusy`。
- 说明文字少写：较长的解释用 `infoTip` 放进标签旁的 ⓘ（`dom.js`），页面上只留标签；必须一直看见的安全提醒不收。用不了的选项变灰并用 `data-tip` 说明原因，不要藏起来。
- 时长和曲线只用 `app.css` 里的变量（`--t1` / `--t2` / `--t3` / `--t-out`、`--ease-out` / `--ease-in`、`--spring`），脚本里不写毫秒数。元素退场先加类名，再用 `motion.js` 的 `afterAnimations` 等动画播完才移除；整页级的切换用 `withViewTransition`；高度变化用 `animateHeight`。
- 新加的动效要照顾「减少动态效果」：只去掉位移，保留淡入淡出。带位移的关键帧在 `app.css` 的 `prefers-reduced-motion` 那一段补一个只有透明度的同名版本。细节见 [docs/development.md](docs/development.md) 的「动效」。
- 改了页面的用法，同步更新「说明」页 `public/app/views/help.js`（中英两份内容都要改）。

## 多语言

- 网页支持中文和英文。界面文字直接写中文原文包进 `t()`：`t('添加机器')`、`t('已删除 {n} 条', { n })`，英文写进 `public/app/locales/en.js`。一句话写成一个 `t()`，不要分段拼。ui-lint 会查漏。
- 网关的报错和审计文字照常写中文，英文写进 `src/locales/en.ts`（`${...}` 按顺序写成 `{0}`、`{1}`）。网页带 `X-CFSSH-Lang: en` 时网关在出口翻译；命令行和 MCP 照旧收到中文。`test/unit-i18n.mjs` 会查漏。
- 切换语言是原地重画，不刷新页面。`t()` 在渲染时调用，不要在模块顶层算好存起来；要缓存就按 `lang` 分开存（参考 `public/app/ledger.js`）。
- 只写进日志、不会给用户看的中文，在那一行加 `// i18n-skip`。
- 英文用词按 `docs/en/` 和对照表里已有的说法，不要另起一套。

## 文档约定

- 中文，说人话，短句。README 只放概览，细节放 `docs/`。
- 英文版在 `README.en.md` 和 `docs/en/`。改了中文文档，同步改英文版。
- 改了接口同步 `docs/clients.md` 或 `docs/web-ui-api.md`；改了安全相关行为同步 `docs/security.md`。
- 技能在 `skills/cf-ssh-gateway/`：`SKILL.md` 是给 AI 的说明，`scripts/cfssh.py` 是命令行（Python 3.8+，只用标准库）。CLI 行为变了同步 `SKILL.md`；安装说明改了同步 README 和说明页的 `installPrompt`。

## 开发时的坑

- `wrangler dev` 的静态资源偶尔返回旧文件（304），强制刷新也没用，重启 dev server。
- 免费版 Worker 每个请求只有 10ms CPU。费 CPU 的活（生成密钥、bcrypt、SSH）放进 Durable Object，参考 `SshSession.prepareKey`，本地测不出来，要上线看 `wrangler tail` 的 `cpuTime`。
- `test/e2e-ui.mjs` 的新测试写在 `// ---------- 清理 ----------` 之前。
- 加了迁移先跑 `npm run db:migrate:local`；迁移文件只增不改。
- `vendor/ssh2/` 是收进仓库维护的 ssh2，要改就直接改源码：改动处加 `cfssh-` 注释，在 `test/unit-ssh2.mjs` 补用例，同步它的 `README.md`，跑 e2e。
- `.dev.vars`、`test/fixtures/` 里是本地密钥，不要读出来打印，也不要提交。
