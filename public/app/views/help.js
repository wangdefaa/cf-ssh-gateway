// 说明页：各页面用法、接入 AI 与 Cloudflare Access

import { clear, copyButton, h } from '../dom.js';
import { lang, t } from '../i18n.js';
import { reducedMotion } from '../motion.js';

function code(text, { wrap = false } = {}) {
  return h(
    'div',
    { class: ['code-copy-box', 'help-code', wrap ? 'help-code-wrap' : ''] },
    h('code', { class: 'mono' }, text),
    copyButton(text, t('复制'), t('已复制')),
  );
}

const p = (...xs) => h('p', null, ...xs);
const c = (text) => h('code', { class: 'mono-inline' }, text);
const ol = (...items) => h('ol', null, items.map((it) => h('li', null, it)));
const ul = (...items) => h('ul', null, items.map((it) => h('li', null, it)));
const link = (href, text) => h('a', { href }, text);

/** 复制给智能体的安装说明：装技能（自带 cfssh），令牌由用户自己在终端输入 */
export function installPrompt(origin) {
  if (lang === 'en') {
    return [
      'Install the SSH Gateway skill for me (the cfssh command line is part of the skill and needs Python 3.8+):',
      '1. Install the skills/cf-ssh-gateway directory from the https://github.com/wangdefaa/cf-ssh-gateway repository into your skills directory (for Claude Code, ~/.claude/skills/cf-ssh-gateway). You can run git clone --depth 1 into a temporary directory, copy the folder, then delete the temporary directory.',
      '2. Run python3 <skill dir>/scripts/cfssh.py --version to confirm it works.',
      '3. Replace the placeholder in the command below with the real path and give it to me. I will run it in my own terminal and paste the token there. Do not ask me to send the token to you:',
      `   python3 <skill dir>/scripts/cfssh.py init --url ${origin} --token-stdin`,
      '4. After I say it is done, run python3 <skill dir>/scripts/cfssh.py list and confirm it lists my machines.',
    ].join('\n');
  }
  // i18n-skip-start
  return [
    '帮我安装 SSH Gateway 技能（cfssh 命令行包含在技能里，需要 Python 3.8+）：',
    '1. 把 https://github.com/wangdefaa/cf-ssh-gateway 仓库里的 skills/cf-ssh-gateway 目录装进你的技能目录（Claude Code 是 ~/.claude/skills/cf-ssh-gateway）。可以先 git clone --depth 1 到临时目录再复制，装好后删掉临时目录。',
    '2. 运行 python3 <技能目录>/scripts/cfssh.py --version，确认能用。',
    '3. 把下面这条命令换成实际路径后交给我，我在自己的终端运行并粘贴令牌。不要让我把令牌发给你：',
    `   python3 <技能目录>/scripts/cfssh.py init --url ${origin} --token-stdin`,
    '4. 我说好了以后，运行 python3 <技能目录>/scripts/cfssh.py list，确认能列出机器。',
  ].join('\n');
  // i18n-skip-end
}

// i18n-skip-start
function bodiesZh(origin) {
  const host = new URL(origin).host;
  return {
    start: [
      ol(
        ['在', link('#/machines/new', '机器'), '页新增一台，填地址、用户名和凭据。'],
        '核对并登记主机指纹（见「指纹」）。',
        '点终端图标开网页终端，或在详情页命令面板跑单条命令。',
        ['给 AI 用：在', link('#/tokens', '令牌'), '页签发令牌，再按「接入 AI」装 Skill 或配 MCP。'],
      ),
      p('左下角用户菜单和登录页可以切换中文 / English。'),
    ],
    overview: [
      ul(
        ['登录后默认进入', link('#/overview', '总览'), '页，汇总机器数、有效令牌状态（含 7 天内到期和用量达 80% 的提醒）、选定时间范围内的操作次数与失败次数。'],
        '右上角可切换 24 小时、7 天、30 天，选择会写进地址栏，刷新后保留；柱状图按小时或 UTC 天数堆叠显示成功与失败次数，悬停每根柱子可看明细。',
        '下方的最常用机器、最活跃身份、最常见操作和最近失败都只统计顶层审计记录（不含终端会话里的单条命令），同名令牌的普通调用、MCP 调用和 Access 调用会合并计数，点击任意一行直接跳到带筛选条件的审计页。',
        ['页底显示审计记录保留期限和上次清理时间，可在', link('#/settings', '设置'), '页调整。'],
      ),
    ],
    machines: [
      ul(
        ['登录凭据支持密码、', link('#/keys', '密钥库'), '（多台共用）和直接粘贴私钥，全部加密存在网关。'],
        '密码和粘贴私钥与主机、端口、用户名、网络及跳板绑定；改这些字段或跳板地址时须重填，引用密钥库不受影响。',
        '跳板最多 3 级，目标地址按最后一级跳板的网络填；每台跳板用各自凭据，指纹分别登记。',
        '没有公网地址的机器选「经 VPC」，经 Cloudflare Tunnel 连到内网，地址按连接器那边的网络填。要先配好 VPC 网络：在 wrangler.jsonc 里配（见部署文档），或者开了 Access 后在「设置」页配（见「VPC 网络」），没配时这个选项是灰的。表单和设置页标签旁边的 ⓘ 有更多说明，悬停或点一下就能看。',
        [
          '提权默认关闭，开启后命令面板、CLI（',
          c('--sudo'),
          ' / ',
          c('--su'),
          '）和 MCP 都能用。',
          c('sudo'),
          ' 用保存的 sudo 密码，没存就走免密 sudo（不拿登录密码顶替）；',
          c('su'),
          ' 用目标用户密码（登录用户为 root 时不用）。只支持非交互命令，看到密码提示才发一次密码。',
        ],
        '保存前可先点「测试连接」验证，未登记指纹核对后可直接「信任并重试」；多人同时编辑同一台机器时，后保存会提示冲突。',
        '详情页「测试连接」会实际登录一次，「断开」关掉网关缓存的 SSH 连接。',
      ),
      h('p', { class: 'help-warn' }, '存下的提权密码，能在这台机器上执行命令的人都有办法截获，优先配免密 sudo 规则。'),
    ],
    fingerprint: [
      p('网关只连登记过公钥的服务器。首次连接前在服务器上跑下面这条命令，和网关探测到的一致再登记：'),
      code('ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub'),
      p('报「指纹不一致」先别登记，可能是中间人或系统重装。确认重装后，去', link('#/known-hosts', '指纹'), '页删旧记录再重新核对。'),
    ],
    policy: [
      p('机器和令牌都能配白名单、黑名单，每行一条 JavaScript 正则，两边都通过才执行。'),
      ul(
        '有白名单时只放行命中项，上传下载等文件接口同步关闭；黑名单命中任意一条即拒绝。',
        '只管命令面板、CLI 和 MCP；网页终端仅管理员能开，不受限制，但每条命令记审计。',
        ['正则匹配整条命令串，网关不解析 shell。白名单要首尾锚定，如 ', c('^(uptime|df -h|free -m)$'), '；', c('^echo\\s'), ' 会放行 ', c('echo x; rm -rf ~'), '。'],
        ['空白写 ', c('\\s'), '，不要写 ', c('[:space:]'), '。黑名单点「填入常用规则」可一键追加拦截 ', c('rm'), '、关机、格式化等规则。'],
      ),
    ],
    terminal: [
      ul(
        '多标签，切页面不断开；单机最多 4 个，单会话最长 12 小时。',
        '仅管理员可开，令牌开不了。',
        '每条命令脱敏后记审计，无回显输入（如 sudo 密码）不记内容。',
      ),
    ],
    keys: [
      ul(
        '生成默认 Ed25519；老系统不认再选 ECDSA P-256 或 RSA 3072。',
        '导入支持 OpenSSH / PEM 格式，有口令一并填；私钥加密保存，不再显示。',
        ['安装到机器：用现有凭据把公钥追加到 ', c('~/.ssh/authorized_keys'), '，用新密钥验证登录通过后才切换。'],
      ),
    ],
    tokens: [
      ul(
        '管理 token 用来登录面板，别放进 AI 客户端。',
        '令牌给 Skill（CLI）和 MCP 用，可列机器、跑命令、传文件，不能登面板、不能开终端。',
        '按设备和客户端分开签，明文只显示一次，不用随时吊销；可单独限定机器范围与命令黑白名单。',
        '签发时可以设有效期和次数上限。执行命令、传文件、登记指纹各算一次，列机器不算；被拒的操作也算，不退回。到期或用完后在编辑里延长、调高就能接着用。',
      ),
    ],
    ai: [
      h('h3', null, 'Skill + cfssh（推荐）'),
      p('把下面这段发给 Claude Code、Codex 等智能体即可装好技能和命令行，令牌由你在终端手动粘贴，不经过对话。'),
      code(installPrompt(origin), { wrap: true }),
      h('h3', null, 'client.json'),
      p('默认路径 ', c('~/.cf-ssh-gateway/client.json'), '，', c('init'), ' 会写好前两项，同名环境变量（', c('CFSSH_URL'), '、', c('CFSSH_TOKEN'), ' 等）优先：'),
      ul(
        [c('url'), ' 网关地址'],
        [c('token'), ' 令牌'],
        [c('adminToken'), ' 可选，仅 ', c('cfssh admin'), ' 用'],
        [c('accessClientId'), ' / ', c('accessClientSecret'), ' 可选，Cloudflare Access 服务令牌'],
      ),
      h('h3', null, 'MCP'),
      code(`claude mcp add --transport http cf-ssh ${origin}/mcp --header "Authorization: Bearer <令牌>"`),
    ],
    audit: [
      ul(
        '执行命令、传文件、开终端先写记录再执行，写不进就拒绝。',
        [
          '口令、token、私钥自动打码为 ',
          h('span', { class: 'mask' }, '***'),
          '（如 ',
          c('--password=…'),
          '、',
          c('DB_PASSWORD=…'),
          '、',
          c('Authorization: Bearer …'),
          '）。脱敏尽力而为，审计仍按敏感数据保管。',
        ],
        '默认保留 90 天，每天北京时间 03:00 自动清理，可在「设置」页改。',
        '配置了 R2 桶（ARCHIVE）时，「设置」页「审计记录」里的「归档到 R2」默认启用：清理前先按批次压缩成 .jsonl.gz 存进 R2 再删除，点「查看归档文件」能列出和下载，下载会记审计。停用后清理时直接删除。',
        [
          '「设置」页「命令输出和终端录像」里启用「保存命令的输出」后，命令面板、',
          c('cfssh'),
          ' 和 MCP 执行的命令，输出（stdout 和 stderr）加密存进 R2 桶，审计页点开这条命令，详情里出现「查看输出」。只有管理员能看，每看一次记一条审计，所以点开时不会自动取输出。默认关闭，也要先配 R2 桶。',
        ],
        '留存的输出按原样保存，不打码，可能带着密码、密钥；文件传输不保存。一条命令最多存压缩后 256 KiB，超过的只留开头和结尾。默认保留 30 天，而且不会比审计记录留得更久，也可以在「设置」页和录像一起删光。存不上时命令照常执行，记录上标「输出没存上」。',
        '「设置」页启用「录制网页终端」后，网页终端里显示的内容（不含按键）加密存进 R2 桶，终端顶栏显示「录像中」。审计页的终端会话下面出现「回放」，详情里也有「回放录像」：能暂停（空格键）、倍速、跳过空闲、拖动进度、搜索；进度条上的刻度是敲过的命令，点一下或用 Tab 选中后按方向键和回车跳过去。画面框大小固定，内容超出画面框时在框里滚动，播放时跟着光标走。超长的录像只能搜索和复制前面一部分。和命令输出一样不打码，回显的命令也是明文；只有管理员能看，每看一次记一条审计；和命令输出共用保留期限。一个会话最多存压缩后 8 MiB，超过的后面不录。录像出错不影响终端。',
        '审计页一条记录一行：标题写谁在哪台机器上做了什么，下面一行是命令或路径。点一行在原地展开详情：完整的时间、身份、机器，完整的命令、终端里敲过的命令、出错或被拒绝的原因，以及能用的操作（查看输出、回放录像、复制）。再点一次收起；方向键上下在各行之间移动。',
        '筛选条件下面写着一共多少条；不超过 1000 条时还按结果分开数：成功、失败、被拒绝、进行中（被拒绝是网关按令牌范围、命令策略这类规则拦下的，不算在失败里）。',
        '超过 1000 条显示「1000+」，翻到末尾继续往后计。',
        '顶部可以按关键字、机器、身份、动作、时间和结果筛选，条件写在地址栏里，可以收藏或发给别人。点搜索框旁边的「收起筛选」只留搜索框，按钮上标着还有几个条件在生效。选一个令牌时，它通过 MCP 的调用也一起列出。关键字也搜终端里敲过的命令，要扫整张表，会多耗 D1 读取额度。',
        '「导出」按当前筛选条件生成 CSV 或 JSON Lines，最多 10 万行，在浏览器里生成。导出本身也记一条审计。',
      ),
    ],
    access: [
      p('在网关前面套一层 Cloudflare Access，未过验证的请求到不了网关，Worker 自身也验 JWT 签名。'),
      ol(
        'Zero Trust → 访问控制 → 应用程序 → 新建「自托管和私有」应用。',
        ['目标选「公共主机名」→「切换到自定义输入」，填 ', c(host.endsWith('.workers.dev') ? host : 'cf-ssh-gateway.<子域>.workers.dev'), '。'],
        '加「允许」策略，按电子邮件放行自己。',
        '在 访问控制 → 服务凭据 建服务令牌，回应用加「服务身份验证」策略绑定它，给 CLI 和 MCP 用。',
        '在 其他设置 → 服务身份验证失败 开启「返回 401 响应」。',
      ),
      h('p', { class: 'help-warn' }, '不要用 Worker 设置里的「访问权限」，目标也不要选「Workers」：它不支持 WebSocket，网页终端会 403。'),
      p('把团队域名（设置 → 团队域）和 AUD（应用 其他设置）写进 Worker：'),
      code(
        'npx wrangler secret put ACCESS_TEAM_DOMAIN   # 如 myteam.cloudflareaccess.com\nnpx wrangler secret put ACCESS_AUD           # 应用的 AUD 标签\nnpx wrangler secret put ACCESS_ADMIN_EMAILS  # 可选，逗号分隔',
      ),
      p(c('ACCESS_ADMIN_EMAILS'), ' 里的邮箱过 Access 后直接进面板，免输管理 token。CLI 在 ', c('client.json'), ' 填 ', c('accessClientId'), ' / ', c('accessClientSecret'), '，MCP 多带两个请求头：'),
      code(
        `claude mcp add --transport http cf-ssh ${origin}/mcp \\\n  --header "Authorization: Bearer <令牌>" \\\n  --header "CF-Access-Client-Id: <Client ID>" \\\n  --header "CF-Access-Client-Secret: <Client Secret>"`,
      ),
    ],
    vpc: [
      p('「设置」页的「VPC 网络」列出网关能用的 Workers VPC 网络：名字、目标（整个账号网络、一个虚拟网络或一条隧道）和在用的机器。'),
      ul(
        '三条都满足才能在网页上改：开了 Cloudflare Access（见上一节）并且本人经 Access 登录进来（服务令牌不算）、是管理员、配了 Cloudflare API Token。差一条就只能查看，按钮变灰，悬停能看到原因。',
        [
          '配 Token：在 Cloudflare 建一个 API Token，资源只选这一个 Worker，权限给 Individual Workers → Editor 和 Account → Connectivity Directory → Bind（直接绑隧道要 Admin），运行 ',
          c('npx wrangler secret put CF_API_TOKEN'),
          ' 填进去，再在 ',
          c('wrangler.jsonc'),
          ' 的 ',
          c('vars'),
          ' 里加上账号 ID ',
          c('CF_ACCOUNT_ID'),
          '，重新部署。',
        ],
        '能新增、删除、改目标。改动先记在页面上，点「保存」才提交：网关先写审计，再调 Cloudflare API 部署一个新版本，几秒后生效，没生效前标「生效中」。保存等于发布新版本，已经开着的终端可能会断开，和重新部署一样。打开页面后别人改过的话，保存会被拒：点刷新，没保存的改动留着，核对后再保存。',
        '不能改名（机器凭据的密文绑定了网络名），有机器在用的网络不能删。改目标等于换了一个网络，已登记的主机指纹会拦住连错的机器。',
        [
          '下次 ',
          c('wrangler deploy'),
          ' 会按 ',
          c('wrangler.jsonc'),
          ' 覆盖网页上配的绑定。被覆盖时设置页会提示，点「重新应用」恢复，或者把给出的片段写进 ',
          c('wrangler.jsonc'),
          '。',
        ],
        [
          '不想让网关拿 Token，也可以在 Cloudflare 控制台加：这个 Worker → 设置 → 绑定 → VPC 网络。同样要补进 ',
          c('wrangler.jsonc'),
          '，不然下次部署会被覆盖。',
        ],
      ),
      h(
        'p',
        { class: 'help-warn' },
        '这个功能让网关拿着能修改 Worker 的 API Token，Token 泄露了别人就能改这个 Worker。Token 只能用 wrangler 设置，网页上看不到；没开 Access 时整块只读。',
      ),
    ],
    keyboard: [
      ul(
        [c('⌘ / Ctrl + Enter'), ' 命令面板执行'],
        [c('↑ ↓'), ' 选择下拉项，', c('Enter'), ' 确认，输首字母跳转'],
        [c('Esc'), ' 关闭弹窗、菜单和下拉列表'],
      ),
    ],
  };
}
// i18n-skip-end

function bodiesEn(origin) {
  const host = new URL(origin).host;
  return {
    start: [
      ol(
        ['Add a machine on the ', link('#/machines/new', 'Machines'), ' page with its host, username, and credentials.'],
        'Verify and register the host key fingerprint (see Fingerprints).',
        'Click the terminal icon to open a web terminal, or run single commands from the command panel on the machine detail page.',
        ['For AI clients: issue a token on the ', link('#/tokens', 'Tokens'), ' page, then follow Connect AI to install the skill or configure MCP.'],
      ),
      p('Switch between 中文 and English from the user menu at the bottom left or on the sign-in page.'), // i18n-skip
    ],
    overview: [
      ul(
        ['After signing in, you land on the ', link('#/overview', 'Overview'), ' page, which summarizes machines, active tokens (including warnings for tokens expiring within 7 days or at 80%+ usage), and operation and failure counts for the selected period.'],
        'Switch between 24 hours, 7 days, and 30 days at the top right; the range is kept in the address bar across refreshes. The bar chart stacks succeeded and failed counts by hour or UTC day, with details on hover.',
        'Top machines, top identities, top actions, and recent failures count top-level audit entries only (excluding individual terminal commands). Calls from the same token via CLI, MCP, and Access are combined; click any card or row to open the Audit page with matching filters.',
        ['The footer shows the audit retention period and last cleanup time, linking to ', link('#/settings', 'Settings'), '.'],
      ),
    ],
    machines: [
      ul(
        ['Credentials support passwords, the ', link('#/keys', 'key vault'), ' (shared across machines), and pasted private keys — all stored encrypted on the gateway.'],
        'Passwords and pasted private keys are bound to the host, port, username, network, and jump chain. Changing those fields or a jump host address requires re-entering credentials; key vault references are unaffected.',
        'Jump chains support up to 3 hops. Enter the target address as reachable from the last jump host; each jump host uses its own credentials and registered fingerprint.',
        'For machines without a public address, choose "Via VPC" to connect through a Cloudflare Tunnel into the private network, and enter the address as seen from the connector. Configure a VPC network first, either in wrangler.jsonc (see the deployment docs) or, with Access set up, on the Settings page (see VPC networks); until then the option is grayed out. The ⓘ next to labels in forms and on the Settings page has more details; hover over it or tap it.',
        [
          'Privilege escalation is disabled by default. When enabled, it works in the command panel, CLI (',
          c('--sudo'),
          ' / ',
          c('--su'),
          '), and MCP. ',
          c('sudo'),
          ' uses the saved sudo password or falls back to passwordless sudo (never reusing the login password); ',
          c('su'),
          ' uses the target user password (not needed when signed in as root). Non-interactive commands only; the password is sent once when prompted.',
        ],
        'You can test before saving with "Test connection" and click "Trust and retry" after verifying an unregistered fingerprint. Concurrent edits by multiple admins trigger a conflict prompt.',
        'On the detail page, "Test connection" performs a real SSH sign-in, and closing the session drops cached SSH connections on the gateway.',
      ),
      h('p', { class: 'help-warn' }, 'Anyone who can run commands on this machine can potentially intercept saved privilege escalation passwords. Prefer passwordless sudo rules instead.'),
    ],
    fingerprint: [
      p('The gateway only connects to servers whose host key is registered. Before the first connection, run this command on the server and verify it matches what the gateway probes:'),
      code('ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub'),
      p('Do not trust a mismatched fingerprint — it could indicate a man-in-the-middle attack or a reinstalled server. Once a reinstall is confirmed, delete the old record on the ', link('#/known-hosts', 'Fingerprints'), ' page and verify again.'),
    ],
    policy: [
      p('Both machines and tokens support command allowlists and denylists (one JavaScript regex per line). Both sides must allow a command for it to run.'),
      ul(
        'When an allowlist is set, only matching commands are permitted and file upload/download APIs are disabled. Matching any denylist rule rejects the command.',
        'Applies to the command panel, CLI, and MCP. The web terminal is admin-only and unrestricted, but every command is recorded in the audit log.',
        ['Regexes match the entire command string; the gateway does not parse shell syntax. Anchor allowlist rules at both ends, e.g. ', c('^(uptime|df -h|free -m)$'), '; ', c('^echo\\s'), ' would allow ', c('echo x; rm -rf ~'), '.'],
        ['Use ', c('\\s'), ' for whitespace instead of ', c('[:space:]'), '. Click "Add common rules" on a denylist to append rules blocking ', c('rm'), ', shutdown, formatting, and similar commands.'],
      ),
    ],
    terminal: [
      ul(
        'Multi-tab web terminal that stays connected while you switch pages. Up to 4 terminals per machine, up to 12 hours per session.',
        'Admins only; API tokens cannot open terminals.',
        'Commands are redacted and recorded in the audit log. Hidden input (such as sudo passwords) is not logged.',
      ),
    ],
    keys: [
      ul(
        'Generates Ed25519 keys by default; pick ECDSA P-256 or RSA 3072 for older servers.',
        'Imports OpenSSH and PEM private keys (with passphrase if encrypted). Private keys are stored encrypted and never shown again.',
        ['Install to machine: signs in with existing credentials, appends the public key to ', c('~/.ssh/authorized_keys'), ', and switches auth only after verifying sign-in with the new key.'],
      ),
    ],
    tokens: [
      ul(
        'Use the admin token only to sign in to the web UI; never put it in AI clients.',
        'Tokens are for the skill (CLI) and MCP: they can list machines, run commands, and transfer files, but cannot sign in to the web UI or open terminals.',
        'Issue separate tokens per device or client. Plaintext is shown once and tokens can be revoked anytime; each token can have its own machine scope and command lists.',
        'You can set an expiry and a maximum number of uses. Each command, file transfer, or host key registration counts once; listing machines does not. Rejected operations still count and are not refunded. To keep using an expired or used-up token, extend it or raise the limit in Edit.',
      ),
    ],
    ai: [
      h('h3', null, 'Skill + cfssh (recommended)'),
      p('Send the prompt below to Claude Code, Codex, or another agent to install the skill and CLI. You paste the token in your own terminal so it never enters the chat.'),
      code(installPrompt(origin), { wrap: true }),
      h('h3', null, 'client.json'),
      p('Default path: ', c('~/.cf-ssh-gateway/client.json'), '. ', c('init'), ' writes the first two fields; matching environment variables (', c('CFSSH_URL'), ', ', c('CFSSH_TOKEN'), ', etc.) take precedence:'),
      ul(
        [c('url'), ' — gateway URL'],
        [c('token'), ' — API token'],
        [c('adminToken'), ' — optional, for ', c('cfssh admin'), ' only'],
        [c('accessClientId'), ' / ', c('accessClientSecret'), ' — optional, Cloudflare Access service token'],
      ),
      h('h3', null, 'MCP'),
      code(`claude mcp add --transport http cf-ssh ${origin}/mcp --header "Authorization: Bearer <token>"`),
    ],
    audit: [
      ul(
        'Commands, file transfers, and terminal sessions are logged before execution and rejected if writing the audit log fails.',
        [
          'Passwords, tokens, and private keys are automatically redacted as ',
          h('span', { class: 'mask' }, '***'),
          ' (e.g. ',
          c('--password=…'),
          ', ',
          c('DB_PASSWORD=…'),
          ', ',
          c('Authorization: Bearer …'),
          '). Redaction is best-effort; still treat audit logs as sensitive data.',
        ],
        'Default retention period is 90 days, pruned daily at 03:00 UTC+8 (19:00 UTC). Configurable on the Settings page.',
        'When an R2 bucket (ARCHIVE) is configured, Archive to R2 under Audit log on the Settings page is on by default: expired records are compressed as .jsonl.gz and written to R2 in batches before deletion. Click "View archive files" to list and download them; downloads are audited. When it is off, expired records are deleted directly.',
        [
          'After you turn on Save command output under Command output and terminal recordings on the Settings page, the output (stdout and stderr) of commands run from the command panel, ',
          c('cfssh'),
          ', and MCP is encrypted and saved to the R2 bucket. Expand the command in the audit log and "View output" appears in its details. Only admins can view it, and every view is recorded in the audit log, so expanding an entry never fetches the output by itself. It is off by default and also needs the R2 bucket.',
        ],
        'Saved output is stored as is, without redaction, and may contain passwords or keys. File transfers are not saved. Up to 256 KiB (compressed) is saved per command; beyond that only the beginning and the end are kept. Output is kept for 30 days by default and never longer than the audit log, and you can delete all of it, together with recordings, in Settings. If saving fails, the command still runs and the record shows "Output was not saved".',
        'After you turn on Record web terminals on the Settings page, what the web terminal shows (not keystrokes) is encrypted and saved to the R2 bucket, and the terminal header shows "Recording". "Replay" appears under terminal sessions in the audit log, and "Replay recording" in their details: pause (Space), change speed, skip idle time, drag the progress bar, and search. Ticks on the progress bar are the commands typed; click one, or Tab to the ticks and use the arrow keys and Enter, to jump there. The frame has a fixed size; when the content does not fit, scroll inside it, and playback follows the cursor. For very long recordings, only the first part can be searched and copied. Like command output, recordings are not redacted, and echoed commands appear in plain text. Only admins can view them, every view is recorded in the audit log, and they share the retention period with command output. Up to 8 MiB (compressed) is saved per session; anything after that is not recorded. Recording errors never affect the terminal.',
        'The audit log shows one entry per row: the title says who did what on which machine, and the line below shows the command or path. Click a row to expand its details in place: the full time, identity, and machine, the full command, the commands typed in a terminal, why it failed or was denied, and what you can do with it (view output, replay recording, copy). Click again to collapse; use the up and down arrow keys to move between rows.',
        'Below the filters is the number of entries. When there are no more than 1000, it is also split by result: succeeded, failed, denied, and in progress ("denied" means the gateway blocked it by a rule such as token scope or command policy, and is not counted as failed).',
        'Totals above 1000 show as "1000+" and continue counting as you page toward the end.',
        'Filter by keyword, machine, identity, action, time, and result at the top. Filters are kept in the address bar, so you can bookmark or share them. Click "Hide filters" next to the search box to keep only the search box; the button shows how many filters are still active. Picking a token also lists its calls through MCP. The keyword also matches commands typed in terminals; it scans the whole table and uses more D1 read quota.',
        'Export creates a CSV or JSON Lines file from the current filters, up to 100,000 rows, in your browser. The export itself is recorded in the audit log.',
      ),
    ],
    access: [
      p('Place Cloudflare Access in front of the gateway so unauthenticated requests never reach it; the Worker also verifies the JWT signature.'),
      ol(
        'In Zero Trust → Access controls → Applications, create a new "Self-hosted" application.',
        ['Set the destination to Public hostname → Switch to custom input, and enter ', c(host.endsWith('.workers.dev') ? host : 'cf-ssh-gateway.<subdomain>.workers.dev'), '.'],
        'Add an Allow policy matching your email address.',
        'Create a service token under Access controls → Service credentials, then add a Service Auth policy on the application for CLI and MCP access.',
        'Under Additional settings → Service Auth failure, enable "Return 401 response".',
      ),
      h('p', { class: 'help-warn' }, 'Do not enable Access in Worker settings or pick "Workers" as the target: it does not support WebSockets, so the web terminal will return 403.'),
      p('Configure your team domain (Settings → Custom Pages / Team domain) and AUD tag (Application settings) as Worker secrets:'),
      code(
        'npx wrangler secret put ACCESS_TEAM_DOMAIN   # e.g. myteam.cloudflareaccess.com\nnpx wrangler secret put ACCESS_AUD           # application AUD tag\nnpx wrangler secret put ACCESS_ADMIN_EMAILS  # optional, comma-separated',
      ),
      p('Emails in ', c('ACCESS_ADMIN_EMAILS'), ' sign in directly through Access without entering an admin token. For CLI, set ', c('accessClientId'), ' / ', c('accessClientSecret'), ' in ', c('client.json'), '; for MCP, include two extra headers:'),
      code(
        `claude mcp add --transport http cf-ssh ${origin}/mcp \\\n  --header "Authorization: Bearer <token>" \\\n  --header "CF-Access-Client-Id: <Client ID>" \\\n  --header "CF-Access-Client-Secret: <Client Secret>"`,
      ),
    ],
    vpc: [
      p('VPC networks on the Settings page lists the Workers VPC networks the gateway can use: name, target (the entire account network, a virtual network, or a tunnel), and the machines using each one.'),
      ul(
        'You can change them in the web UI only when all three hold: Cloudflare Access is set up (see the previous section) and you signed in through it yourself (service tokens do not count), you are an admin, and a Cloudflare API token is configured. Otherwise the card is read-only: buttons are grayed out, and hovering over them shows why.',
        [
          'To configure the token, create a Cloudflare API token limited to this Worker with Individual Workers → Editor and Account → Connectivity Directory → Bind (binding a tunnel directly needs Admin), run ',
          c('npx wrangler secret put CF_API_TOKEN'),
          ' to store it, add your account ID as ',
          c('CF_ACCOUNT_ID'),
          ' under ',
          c('vars'),
          ' in ',
          c('wrangler.jsonc'),
          ', and redeploy.',
        ],
        'You can add and delete networks and change targets. Changes stay on the page until you click "Save": the gateway writes the audit log first, then deploys a new version through the Cloudflare API. It takes effect in a few seconds and shows "Taking effect" until then. Saving publishes a new version, so open terminals may disconnect, just as with a redeploy. If someone else changed them after you opened the page, saving is refused: refresh (your unsaved changes are kept), check, and save again.',
        'Networks cannot be renamed (encrypted machine credentials are bound to the network name), and a network that machines use cannot be deleted. Changing a target switches to a different network; registered host key fingerprints stop connections to the wrong machine.',
        [
          'The next ',
          c('wrangler deploy'),
          ' overwrites the bindings set here with ',
          c('wrangler.jsonc'),
          '. When that happens, the Settings page shows a warning: click "Reapply", or add the snippet it shows to ',
          c('wrangler.jsonc'),
          '.',
        ],
        [
          'If you would rather not give the gateway a token, add the binding in the Cloudflare dashboard instead: this Worker → Settings → Bindings → VPC Network. Add the same entry to ',
          c('wrangler.jsonc'),
          ' as well, or the next deploy removes it.',
        ],
      ),
      h(
        'p',
        { class: 'help-warn' },
        'This feature gives the gateway an API token that can modify the Worker; if the token leaks, others can change this Worker. The token can only be set with wrangler and is never shown in the web UI. Without Access, the card is read-only.',
      ),
    ],
    keyboard: [
      ul(
        [c('⌘ / Ctrl + Enter'), ' — run command in the command panel'],
        [c('↑ ↓'), ' — navigate dropdown options, ', c('Enter'), ' to confirm, type initials to jump'],
        [c('Esc'), ' — close dialogs, menus, and dropdowns'],
      ),
    ],
  };
}

function sections(origin) {
  const bodies = lang === 'en' ? bodiesEn(origin) : bodiesZh(origin);
  return [
    { id: 'start', title: t('上手'), body: bodies.start },
    { id: 'overview', title: t('总览'), body: bodies.overview },
    { id: 'machines', title: t('机器'), body: bodies.machines },
    { id: 'fingerprint', title: t('指纹'), body: bodies.fingerprint },
    { id: 'policy', title: t('命令策略'), body: bodies.policy },
    { id: 'terminal', title: t('终端'), body: bodies.terminal },
    { id: 'keys', title: t('密钥'), body: bodies.keys },
    { id: 'tokens', title: t('令牌'), body: bodies.tokens },
    { id: 'ai', title: t('接入 AI'), body: bodies.ai },
    { id: 'audit', title: t('审计'), body: bodies.audit },
    { id: 'access', title: 'Cloudflare Access', body: bodies.access },
    { id: 'vpc', title: t('VPC 网络'), body: bodies.vpc },
    { id: 'keyboard', title: t('快捷键'), body: bodies.keyboard },
  ];
}

export function renderHelp(container) {
  clear(container);
  const list = sections(location.origin);

  const toc = h(
    'nav',
    { class: 'help-toc', 'aria-label': t('目录') },
    list.map((s) =>
      h(
        'button',
        {
          type: 'button',
          class: 'help-toc-link',
          dataset: { target: s.id },
          onClick: () => {
            const el = document.getElementById(`help-${s.id}`);
            if (el) el.scrollIntoView({ behavior: reducedMotion() ? 'auto' : 'smooth', block: 'start' });
          },
        },
        s.title,
      ),
    ),
  );

  const body = h(
    'div',
    { class: 'help-body' },
    list.map((s) => h('section', { class: 'help-sec', id: `help-${s.id}` }, h('h2', null, s.title), s.body)),
  );

  container.appendChild(
    h(
      'div',
      { class: 'page-header' },
      h('div', { class: 'page-title-wrap' }, h('h1', { class: 'page-title' }, t('说明'))),
    ),
  );
  container.appendChild(h('div', { class: 'help' }, toc, body));

  // 目录高亮当前读到的那一节：标题滚过顶部 120px 就算读到；在顶部算第一节，滚到底算最后一节。
  // 点目录跳转时直接高亮点的那节，靠后的几节滚不到顶部，不能等位置来判断；用户自己再滚动时恢复按位置算
  const links = Array.from(toc.children);
  const secs = Array.from(body.children);
  const mark = (id) => {
    for (const b of links) b.classList.toggle('is-active', b.dataset.target === id);
  };
  let pinned = false;
  let frame = 0;
  const update = () => {
    frame = 0;
    if (pinned || !secs[0].isConnected) return;
    const doc = document.documentElement;
    let cur = secs[0];
    if (window.scrollY <= 1) cur = secs[0];
    else if (window.scrollY + window.innerHeight >= doc.scrollHeight - 2) cur = secs[secs.length - 1];
    else for (const sec of secs) if (sec.getBoundingClientRect().top <= 120) cur = sec;
    mark(cur.id.replace(/^help-/, ''));
  };
  const onScroll = () => {
    if (!frame) frame = requestAnimationFrame(update);
  };
  const unpin = () => {
    pinned = false;
  };
  for (const b of links) {
    b.addEventListener('click', () => {
      pinned = true;
      mark(b.dataset.target);
    });
  }
  const userScroll = ['wheel', 'touchmove', 'keydown'];
  window.addEventListener('scroll', onScroll, { passive: true });
  for (const ev of userScroll) window.addEventListener(ev, unpin, { passive: true });
  update();
  return () => {
    window.removeEventListener('scroll', onScroll);
    for (const ev of userScroll) window.removeEventListener(ev, unpin);
    if (frame) cancelAnimationFrame(frame);
  };
}
