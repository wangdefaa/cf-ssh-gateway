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
        '核对并登记主机指纹（或先配好主机 CA）。',
        '点终端图标开网页终端，或在详情页命令面板执行单条命令。',
        ['接 AI：在', link('#/tokens', '令牌'), '页签发令牌，按「接入 AI」装 Skill 或配 MCP。'],
      ),
      p('左下角用户菜单和登录页可切换中文 / English。'),
    ],
    overview: [
      ul(
        ['登录后默认进', link('#/overview', '总览'), '页，汇总机器数、令牌状态（7 天内到期或用量达 80% 会提醒）以及选定时间窗口的操作与失败趋势。'],
        '右上角可切换 24 小时 / 7 天 / 30 天（按 UTC 对齐），点击榜单或失败项可直接带条件跳进审计页。',
        '排行只统计顶层操作（不含终端子命令；任务按内部步骤计，同名令牌的 CLI / MCP / Access 调用合并统计）。',
        ['页底显示审计保留期限与上次清理时间，可在', link('#/settings', '设置'), '页修改。'],
      ),
    ],
    machines: [
      ul(
        ['认证支持密码、', link('#/keys', '密钥库'), '和粘贴私钥，全部加密存储。改主机、端口、用户名、网络或跳板时，密码和粘贴私钥须重填，密钥库不受影响。'],
        ['密钥库密钥可选「签发短期证书」：每次连接签一张 5 分钟有效、仅限该用户名的用户证书，目标机配 ', c('TrustedUserCAKeys'), ' 即可，无需 ', c('authorized_keys'), '。'],
        '跳板最多 3 级，地址按最后一级跳板的网络填；每跳独立验指纹和凭据，不递归跳板自身的跳板。',
        ['内网机器选「经 VPC」，先在 ', c('wrangler.jsonc'), ' 或', link('#/settings', '设置'), '页配好网络绑定。'],
        ['提权默认关闭，开启后支持 ', c('--sudo'), ' / ', c('--su'), ' 非交互提权；', c('sudo'), ' 未存密码时走免密 sudo，绝不拿登录密码顶替。'],
        '保存前可点「测试连接」试连并直接登记指纹；详情页测试连接会顺带读取系统和架构（新建保存后也会自动读一次）。',
      ),
      h('p', { class: 'help-warn' }, '能在这台机器跑命令的人（含令牌）都可能截获保存的提权密码，优先配免密 sudo。'),
    ],
    fingerprint: [
      p('网关只连已登记公钥或由主机 CA 证书担保的机器。首次连接前先在目标机核对指纹（优先用 RSA 主机公钥，报出别的类型时换成对应文件）：'),
      code('ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub'),
      p('报「指纹不一致」先别覆盖，可能是中间人或系统重装；确认重装后去', link('#/known-hosts', '指纹'), '页删旧记录再重新核对。'),
      p('机器多时可在', link('#/known-hosts', '指纹'), '页登记主机 CA 公钥和主机名通配规则，未登记指纹的主机出示有效证书即可直连；已登记指纹的主机仍只按指纹比对。'),
      p('密钥交换优先使用后量子 ML-KEM-768 + X25519（需服务器 OpenSSH 9.9+），不支持时退到 P-384。Ed25519、P-256 等 256 位椭圆曲线标为「不推荐」，已登记的可重新探测，登记 RSA 或 P-384 公钥后再删旧记录。'),
    ],
    policy: [
      p('机器和令牌均可配正则白名单 / 黑名单（每行一条 JS 正则），两边同时通过才执行。'),
      ul(
        '任一方带白名单时只放行命中项，同时关闭全部文件接口；命中黑名单直接拒绝。',
        '只约束命令面板、CLI 和 MCP；网页终端仅管理员可开，不受名单限制但每条命令记审计。',
        ['正则匹配整条命令串，白名单应首尾锚定（如 ', c('^(uptime|df -h)$'), '）；空白用 ', c('\\s'), ' 不用 ', c('[:space:]'), '。'],
        ['黑名单里的 ', c('.'), ' 也匹配换行。名单只看命令本身，不看执行目录：白名单别放行相对路径的命令（如 ', c('./deploy.sh'), '）。'],
      ),
    ],
    terminal: [
      ul(
        '多标签页，切页面不断开；单机最多 4 个，单会话最长 12 小时，仅管理员可开。',
        '每条回车命令脱敏后记审计，无回显的密码提示输入不记内容；写不进审计时自动断开。',
      ),
    ],
    keys: [
      ul(
        '默认生成 ECDSA P-384，也可选 RSA 3072 / 4096；Ed25519、P-256 只留给不认别的算法的老服务器。导入支持 OpenSSH / PEM 私钥，加密保存不再显示。',
        ['「安装到机器」用现有凭据写入 ', c('~/.ssh/authorized_keys'), '，并用新密钥验登通过后才切换认证方式。'],
      ),
    ],
    tokens: [
      ul(
        '管理 token 仅用于登录面板，不要写进 AI 客户端；日常给每个客户端单独签发 API 令牌，随时可吊销，吊销后可从列表删除。吊销或改范围时，它在跑的后台命令会被停掉。',
        '令牌可限定机器范围、命令黑白名单、有效期和次数上限，不能登面板也不能开终端。',
        '命令（含后台命令）、文件操作和登记指纹各计一次，被拒或失败不退回；列机器、任务开关不计次。到期或用完可在编辑里延长或调高上限。',
        'claude.ai 这类客户端走 OAuth：点 Connect 会打开网关的授权页，由能登录面板的人批准并定下机器范围、命令名单和有效期。每批准一次，令牌页「OAuth 授权」多一条（悬停名字看审计身份，悬停批准时间看批准人），可随时吊销；范围不能改，要改就吊销后重新连接。OAuth 身份同样不能登面板、不能开终端。',
      ),
    ],
    ai: [
      h('h3', null, 'Skill + cfssh（推荐）'),
      p('把下面这段发给智能体即可装好技能和命令行，令牌由你在本地终端手动粘贴，不经过对话：'),
      code(installPrompt(origin), { wrap: true }),
      h('h3', null, 'client.json'),
      p('默认路径 ', c('~/.cf-ssh-gateway/client.json'), '，', c('init'), ' 写好前两项，同名环境变量（', c('CFSSH_URL'), '、', c('CFSSH_TOKEN'), ' 等）优先：'),
      ul(
        [c('url'), ' 网关地址'],
        [c('token'), ' 令牌'],
        [c('adminToken'), ' 可选，仅 ', c('cfssh admin'), ' 用'],
        [c('accessClientId'), ' / ', c('accessClientSecret'), ' 可选，Cloudflare Access 服务令牌'],
      ),
      h('h3', null, 'MCP'),
      code(`claude mcp add --transport http cf-ssh ${origin}/mcp --header "Authorization: Bearer <令牌>"`),
      h('h3', null, 'claude.ai 网页版'),
      ol(
        ['添加自定义连接器，地址填 ', c(`${origin}/mcp`), '，登录方式选 OAuth，OAuth client 保持 ', c("Claude's OAuth client (CIMD)"), '（有的界面写作 ', c("Use Claude's published identity"), '）。'],
        ['点 Connect 会打开网关的授权页：登录面板，核对「批准后跳回」是 ', c('claude.ai'), '，选机器范围（必选）、命令名单和有效期（默认 30 天）再批准。'],
        '之后可在令牌页的「OAuth 授权」里查看和吊销。',
      ),
      h('p', { class: 'help-warn' }, '只批准你自己刚发起的连接。Team / Enterprise 组织里每个成员都要各自过授权页，只有能登录面板的人批得了；别人发来的授权链接不要批准。'),
      p('套了 Access 时，在连接器的 ', c('Request headers'), '（或 ', c('Add extra header'), '）里再加 ', c('cf-access-client-id'), ' 和 ', c('cf-access-client-secret'), '，并按下面「Cloudflare Access」一节放行三个 OAuth 地址。'),
      p('个人账号也可以不走 OAuth：选 No sign-in，Request headers 加 ', c('authorization'), '，把签发弹窗里的整串 ', c('Bearer <令牌>'), ' 一次粘进去（分开输入，空格会被吞掉）。组织里的请求头是全员共用的，成员都能用这个令牌，不要这样接；已经这样接过的，删掉旧连接器并吊销那个令牌。'),
    ],
    audit: [
      ul(
        ['命令、后台命令、文件传输、开终端、登记指纹/CA、网页改 VPC 和批准 OAuth 授权均先写审计再执行，写不进即拒绝。口令、token 和私钥自动打码为 ', h('span', { class: 'mask' }, '***'), '。'],
        '点一行在原地展开详情，支持方向键上下切换；顶部可按关键字、机器、身份、动作、时间和结果组合筛选，支持导出 CSV / JSON Lines（最多 10 万行，导出记审计）。',
        ['多步操作可用任务（', c('cfssh run start'), ' / ', c('ssh_run_start'), '）折成一行，点开按步查看输出并支持「回放」；长耗时命令可用后台命令（', c('cfssh job start'), ' / ', c('ssh_job_start'), '），审计里仍是普通命令。'],
        ['默认保留 90 天，每天北京时间 03:00 清理。配了 R2 桶（', c('ARCHIVE'), '）后可在', link('#/settings', '设置'), '页开审计归档（默认开）、命令输出留存（单条上限 256 KiB）和网页终端录像（单段上限 8 MiB，支持倍速、跳空闲、按命令刻度跳转和搜索）。'],
        '命令输出和终端录像均按原样加密保存、不打码，仅管理员可看，每次打开录像记审计（查看输出不记），共用保留期限（默认 30 天），可在设置页一键清空。',
      ),
    ],
    access: [
      p('在网关前套 Cloudflare Access，未过验证的请求到不了网关，Worker 自身也验 JWT 签名。'),
      ol(
        'Zero Trust → 访问控制 → 应用程序 → 新建「自托管和私有」应用。',
        ['目标选「公共主机名」→「切换到自定义输入」，填 ', c(host.endsWith('.workers.dev') ? host : 'cf-ssh-gateway.<子域>.workers.dev'), '。'],
        '加「允许」策略放行自己的邮箱；在 服务凭据 建服务令牌并加「服务身份验证」策略供 CLI / MCP 用。',
        '在应用「其他设置 → 服务身份验证失败」开启「返回 401 响应」。',
      ),
      h('p', { class: 'help-warn' }, '不要用 Worker 设置里的「访问权限」，目标也不要选「Workers」：它不支持 WebSocket，网页终端会 403。'),
      p('写入 Worker Secret：'),
      code(
        'npx wrangler secret put ACCESS_TEAM_DOMAIN   # 如 myteam.cloudflareaccess.com\nnpx wrangler secret put ACCESS_AUD           # 应用的 AUD 标签\nnpx wrangler secret put ACCESS_ADMIN_EMAILS  # 可选，逗号分隔',
      ),
      p(c('ACCESS_ADMIN_EMAILS'), ' 中的邮箱过 Access 后免输管理 token。CLI 在 ', c('client.json'), ' 填服务令牌字段，MCP 加两个请求头：'),
      code(
        `claude mcp add --transport http cf-ssh ${origin}/mcp \\\n  --header "Authorization: Bearer <令牌>" \\\n  --header "CF-Access-Client-Id: <Client ID>" \\\n  --header "CF-Access-Client-Secret: <Client Secret>"`,
      ),
      p('经 Access 进来的邮箱和服务令牌 ID 可在', link('#/settings', '设置'), '页的「身份别名」设为易读名称，悬停可看原身份；仅影响页面展示，审计、筛选和导出保留原值。显示名不能和令牌同名，不能叫 admin、system，也不能以 ', c('oauth:'), ' 开头。'),
      h('h3', null, 'claude.ai 的 OAuth'),
      p('claude.ai 取元数据、换令牌的请求过不了 Access。再建一个「自托管和私有」应用，只填下面三个路径，策略动作选「绕过」、对象选「所有人」：'),
      code(`${host}/.well-known/oauth-protected-resource\n${host}/.well-known/oauth-authorization-server\n${host}/oauth/token`),
      p('这三个地址只给出公开的元数据、用授权码或刷新令牌换令牌，网关自己校验。', c('/mcp'), '、授权页、面板和 ', c('/v1'), ' 仍在 Access 后面：连接器靠上面两个请求头带服务令牌，授权页由你在浏览器里过 Access 登录。'),
    ],
    vpc: [
      p('在', link('#/settings', '设置'), '页可查看并管理 Workers VPC 绑定，仅在同时满足「开启 Access 且本人经 Access 登录」「管理身份」「已配 API Token」时可编辑。'),
      ul(
        ['在 Cloudflare 建自定义 Token，权限给单个网关 Worker 的 ', c('Individual Workers → Editor'), ' 与 ', c('Account → Connectivity Directory → Bind'), '（直接绑隧道需 Admin），存入 ', c('CF_API_TOKEN'), ' 并配好 ', c('CF_ACCOUNT_ID'), ' 后重新部署。'],
        '支持新增、删除和改目标；不能改名（凭据密文绑定了网络名），有机器在用的网络不可删。点「保存」先写审计再发布新版本，几秒后生效，已打开的终端和缓存连接可能断开。',
        ['下次 ', c('wrangler deploy'), ' 会按 ', c('wrangler.jsonc'), ' 覆盖网页绑定：建议把设置页生成的片段同步进配置，或在部署后点「重新应用」恢复。'],
      ),
      h('p', { class: 'help-warn' }, '此功能会让网关持有可修改自身 Worker 的 API Token，按最高敏感级别保管；不配 Token 时该区域只读，仍可在 wrangler.jsonc 或控制台维护绑定。'),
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
        'Verify and register its host key fingerprint (or register a host CA first).',
        'Open a web terminal from the list, or run single commands in the machine detail panel.',
        ['Connect AI: issue a token on ', link('#/tokens', 'Tokens'), ', then follow Connect AI to install the skill or MCP.'],
      ),
      p('Switch between 中文 and English from the bottom-left user menu or the sign-in page.'), // i18n-skip
    ],
    overview: [
      ul(
        ['Default landing page (', link('#/overview', 'Overview'), ') summarizing machines, token health (warns when expiring within 7 days or at 80%+ usage), and activity/failure trends.'],
        'Switch between 24h, 7d, and 30d (UTC-aligned) at the top right; click any leaderboard row or failure to jump to Audit with matching filters.',
        'Counts top-level operations only (excluding terminal commands; tasks count by step, and CLI/MCP/Access calls for the same token are merged).',
        ['Footer shows audit retention and last cleanup time, linking to ', link('#/settings', 'Settings'), '.'],
      ),
    ],
    machines: [
      ul(
        ['Supports passwords, the ', link('#/keys', 'key vault'), ', and pasted private keys (all encrypted). Changing host, port, username, network, or jumps requires re-entering passwords or pasted keys; vault keys are unaffected.'],
        ['Vault keys can use "Short-lived certificate" mode: signs a 5-minute user cert scoped to that username per connection. Configure ', c('TrustedUserCAKeys'), ' on the target instead of ', c('authorized_keys'), '.'],
        'Up to 3 jump hosts; enter the target host as reachable from the last jump. Each hop uses its own credentials and fingerprint; jump chains do not recurse.',
        ['For private machines, pick "Via VPC" after adding a binding in ', c('wrangler.jsonc'), ' or ', link('#/settings', 'Settings'), '.'],
        ['Privilege escalation is off by default; when enabled, ', c('--sudo'), ' / ', c('--su'), ' run non-interactively (', c('sudo'), ' falls back to passwordless sudo if no password is stored and never reuses the login password).'],
        'Use "Test connection" before saving to verify and trust fingerprints; testing also fetches OS and architecture (new machines fetch once after saving).',
      ),
      h('p', { class: 'help-warn' }, 'Anyone who can run commands on this machine (including tokens) can capture a saved privilege password. Prefer passwordless sudo.'),
    ],
    fingerprint: [
      p('The gateway connects only to hosts with a registered fingerprint or a valid host CA certificate. Verify the fingerprint on the server first (the RSA host key is preferred; if another type is reported, use its file instead):'),
      code('ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub'),
      p('Never overwrite a mismatched fingerprint blindly; if a server was genuinely reinstalled, remove the old entry on ', link('#/known-hosts', 'Fingerprints'), ' and verify again.'),
      p('For larger fleets, register a host CA public key and hostname patterns on ', link('#/known-hosts', 'Fingerprints'), '; unregistered hosts presenting a valid cert connect directly, while registered fingerprints still take precedence.'),
      p('Key exchange prefers post-quantum ML-KEM-768 + X25519 (the server needs OpenSSH 9.9+) and falls back to P-384. 256-bit elliptic curves such as Ed25519 and P-256 are marked "Not recommended": probe the host again, trust its RSA or P-384 key, then delete the old entry.'),
    ],
    policy: [
      p('Both machines and tokens support regex allowlists and denylists (one JavaScript regex per line); both sides must allow a command.'),
      ul(
        'Any allowlist restricts commands to matches and disables all file endpoints; any denylist match rejects the command.',
        'Applies to the command panel, CLI, and MCP. Web terminals are admin-only and exempt, though every command is audited.',
        ['Regexes match the full command string: anchor allowlists (e.g. ', c('^(uptime|df -h)$'), ') and use ', c('\\s'), ' instead of ', c('[:space:]'), '.'],
        ['In denylists ', c('.'), ' also matches newlines. Policies check the command only, not the working directory: do not allowlist relative-path commands such as ', c('./deploy.sh'), '.'],
      ),
    ],
    terminal: [
      ul(
        'Multi-tab terminal that stays connected across page switches; up to 4 per machine, 12 hours max, admin-only.',
        'Each submitted command is redacted and audited; hidden password prompts are not logged, and audit write failures disconnect the terminal.',
      ),
    ],
    keys: [
      ul(
        'Generates ECDSA P-384 by default (RSA 3072 / 4096 also available; Ed25519 and P-256 only for old servers that accept nothing else); imports OpenSSH and PEM keys encrypted at rest.',
        ['"Install to machine" appends the public key to ', c('~/.ssh/authorized_keys'), ' using existing credentials and switches auth only after verifying sign-in with the new key.'],
      ),
    ],
    tokens: [
      ul(
        'Keep the admin token for the web UI only; issue separate API tokens per AI client so each can be scoped and revoked independently, then deleted from the list once revoked. Revoking a token or changing its scope stops the background commands it is running.',
        'Tokens can limit machines, command lists, expiry, and use counts; they cannot sign in to the UI or open terminals.',
        'Commands (including background jobs), file ops, and host trust count once each (never refunded on denial/failure); listing machines and task start/end do not count. Edit a token anytime to extend expiry or raise the cap.',
        'Clients such as claude.ai use OAuth: clicking Connect opens the gateway\'s authorization page, where someone who can sign in to the UI approves it and sets machines, command lists, and expiry. Each approval adds an entry under "OAuth authorizations" on the Tokens page (hover the name for its audit identity, the approval time for the approver), revocable anytime; scope cannot be edited, so revoke and reconnect to change it. OAuth identities cannot sign in to the UI or open terminals either.',
      ),
    ],
    ai: [
      h('h3', null, 'Skill + cfssh (recommended)'),
      p('Send this prompt to your agent to install the skill and CLI; paste the token in your own terminal so it never enters the chat:'),
      code(installPrompt(origin), { wrap: true }),
      h('h3', null, 'client.json'),
      p('Default path: ', c('~/.cf-ssh-gateway/client.json'), '. ', c('init'), ' writes the first two fields; matching env vars (', c('CFSSH_URL'), ', ', c('CFSSH_TOKEN'), ', etc.) override them:'),
      ul(
        [c('url'), ' gateway URL'],
        [c('token'), ' API token'],
        [c('adminToken'), ' optional, for ', c('cfssh admin'), ' only'],
        [c('accessClientId'), ' / ', c('accessClientSecret'), ' optional, Cloudflare Access service token'],
      ),
      h('h3', null, 'MCP'),
      code(`claude mcp add --transport http cf-ssh ${origin}/mcp --header "Authorization: Bearer <token>"`),
      h('h3', null, 'claude.ai on the web'),
      ol(
        ['Add a custom connector with the URL ', c(`${origin}/mcp`), ', choose OAuth as the sign-in method, and keep OAuth client set to ', c("Claude's OAuth client (CIMD)"), ' (some dialogs call it ', c("Use Claude's published identity"), ').'],
        ['Clicking Connect opens the gateway\'s authorization page: sign in to the UI, check that "Redirects back to" shows ', c('claude.ai'), ', choose the machine scope (required), command lists, and expiry (30 days by default), then approve.'],
        'Review and revoke it later under "OAuth authorizations" on the Tokens page.',
      ),
      h('p', { class: 'help-warn' }, 'Only approve a connection you just started yourself. In a Team or Enterprise organization every member goes through the authorization page separately, and only someone who can sign in to the UI can approve; never approve an authorization link someone sent you.'),
      p('Behind Access, also add ', c('cf-access-client-id'), ' and ', c('cf-access-client-secret'), ' under ', c('Request headers'), ' (or ', c('Add extra header'), ') in the connector, and let the three OAuth URLs through as described under "Cloudflare Access" below.'),
      p('A personal account can skip OAuth: choose No sign-in, add ', c('authorization'), ' under Request headers, and paste the full ', c('Bearer <token>'), ' string from the token dialog in one go (typing it in parts drops the space). In an organization request headers are shared by everyone, so every member could use that token; do not connect this way, and if you already did, delete the old connector and revoke that token.'),
    ],
    audit: [
      ul(
        ['Commands, background jobs, file transfers, terminals, host trust/CAs, web VPC edits, and OAuth approvals write an audit entry before running (fail-closed). Passwords, tokens, and private keys are masked as ', h('span', { class: 'mask' }, '***'), '.'],
        'Click a row to expand details inline (use arrow keys to navigate); filter by keyword, machine, identity, action, time, or result, and export CSV or JSON Lines locally (up to 100,000 rows, audited).',
        ['Group multi-step work into a task (', c('cfssh run start'), ' / ', c('ssh_run_start'), ') to collapse steps into one row with step-by-step output and replay; run long jobs in the background (', c('cfssh job start'), ' / ', c('ssh_job_start'), ').'],
        ['Logs default to 90 days and prune daily at 19:00 UTC. With an R2 bucket (', c('ARCHIVE'), '), toggle audit archiving (on by default), command output retention (256 KiB cap), and web terminal recordings (8 MiB cap, with speed, skip-idle, command ticks, and search) in ', link('#/settings', 'Settings'), '.'],
        'Saved output and recordings are encrypted verbatim with no redaction, admin-only (opening a recording is audited; viewing output is not), share one retention period (30 days default), and can be purged anytime in Settings.',
      ),
    ],
    access: [
      p('Put Cloudflare Access in front of the gateway; unauthenticated requests never reach it and the Worker verifies JWT signatures directly.'),
      ol(
        'Zero Trust → Access controls → Applications → create a "Self-hosted" application.',
        ['Set Public hostname → custom input to ', c(host.endsWith('.workers.dev') ? host : 'cf-ssh-gateway.<subdomain>.workers.dev'), '.'],
        'Add an Allow policy for your email, plus a service token and Service Auth policy for CLI and MCP.',
        'Under Additional settings → Service Auth failure, enable "Return 401 response".',
      ),
      h('p', { class: 'help-warn' }, 'Do not enable Access in Worker settings or pick "Workers" as the target: it breaks WebSockets and returns 403 for web terminals.'),
      p('Set Worker secrets:'),
      code(
        'npx wrangler secret put ACCESS_TEAM_DOMAIN   # e.g. myteam.cloudflareaccess.com\nnpx wrangler secret put ACCESS_AUD           # application AUD tag\nnpx wrangler secret put ACCESS_ADMIN_EMAILS  # optional, comma-separated',
      ),
      p('Emails in ', c('ACCESS_ADMIN_EMAILS'), ' sign in without an admin token. Add service token fields to ', c('client.json'), ' for CLI, or pass two extra headers for MCP:'),
      code(
        `claude mcp add --transport http cf-ssh ${origin}/mcp \\\n  --header "Authorization: Bearer <token>" \\\n  --header "CF-Access-Client-Id: <Client ID>" \\\n  --header "CF-Access-Client-Secret: <Client Secret>"`,
      ),
      p('Give Cloudflare Access emails and service token IDs friendlier names under "Identity aliases" in ', link('#/settings', 'Settings'), ' (hover for the original). Display only; audit logs, filters, and exports keep the original. A display name cannot match a token name, be admin or system, or start with ', c('oauth:'), '.'),
      h('h3', null, 'OAuth for claude.ai'),
      p('claude.ai\'s requests for metadata and tokens cannot pass Access. Create one more "Self-hosted" application with only the three paths below, policy action Bypass, selector Everyone:'),
      code(`${host}/.well-known/oauth-protected-resource\n${host}/.well-known/oauth-authorization-server\n${host}/oauth/token`),
      p('These three URLs only serve public metadata and exchange an authorization code or refresh token for tokens, which the gateway verifies itself. ', c('/mcp'), ', the authorization page, the UI, and ', c('/v1'), ' stay behind Access: the connector carries the service token in the two request headers above, and you pass the Access login in your browser for the authorization page.'),
    ],
    vpc: [
      p('View and manage Workers VPC bindings in ', link('#/settings', 'Settings'), '. Editing requires Access with a human login, admin role, and a configured Cloudflare API token.'),
      ul(
        ['Create a custom token scoped to this Worker with ', c('Individual Workers → Editor'), ' and ', c('Account → Connectivity Directory → Bind'), ' (direct tunnel IDs need Admin), store it as ', c('CF_API_TOKEN'), ', set ', c('CF_ACCOUNT_ID'), ', and redeploy.'],
        'Add, delete, or retarget bindings; names cannot be renamed (bound into credential AAD) and networks in use cannot be deleted. Saving audits first and deploys a new version taking effect in seconds; open terminals and cached connections may disconnect.',
        ['The next ', c('wrangler deploy'), ' overwrites web-edited bindings from ', c('wrangler.jsonc'), ': copy the snippet from Settings into your config, or click "Reapply" after deploying.'],
      ),
      h('p', { class: 'help-warn' }, 'This grants the gateway an API token that can modify its own Worker; protect it accordingly. Without a token, the card stays read-only and bindings live in wrangler.jsonc.'),
    ],
    keyboard: [
      ul(
        [c('⌘ / Ctrl + Enter'), ' run command in the command panel'],
        [c('↑ ↓'), ' navigate dropdowns, ', c('Enter'), ' confirm, type initials to jump'],
        [c('Esc'), ' close dialogs, menus, and dropdowns'],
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
