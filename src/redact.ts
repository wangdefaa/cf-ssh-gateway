// 审计里的命令打码：把密码、token、私钥这类值换成 ***，命令的其余部分原样保留。
// 只影响审计里存的文字，不影响命令本身的执行。规则宁可多遮一点。
//
// 值里带命令替换（$(...)、反引号、<(...)）时不打码：替换会被执行，遮掉它等于让人
// 借打码规则把真正执行的命令藏起来。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。

export const MASK = '***';

const KW =
  'password|passwd|passphrase|pwd|secret|token|api[-_]?key|apikey|access[-_]?key|private[-_]?key|client[-_]?secret|credentials?|session[-_]?id|cookie';

// 一个参数值：引号串，或者遇到空白和 shell 元字符就停的裸值
const VAL = `"[^"\\n]*"|'[^'\\n]*'|[^\\s;&|<>()\`'"]+(?![(\`])`;

const SUBST = /\$\(|`|<\(|>\(/;

function mask(v: string): string {
  return SUBST.test(v) ? v : MASK;
}

type Rule = [RegExp, (m: string, ...g: string[]) => string];

const RULES: Rule[] = [
  // PEM 私钥
  [/-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/g, (_m, t) => `-----BEGIN ${t}PRIVATE KEY-----${MASK}`],
  // URL 里的口令：scheme://user:pass@host
  [/\b([a-z][a-z0-9+.-]*:\/\/[^\s/:@'"]*):([^\s@'"/]+)@/gi, (m, pre, pw) => (SUBST.test(pw) ? m : `${pre}:${MASK}@`)],
  // Authorization 头，保留认证方式
  [
    /\b((?:proxy-)?authorization\s*[:=]\s*)(?:(bearer|basic|token|digest|bot|negotiate)\s+)?([^\s'"]+)/gi,
    (m, pre, scheme, v) => (SUBST.test(v) ? m : `${pre}${scheme ? `${scheme} ` : ''}${MASK}`),
  ],
  // Cookie 头整段遮掉
  [/\b((?:set-)?cookie\s*:\s*)([^'"\n]+)/gi, (m, pre, v) => (SUBST.test(v) ? m : `${pre}${MASK}`)],
  // 常见 token 格式，保留可辨认的前缀
  [
    /\b(gh[pousr]_|github_pat_|glpat-|xox[abposr]-|sk-ant-|sk-|[rsp]k_(?:live|test)_|npm_|cf[socr]_|AKIA|ASIA|AIza|ya29\.)[A-Za-z0-9_-]{12,}/g,
    (_m, pre) => `${pre}${MASK}`,
  ],
  [/\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}/g, () => `eyJ${MASK}`],
  // 各工具的短参数口令
  [
    /\b((?:mysql|mysqldump|mysqladmin|mysqlimport|mysqlcheck|mysqlshow|mysqlpump|mariadb[\w-]*)\b[^\n;&|]*?\s-p)([^\s;&|<>()`]+(?![(`]))/g,
    (m, pre, v) => (SUBST.test(v) ? m : `${pre}${MASK}`),
  ],
  [new RegExp(`\\b(sshpass\\b[^\\n;&|]*?\\s-p)\\s*(${VAL})`, 'g'), (m, pre, v) => (SUBST.test(v) ? m : `${pre} ${MASK}`)],
  [new RegExp(`\\b(redis-cli\\b[^\\n;&|]*?\\s-a)\\s+(${VAL})`, 'g'), (m, pre, v) => (SUBST.test(v) ? m : `${pre} ${MASK}`)],
  [
    new RegExp(`\\b(mongo(?:sh|dump|restore|export|import)?\\b[^\\n;&|]*?\\s-p)\\s+(?!-)(${VAL})`, 'g'),
    (m, pre, v) => (SUBST.test(v) ? m : `${pre} ${MASK}`),
  ],
  [
    new RegExp(`\\b((?:docker|podman|nerdctl|helm|oras|skopeo|buildah)\\b[^\\n;&|]*?\\blogin\\b[^\\n;&|]*?\\s-p)\\s*(${VAL})`, 'g'),
    (m, pre, v) => (SUBST.test(v) ? m : `${pre} ${MASK}`),
  ],
  [new RegExp(`\\b(ssh-keygen\\b[^\\n;&|]*?\\s-[NP])\\s*(${VAL})`, 'g'), (m, pre, v) => (SUBST.test(v) ? m : `${pre} ${MASK}`)],
  [new RegExp(`\\b((?:useradd|usermod)\\b[^\\n;&|]*?\\s-p)\\s+(${VAL})`, 'g'), (m, pre, v) => (SUBST.test(v) ? m : `${pre} ${MASK}`)],
  [
    new RegExp(`\\b(htpasswd\\s+(?:-[a-zA-Z]+\\s+)*-[a-zA-Z]*b[a-zA-Z]*\\s+(?:-[a-zA-Z]+\\s+)*\\S+\\s+\\S+\\s+)(${VAL})`, 'g'),
    (m, pre, v) => (SUBST.test(v) ? m : `${pre}${MASK}`),
  ],
  [new RegExp(`\\b(pass:)(${VAL})`, 'g'), (m, pre, v) => (SUBST.test(v) ? m : `${pre}${MASK}`)],
  // curl / wget 的 -u user:pass
  [
    /(\s(?:-u|--user|-U|--proxy-user)(?:\s+|=))(["']?)([^\s:"';&|]*):([^\s"';&|<>()`]+)\2/g,
    (m, pre, q, user, pw) => (SUBST.test(pw) ? m : `${pre}${q}${user}:${MASK}${q}`),
  ],
  // echo 'xxx' | chpasswd / passwd --stdin / sudo -S
  [
    /\b((?:echo|printf)\s+(?:-[a-zA-Z]+\s+)*)("[^"\n]*"|'[^'\n]*'|[^|;&\n]+?)(\s*\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:chpasswd|passwd\b[^|;&\n]*--stdin|sudo\b[^|;&\n]*\s-S\b|openssl\s+passwd\b))/g,
    (m, pre, v, post) => (SUBST.test(v) ? m : `${pre}${MASK}${post}`),
  ],
  [
    new RegExp(`(\\b(?:sudo\\b[^\\n;&|]*\\s-S\\b|chpasswd|passwd\\b[^\\n;&|]*--stdin)[^\\n;&|]*?<<<\\s*)(${VAL})`, 'g'),
    (m, pre, v) => (SUBST.test(v) ? m : `${pre}${MASK}`),
  ],
  // 长参数：--password=xx、--token xx、-pass xx
  [
    new RegExp(`(^|\\s)(--?[\\w.-]*?(?:${KW}|pass)[\\w.-]*)(=|\\s+)(?!-)(${VAL})`, 'gi'),
    (m, lead, flag, sep, v) => (SUBST.test(v) ? m : `${lead}${flag}${sep}${mask(v)}`),
  ],
  // 赋值：DB_PASSWORD=xx、?token=xx、--from-literal=password=xx
  [
    new RegExp(`(^|[\\s;&|('"\`?=,:/{])((?=[A-Za-z_])[\\w.-]*?(?:${KW})[\\w.-]*)=(${VAL})`, 'gi'),
    (m, lead, name, v) => (SUBST.test(v) ? m : `${lead}${name}=${MASK}`),
  ],
  // 键值：JSON、YAML、请求头里的 "password": "xx"、X-Api-Key: xx
  [
    new RegExp(`(?<![\\w-])(["']?)([\\w-]*(?:${KW})[\\w-]*)\\1(\\s*:\\s*)("[^"\\n]*"|'[^'\\n]*'|[^\\s,;}'"]+)`, 'gi'),
    (m, q, name, sep, v) => (SUBST.test(v) || v === MASK ? m : `${q}${name}${q}${sep}${MASK}`),
  ],
];

/** 给一条命令（或命令行里的一行输入）打码 */
export function redactCommand(text: string): string {
  let s = text;
  for (const [re, fn] of RULES) s = s.replace(re, fn as (substring: string, ...args: unknown[]) => string);
  return s;
}
