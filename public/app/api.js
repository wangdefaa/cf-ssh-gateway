// 同源 API 封装、sessionStorage token 管理与错误类型

import { lang, t } from './i18n.js';

const TOKEN_STORAGE_KEY = 'cfssh.adminToken';

let unauthorizedHandler = null;
let handlingUnauthorized = false;

export class ApiError extends Error {
  constructor(message, status, data = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
    if (data && typeof data === 'object') {
      if (data.fingerprint !== undefined) this.fingerprint = data.fingerprint;
      if (data.keyType !== undefined) this.keyType = data.keyType;
      if (data.usedBy !== undefined) this.usedBy = data.usedBy;
      if (data.installed !== undefined) this.installed = data.installed;
    }
  }
}

export function getToken() {
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY) || '';
  } catch {
    return '';
  }
}

export function setToken(token) {
  handlingUnauthorized = false;
  sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
}

export function clearToken() {
  try {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  } catch {
    // 忽略存储异常
  }
}

export function onUnauthorized(fn) {
  unauthorizedHandler = fn;
}

function notifyUnauthorized(err, skipAuthRedirect) {
  if (err.status === 401 && !skipAuthRedirect && typeof unauthorizedHandler === 'function') {
    if (!handlingUnauthorized) {
      handlingUnauthorized = true;
      try {
        unauthorizedHandler(err);
      } finally {
        setTimeout(() => {
          handlingUnauthorized = false;
        }, 300);
      }
    }
  }
}

export async function apiFetch(
  path,
  { method = 'GET', body, token, skipAuthRedirect = false, withHeaders = false, lang: reqLang = lang } = {},
) {
  const authToken = token !== undefined ? token : getToken();
  // 标明是网关自己的页面发的请求：Cloudflare Access SSO 登录时网关靠它挡跨站请求
  // X-CFSSH-Lang：界面是英文时，网关把报错翻成英文（导出审计时传 zh，拿库里存的原文）
  const headers = { 'X-CFSSH-Web': '1', 'X-CFSSH-Lang': reqLang };
  if (authToken) {
    headers.Authorization = `Bearer ${authToken}`;
  }
  const init = { method, headers };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(body);
  }

  let res;
  try {
    res = await fetch(path, init);
  } catch {
    throw new ApiError(t('网络请求失败，请检查与网关的连接'), 0);
  }

  const text = await res.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }

  if (!res.ok) {
    const msg =
      (data && typeof data.error === 'string' && data.error) ||
      (res.status === 401 ? t('token 无效或已吊销') : t('请求失败（HTTP {status}）', { status: res.status }));
    const err = new ApiError(msg, res.status, data);
    notifyUnauthorized(err, skipAuthRedirect);
    throw err;
  }

  return withHeaders ? { data, headers: res.headers } : data;
}

// 账号
export function whoami(token) {
  return apiFetch('/v1/whoami', {
    token,
    skipAuthRedirect: token !== undefined,
  });
}

/** 不带 token 问一次：网关前面有 Cloudflare Access 且当前身份在管理员名单里时直接登录 */
export function ssoWhoami() {
  return apiFetch('/v1/whoami', { token: '', skipAuthRedirect: true });
}

// 机器（连接）
export function listConnections() {
  return apiFetch('/v1/admin/connections');
}

/** 已配置的 Workers VPC 网络：{ networks: ['VPC_HOME', ...] } */
export function listNetworks() {
  return apiFetch('/v1/admin/networks');
}

export function putConnection(name, payload) {
  return apiFetch(`/v1/admin/connections/${encodeURIComponent(name)}`, {
    method: 'PUT',
    body: payload,
  });
}

export function deleteConnection(name) {
  return apiFetch(`/v1/admin/connections/${encodeURIComponent(name)}`, {
    method: 'DELETE',
  });
}

/** sysinfo：顺带读系统和架构（读 /etc/os-release、执行 uname -m，审计里写明） */
export function testConnection(connection, { sysinfo = false } = {}) {
  return apiFetch('/v1/admin/test', {
    method: 'POST',
    body: sysinfo ? { connection, sysinfo: true } : { connection },
  });
}

export function testDraft(body) {
  return apiFetch('/v1/admin/test-draft', {
    method: 'POST',
    body,
  });
}

export function trustDraft(body) {
  return apiFetch('/v1/admin/trust-draft', {
    method: 'POST',
    body,
  });
}

/** jobs：连同这台机器上在跑的后台命令一起停掉再断开（只有管理身份能用，要指明机器） */
export function closeSession(connection, { jobs = false } = {}) {
  return apiFetch('/v1/session/close', {
    method: 'POST',
    body: connection ? { connection, ...(jobs ? { jobs: true } : {}) } : {},
  });
}

// 命令面板
export function execCommand(payload) {
  return apiFetch('/v1/exec', {
    method: 'POST',
    body: payload,
  });
}

// 交互式终端
export function createShellTicket(connection) {
  return apiFetch('/v1/admin/shell/ticket', {
    method: 'POST',
    body: { connection },
  });
}

// 主机公钥
export function listKnownHosts() {
  return apiFetch('/v1/admin/known-hosts');
}

export function probeHost(connection) {
  return apiFetch('/v1/admin/probe', {
    method: 'POST',
    body: { connection },
  });
}

export function trustHost({ connection, fingerprint, keyType }) {
  const body = { connection, fingerprint };
  if (keyType) body.keyType = keyType;
  return apiFetch('/v1/trust-host', {
    method: 'POST',
    body,
  });
}

export function deleteKnownHost({ host, port, keyType }) {
  const body = { host, port };
  if (keyType) body.keyType = keyType;
  return apiFetch('/v1/admin/known-hosts/delete', {
    method: 'POST',
    body,
  });
}

// 主机 CA
export function listHostCas() {
  return apiFetch('/v1/admin/host-cas');
}

/** payload：{ name, publicKey, hosts? }（hosts 不给时用 @cert-authority 行里的） */
export function addHostCa(payload) {
  return apiFetch('/v1/admin/host-cas', { method: 'POST', body: payload });
}

export function deleteHostCa(id) {
  return apiFetch(`/v1/admin/host-cas/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

// 密钥库
export function listKeys() {
  return apiFetch('/v1/admin/keys');
}

export function createKey(payload) {
  return apiFetch('/v1/admin/keys', {
    method: 'POST',
    body: payload,
  });
}

export function deleteKey(id) {
  return apiFetch(`/v1/admin/keys/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export function installKey(id, { connection, switchAuth = true }) {
  return apiFetch(`/v1/admin/keys/${encodeURIComponent(id)}/install`, {
    method: 'POST',
    body: { connection, switchAuth },
  });
}

// API Token
export function listTokens() {
  return apiFetch('/v1/admin/tokens');
}

/**
 * payload：{ name, connections, commandWhitelist, commandBlacklist, expiresAt, maxUses }，除 name 外都可省略（不限）。
 * expiresAt 是毫秒时间戳（null 永不过期），maxUses 是次数上限（null 不限）
 */
export function createToken(payload) {
  return apiFetch('/v1/admin/tokens', {
    method: 'POST',
    body: payload,
  });
}

/** 修改令牌的机器范围、命令名单、有效期和次数上限，只传要改的字段。connections 为 null 表示全部机器 */
export function updateToken(id, patch) {
  return apiFetch(`/v1/admin/tokens/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: patch,
  });
}

export function revokeToken(id) {
  return apiFetch(`/v1/admin/tokens/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

/** 删掉已吊销的令牌（没吊销的网关返回 409） */
export function deleteToken(id) {
  return apiFetch(`/v1/admin/tokens/${encodeURIComponent(id)}/purge`, {
    method: 'POST',
  });
}

// OAuth 授权（授权页和令牌页用）
/**
 * 授权页打开时核对一次授权请求。request 是地址里带来的参数：
 * { responseType, clientId, redirectUri, codeChallenge, codeChallengeMethod, state, resource, scope }。
 * 合规时返回 { client: { id, host, name }, redirect: { uri, host }, resource, suggestedName, takenNames }，不合规报 400
 */
export function checkOAuthRequest(request) {
  return apiFetch('/v1/admin/oauth/authorize/check', { method: 'POST', body: { request } });
}

/**
 * 批准：grant 是 { name, connections, commandWhitelist, commandBlacklist, expiresAt }（connections、expiresAt 必传，不限传 null；黑白名单可省略）。
 * 返回 { id, name, redirectTo, codeExpiresAt }，页面跳到 redirectTo 把授权码交还给客户端
 */
export function approveOAuthRequest(request, grant) {
  return apiFetch('/v1/admin/oauth/authorize', { method: 'POST', body: { request, grant } });
}

/** 拒绝：返回 { redirectTo }，带 access_denied 跳回客户端 */
export function denyOAuthRequest(request) {
  return apiFetch('/v1/admin/oauth/authorize/deny', { method: 'POST', body: { request } });
}

export function listOAuthGrants() {
  return apiFetch('/v1/admin/oauth/grants');
}

export function revokeOAuthGrant(id) {
  return apiFetch(`/v1/admin/oauth/grants/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

/** 删掉已吊销的授权（没吊销的网关返回 409） */
export function deleteOAuthGrant(id) {
  return apiFetch(`/v1/admin/oauth/grants/${encodeURIComponent(id)}/purge`, { method: 'POST' });
}

// 审计日志
export function listAudit({ limit = 100, connection, parent, after, lang: reqLang } = {}) {
  const qs = new URLSearchParams();
  qs.set('limit', String(limit));
  if (connection) qs.set('connection', connection);
  if (parent) qs.set('parent', String(parent));
  if (after) qs.set('after', String(after));
  return apiFetch(`/v1/admin/audit?${qs.toString()}`, reqLang ? { lang: reqLang } : {});
}

/** 筛选条件（audit-export.js 的 filtersToApi 算出来的）写进查询串，空值不写 */
function setAuditFilters(qs, filters = {}) {
  for (const k of ['connection', 'q', 'actor', 'action', 'from', 'to', 'outcome']) {
    const v = filters[k];
    if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
  }
}

/**
 * 审计翻页：只取 before 之前的记录（before 是某一页第一条的 id + 1），再跳过 offset 条。
 * count 为真时顺带数一下从这一页往后有多少条：网关最多数 1000 条，没数完 more 为真。
 * 数完时 outcomes 是数到的这些记录按结果的分类 { success, failure, denied, running }，没数完是 null。
 * filters：{ connection, q, actor, action, from, to, outcome }
 */
export async function listAuditPage({ limit, offset = 0, before, filters, count = false, lang: reqLang } = {}) {
  const qs = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (count) qs.set('count', '1');
  if (before) qs.set('before', String(before));
  setAuditFilters(qs, filters);
  const { data, headers } = await apiFetch(`/v1/admin/audit?${qs.toString()}`, {
    withHeaders: true,
    ...(reqLang ? { lang: reqLang } : {}),
  });
  const rows = Array.isArray(data) ? data : [];
  if (!count) return { rows };
  const total = Number(headers.get('X-Total-Count'));
  return {
    rows,
    total: Number.isFinite(total) ? total : offset + rows.length,
    more: headers.get('X-Total-More') === '1',
    outcomes: parseOutcomes(headers.get('X-Total-Outcomes')),
  };
}

/** X-Total-Outcomes：success=1,failure=2,denied=0,running=0。缺项或格式不对时返回 null */
function parseOutcomes(value) {
  if (!value) return null;
  const out = {};
  for (const part of value.split(',')) {
    const [k, v] = part.split('=');
    const n = Number(v);
    if (!k || !Number.isInteger(n) || n < 0) return null;
    out[k.trim()] = n;
  }
  return ['success', 'failure', 'denied', 'running'].every((k) => k in out) ? out : null;
}

/** 导出前先登记一条审计（写不进去网关会拒绝），返回 { id, before }：before 是快照游标 */
export function startAuditExport({ format, filters }) {
  const body = { format };
  for (const [k, v] of Object.entries(filters || {})) if (v !== undefined && v !== null && v !== '') body[k] = v;
  return apiFetch('/v1/admin/audit/export', { method: 'POST', body });
}

/** 导出结束、截断、取消或失败后补上行数。status：done | truncated | cancelled | failed */
export function finishAuditExport({ id, rows, status }) {
  return apiFetch('/v1/admin/audit/export/finish', { method: 'POST', body: { id, rows, status } });
}

/**
 * 取一条 exec 记录留存的输出（设置页开了「命令输出留存」才有）。只有管理身份能取，不记审计。
 * 返回 { exitCode, signal, timedOut, abnormal, captureTruncated, truncated, stdout, stderr }，
 * 两路输出各是 { text, tail, bytes, omitted }：超过保存上限时 text 是开头、tail 是结尾，中间省略 omitted 字节
 */
export function getExecOutput(id) {
  return apiFetch(`/v1/admin/audit/exec-output?id=${encodeURIComponent(id)}`);
}

/** 任务里一步留存的输出（run 是任务记录的 id，id 是那一步），返回的内容同 getExecOutput。只有管理身份能取，不记审计 */
export function getRunStepOutput({ run, id }) {
  const qs = new URLSearchParams({ run: String(run), id: String(id) });
  return apiFetch(`/v1/admin/audit/run-output?${qs.toString()}`);
}

/**
 * 打开一段终端录像（shell 记录的 id）：网关先记一条查看审计，返回
 * { id, connection, ts, status, chunks, bytes, ticket, ticketExpiresAt }。
 * ticket 是取块用的短期票据，快过期时再调一次换新的（会再记一条审计）
 */
export function getRecording(id) {
  return apiFetch(`/v1/admin/audit/recording?id=${encodeURIComponent(id)}`);
}

/** 取录像的第 seq 块：返回 gzip 压缩的字节（ArrayBuffer），解压后是 NDJSON。signal 用来在关掉播放器时中止 */
export function getRecordingChunk({ id, seq, ticket, signal }) {
  const qs = new URLSearchParams({ id: String(id), seq: String(seq), ticket });
  return apiFetchBytes(`/v1/admin/audit/recording/chunk?${qs.toString()}`, { signal });
}

/** 同 apiFetch，但成功时返回原样的字节（ArrayBuffer），不当 JSON 解析；报错照常是 ApiError */
async function apiFetchBytes(path, { signal } = {}) {
  const authToken = getToken();
  const headers = { 'X-CFSSH-Web': '1', 'X-CFSSH-Lang': lang };
  if (authToken) headers.Authorization = `Bearer ${authToken}`;
  let res;
  try {
    res = await fetch(path, { method: 'GET', headers, signal });
  } catch (err) {
    // 主动中止的原样抛出，调用方据此不报错
    if (err && err.name === 'AbortError') throw err;
    throw new ApiError(t('网络请求失败，请检查与网关的连接'), 0);
  }
  if (!res.ok) {
    let data = null;
    try {
      data = JSON.parse(await res.text());
    } catch {
      data = null;
    }
    const msg =
      (data && typeof data.error === 'string' && data.error) ||
      (res.status === 401 ? t('token 无效或已吊销') : t('请求失败（HTTP {status}）', { status: res.status }));
    const err = new ApiError(msg, res.status, data);
    notifyUnauthorized(err, false);
    throw err;
  }
  return res.arrayBuffer();
}

// 设置
export function getSettings() {
  return apiFetch('/v1/admin/settings');
}

export function updateSettings(patch) {
  return apiFetch('/v1/admin/settings', { method: 'PATCH', body: patch });
}

/** 删除全部留存的命令输出和终端录像，返回 { deleted, more, recordingsDeleted, recordingsMore, settings } */
export function purgeExecOutputs() {
  return apiFetch('/v1/admin/exec-output/purge', { method: 'POST' });
}

// VPC 网络绑定（设置页）
/**
 * 返回 { editable, blocked, bindings, saved, drift, snippet, readError, lastApplied }。
 * blocked 是不能改的原因（no-access / not-admin / no-api-token / read-failed），能改时是 null；
 * bindings 每项 { name, target, machines, live }，target 读不到时是 null
 */
export function getVpc() {
  return apiFetch('/v1/admin/vpc');
}

/**
 * 整体替换 VPC 网络绑定：bindings 是完整的 [{ name, target }]；base 是上次 getVpc 看到的 bindings（只取 name、target），
 * 网关拿它判断这期间有没有被改过（改过时 409，data.stale 为真；结果不确定时 504，data.unknown 为真）。
 * 网关会部署一个新版本，返回和 getVpc 一样的结构
 */
export function putVpc(bindings, base) {
  return apiFetch('/v1/admin/vpc', { method: 'PUT', body: { bindings, base } });
}

// 审计归档
export function listAuditArchives({ cursor, limit = 50 } = {}) {
  const qs = new URLSearchParams();
  if (limit) qs.set('limit', String(limit));
  if (cursor) qs.set('cursor', cursor);
  const q = qs.toString();
  return apiFetch(q ? `/v1/admin/audit/archives?${q}` : '/v1/admin/audit/archives');
}

/** 下载审计归档文件（.jsonl.gz）：同源携带管理 token 或 Access 身份，返回 Blob 与文件名 */
export async function downloadAuditArchive(key) {
  const authToken = getToken();
  const headers = { 'X-CFSSH-Web': '1', 'X-CFSSH-Lang': lang };
  if (authToken) headers.Authorization = `Bearer ${authToken}`;
  const qs = new URLSearchParams({ key });
  let res;
  try {
    res = await fetch(`/v1/admin/audit/archives/download?${qs.toString()}`, { method: 'GET', headers });
  } catch {
    throw new ApiError(t('网络请求失败，请检查与网关的连接'), 0);
  }
  if (!res.ok) {
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    const msg =
      (data && typeof data.error === 'string' && data.error) ||
      (res.status === 401 ? t('token 无效或已吊销') : t('请求失败（HTTP {status}）', { status: res.status }));
    const err = new ApiError(msg, res.status, data);
    notifyUnauthorized(err, false);
    throw err;
  }
  const cd = res.headers.get('content-disposition') || '';
  const m = /filename="([^"]+)"/.exec(cd);
  const filename = m ? m[1] : key.replace(/\//g, '-');
  return { blob: await res.blob(), filename };
}

// 总览
export function getOverview(range = '7d') {
  const qs = new URLSearchParams({ range });
  return apiFetch(`/v1/admin/overview?${qs.toString()}`);
}
