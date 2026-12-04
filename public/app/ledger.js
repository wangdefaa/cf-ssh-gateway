// 审计账簿：按天分组的时间线。终端会话下面挂着这次输入的命令（已在网关打码），录了像的还有回放入口。

import { actorLabel } from './actor.js';
import { listAudit } from './api.js';
import { formatBytes, formatDuration, h, svgIcon } from './dom.js';
import { renderOutputLine } from './exec-output.js';
import { renderRecordingLine } from './replay.js';
import { lang, locale, t } from './i18n.js';
import { animateHeight } from './motion.js';

// 文字随界面语言变，按语言缓存
const byLang = (build) => {
  let cached = null;
  let cachedLang = null;
  return () => {
    if (cachedLang !== lang) {
      cached = build();
      cachedLang = lang;
    }
    return cached;
  };
};

/** 审计操作的显示名和图标，总览页也用 */
export const actionMeta = byLang(() => ({
  exec: [t('命令'), 'play'],
  shell: [t('终端'), 'terminal'],
  run: [t('任务'), 'audit'],
  upload: [t('上传'), 'upload'],
  'upload.prepare': [t('上传'), 'upload'],
  download: [t('下载'), 'download'],
  'read-file': [t('读文件'), 'download'],
  'write-file': [t('写文件'), 'upload'],
  mkdirp: [t('建目录'), 'upload'],
  walk: [t('列目录'), 'search'],
  'trust-host': [t('登记指纹'), 'fingerprint'],
  probe: [t('探测指纹'), 'shield'],
  test: [t('测试连接'), 'plug'],
  'conn.create': [t('新增机器'), 'server'],
  'conn.update': [t('修改机器'), 'edit'],
  'conn.delete': [t('删除机器'), 'trash'],
  'key.create': [t('新增密钥'), 'key'],
  'key.delete': [t('删除密钥'), 'trash'],
  'key.install': [t('安装公钥'), 'key'],
  'token.create': [t('签发令牌'), 'token'],
  'token.update': [t('修改令牌'), 'token'],
  'token.revoke': [t('吊销令牌'), 'token'],
  'token.delete': [t('删除令牌'), 'trash'],
  'oauth.authorize': [t('批准 OAuth 授权'), 'token'],
  'oauth.deny': [t('拒绝 OAuth 授权'), 'close'],
  'oauth.connect': [t('OAuth 连接'), 'plug'],
  'oauth.revoke': [t('吊销 OAuth 授权'), 'token'],
  'oauth.delete': [t('删除 OAuth 授权'), 'trash'],
  'known-hosts.delete': [t('删除指纹'), 'trash'],
  'host-ca.add': [t('登记主机 CA'), 'shield'],
  'host-ca.delete': [t('删除主机 CA'), 'trash'],
  'session.close': [t('断开连接'), 'close'],
  'settings.update': [t('修改设置'), 'settings'],
  'audit.export': [t('导出审计'), 'download'],
  'audit.prune': [t('清理审计'), 'trash'],
  'audit.archive.download': [t('下载归档'), 'download'],
  // 旧版本每看一次输出记一条，现在不记了；留着给以前的记录用
  'exec.output.view': [t('查看输出'), 'eye'],
  'exec.output.prune': [t('清理输出'), 'trash'],
  'exec.output.purge': [t('删除全部输出'), 'trash'],
  'recording.view': [t('查看录像'), 'play'],
  'recording.prune': [t('清理录像'), 'trash'],
  'vpc.update': [t('修改 VPC 网络'), 'settings'],
}));

/** 任务里一步的名字：命令不写名字，直接列命令；上传分准备和完成两条 */
export function stepLabel(action) {
  if (action === 'exec') return null;
  if (action === 'upload.prepare') return t('准备上传');
  if (action === 'upload') return t('上传完成');
  return (actionMeta()[action] || [action])[0];
}

export const shellReasons = byLang(() => ({
  'closed by admin': t('配置变更，已断开'),
  'client heartbeat timeout': t('心跳超时'),
  'max duration': t('超过最长时长'),
  'websocket error': t('连接出错'),
}));

const pad = (n) => String(n).padStart(2, '0');
export const clock = (ts) => {
  const d = new Date(ts);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
};

export function dayLabel(ts) {
  const d = new Date(ts);
  const today = new Date();
  const start = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
  const diff = Math.round((start(today) - start(d)) / 86400000);
  const md = d.toLocaleDateString(locale, { month: 'short', day: 'numeric' });
  if (diff === 0) return t('今天 · {date}', { date: md });
  if (diff === 1) return t('昨天 · {date}', { date: md });
  if (d.getFullYear() === today.getFullYear()) return md;
  return d.toLocaleDateString(locale, { year: 'numeric', month: 'short', day: 'numeric' });
}

/** 把打码留下的 *** 标成灰底 */
export function withMasks(text) {
  const parts = String(text).split('***');
  const out = [];
  parts.forEach((p, i) => {
    if (i > 0) out.push(h('span', { class: 'mask' }, '***'));
    if (p) out.push(p);
  });
  return out;
}

/** 认不出的结果超过这么多字符就不放右侧一栏 */
const OUTCOME_INLINE_MAX = 24;

/**
 * 任务的统计：审计列表带着实时数的（row.run），没有就从结束时写下的结果（steps=N failed=N denied=N nonzero=N）里读。
 * 早先的结果没有 nonzero（那时非零退出算在 failed 里）
 */
export function runStats(row) {
  if (row && row.run) return row.run;
  const m = String((row && row.outcome) || '').match(/^steps=(\d+) failed=(\d+) denied=(\d+)(?: nonzero=(\d+))?/);
  return m
    ? { steps: Number(m[1]), failed: Number(m[2]), denied: Number(m[3]), nonzero: Number(m[4] || 0) }
    : { steps: 0, failed: 0, denied: 0, nonzero: 0 };
}

/**
 * 这条 run 记录是不是一个开起来过的任务。开任务时就被拒绝的（范围外、次数用完、机器不存在）
 * 也记成 action=run，结果是 error …，它没有步骤，要按普通的失败来画
 */
export function runOpened(row) {
  const o = String((row && row.outcome) || '');
  return o === 'started' || /^steps=\d+ /.test(o);
}

/** 任务的结果：几步，失败、被拒绝、非零退出几步（非零退出不算失败，不影响颜色）；还在进行的前面写「进行中」 */
export function runSummary(stats, running) {
  const parts = [t('{n} 步', { n: stats.steps })];
  if (stats.failed) parts.push(t('失败 {n}', { n: stats.failed }));
  if (stats.denied) parts.push(t('被拒绝 {n}', { n: stats.denied }));
  if (stats.nonzero) parts.push(t('非零退出 {n}', { n: stats.nonzero }));
  if (running) return { text: [t('进行中'), ...parts].join(' · '), tone: 'warn' };
  return { text: parts.join(' · '), tone: stats.failed ? 'err' : stats.denied ? 'warn' : 'ok' };
}

/** 结果一栏：文字、语气（ok / err / warn / 空），单独一行的错误说明（error）和补充说明（note） */
export function describeOutcome(row) {
  const o = String(row.outcome || '');
  const dur = row.duration_ms !== null && row.duration_ms !== undefined ? formatDuration(row.duration_ms) : '';
  const join = (...xs) => xs.filter(Boolean).join(' · ');
  if (row.action === 'run' && runOpened(row)) return runSummary(runStats(row), o === 'started');
  if (o === 'started') return { text: t('进行中'), tone: 'warn' };
  let m = o.match(/^error (\d{3}): ([\s\S]*)$/);
  if (m) {
    if (m[1] === '403') return { text: join(t('被拒绝'), dur), tone: 'warn', error: m[2] };
    return { text: join(t('失败'), dur), tone: 'err', error: `${m[1]} ${m[2]}` };
  }
  m = o.match(/^error:? ([\s\S]*)$/);
  if (m) return { text: join(t('失败'), dur), tone: 'err', error: m[1] };
  if (row.action === 'shell') {
    const reason = o.split(' in=')[0];
    const failed = /cmd-audit-failed/.test(o);
    const exit = reason.match(/^exit=(\S+)$/);
    let label = shellReasons()[reason] || '';
    if (exit && exit[1] !== '0') label = `exit ${exit[1]}`;
    return { text: join(label, dur), tone: failed ? 'err' : '', error: failed ? t('命令审计写入失败') : null };
  }
  // 命令跑完了：退出码不是 0 也不算失败，和终端一样是中性的 exit N
  m = o.match(/^exit=(\S+)/);
  if (m) return { text: join(`exit ${m[1]}`, dur), tone: m[1] === '0' ? 'ok' : '' };
  if (o === 'ok') return { text: join(t('完成'), dur), tone: 'ok' };
  // 命令超时、连接异常断开：没跑完，算失败
  if (o === 'timeout') return { text: join(t('已超时'), dur), tone: 'warn' };
  if (o === 'abnormal') return { text: join(t('异常关闭'), dur), tone: 'warn' };
  // 后台命令被停掉
  if (o === 'stopped') return { text: join(t('已停止'), dur), tone: 'warn' };
  // 下载：开始传的时候记下文件大小；读文件：读到多少字节；写文件：新建的还是覆盖了原文件
  m = o.match(/^(started|ok) size=(\d+)$/);
  if (m) return { text: join(m[1] === 'started' ? t('开始') : t('完成'), formatBytes(Number(m[2])), dur), tone: 'ok' };
  if (o === 'created') return { text: join(t('新建'), dur), tone: 'ok' };
  if (o === 'overwritten') return { text: join(t('覆盖'), dur), tone: 'ok' };
  if (o === 'missing') return { text: join(t('不存在'), dur), tone: 'warn' };
  if (o === 'added') return { text: join(t('已登记'), dur), tone: 'ok' };
  if (o === 'exists') return { text: join(t('已存在'), dur), tone: 'ok' };
  m = o.match(/^ok (\d+)ms$/);
  if (m) return { text: join(t('完成'), formatDuration(Number(m[1]))), tone: 'ok' };
  // 改 VPC 网络绑定：ok 后面跟新版本、改前的版本，没收到结果但重读确认了是 rechecked，结果没记进设置是 settings-not-saved
  m = o.match(/^ok(?: version=(\S+))?(?: from=(\S+))?( rechecked)?( settings-not-saved)?$/);
  if (m) {
    const [, to, from, rechecked, unsaved] = m;
    const notes = [];
    if (to && from) notes.push(t('版本 {from} → {to}', { from, to }));
    else if (to) notes.push(t('新版本 {to}', { to }));
    if (rechecked) notes.push(t('修改请求没收到结果，重读确认已生效'));
    return {
      text: join(t('完成'), dur),
      tone: unsaved ? 'warn' : 'ok',
      note: notes.join(' · ') || null,
      error: unsaved ? t('绑定已经改好，但结果没记进设置') : null,
    };
  }
  m = o.match(/^(\S+) (match|none|mismatch)$/);
  if (m) {
    const [label, tone] = { match: [t('一致'), 'ok'], none: [t('未登记'), 'warn'], mismatch: [t('不一致'), 'err'] }[m[2]];
    return { text: join(m[1], label, dur), tone };
  }
  m = o.match(/^installed=(added|exists) verified$/);
  if (m) return { text: join(m[1] === 'added' ? t('已写入') : t('原本就有'), t('已验证'), dur), tone: 'ok' };
  m = o.match(/^(deleted|closed|files)=(\d+)$/);
  if (m) {
    const n = Number(m[2]);
    const label = m[1] === 'deleted' ? t('删除 {n}', { n }) : m[1] === 'closed' ? t('断开 {n}', { n }) : t('文件 {n}', { n });
    return { text: join(label, dur), tone: '' };
  }
  // 导出审计：导完、截断（超过上限）、取消。中途失败走上面的 error 分支
  m = o.match(/^rows=(\d+)( truncated)?$/);
  if (m) {
    const n = Number(m[1]);
    return m[2]
      ? { text: join(t('导出 {n} 行（已截断）', { n }), dur), tone: 'warn' }
      : { text: join(t('导出 {n} 行', { n }), dur), tone: 'ok' };
  }
  if (/^cancelled rows=\d+$/.test(o)) return { text: join(t('已取消'), dur), tone: 'warn' };
  // 看任务的输出：能看的有几步
  m = o.match(/^steps=(\d+)$/);
  if (m) return { text: join(t('{n} 步', { n: Number(m[1]) }), dur), tone: 'ok' };
  // 准备上传：从头传，或者从某个位置接着传
  m = o.match(/^offset=(\d+)$/);
  if (m) {
    const n = Number(m[1]);
    return { text: join(n ? t('从第 {n} 字节续传', { n }) : t('开始'), dur), tone: 'ok' };
  }
  // 认不出的结果：短的照原样放右侧，长的单独占一行，不把右侧一栏撑宽
  if (o.length > OUTCOME_INLINE_MAX) return { text: dur, tone: '', note: o };
  return { text: join(o, dur), tone: '' };
}

// 命令一行放不下时末尾出现「展开」。所有行共用一个 ResizeObserver，宽度变了重新判断
const lineObserver =
  typeof ResizeObserver === 'function'
    ? new ResizeObserver((entries) => {
        for (const e of entries) {
          const text = e.target;
          const line = text.parentElement;
          if (!text.isConnected || !line) {
            lineObserver.unobserve(text);
            continue;
          }
          if (line.classList.contains('is-open')) continue;
          line.classList.toggle('is-overflow', text.scrollWidth > text.clientWidth + 1);
        }
      })
    : null;

/** 单行命令：默认一行省略，放不下时右侧给「展开 / 收起」 */
function foldLine(content, extraClass = '') {
  const text = h('span', { class: 'line-text' }, content);
  const toggle = h(
    'button',
    {
      type: 'button',
      class: 'line-toggle',
      onClick: () => {
        // 高度从一行过渡到全文，下面的记录不会一下跳开
        animateHeight(line, () => {
          const open = line.classList.toggle('is-open');
          toggle.textContent = open ? t('收起') : t('展开');
          if (!open) line.classList.toggle('is-overflow', text.scrollWidth > text.clientWidth + 1);
        });
      },
    },
    t('展开'),
  );
  const line = h('div', { class: ['line', extraClass] }, text, toggle);
  if (lineObserver) lineObserver.observe(text);
  return line;
}

export function renderKid(c) {
  if (c.outcome === 'hidden') {
    return h(
      'div',
      { class: 'kid' },
      h('span', { class: 'kid-time' }, clock(c.ts)),
      h('span', { class: 'kid-hidden', title: c.detail || '' }, svgIcon('lock', 14), t('不回显输入')),
    );
  }
  return h(
    'div',
    { class: 'kid' },
    h('span', { class: 'kid-time' }, clock(c.ts)),
    foldLine([
      withMasks(c.detail || ''),
      c.outcome === 'cmd-keys' ? [' ', h('span', { class: 'kid-note' }, t('（按键还原）'))] : null,
    ]),
  );
}

// 终端会话下默认只列前几条命令，其余点「更多」
export const KIDS_SHOWN = 5;
// 展开时一次取这么多条，取满了就接着取下一批
const KIDS_PAGE = 5000;

/** 一次终端会话的全部命令（id 正序）：每批从上一批最后一条的 id 往后取，取到不满一批为止 */
export async function listAllKids(parent) {
  const out = [];
  let after;
  for (;;) {
    const chunk = await listAudit({ parent, after, limit: KIDS_PAGE });
    const rows = Array.isArray(chunk) ? chunk : [];
    out.push(...rows);
    if (rows.length < KIDS_PAGE) return out;
    after = rows[rows.length - 1].id;
  }
}

function renderKids(row) {
  const embedded = Array.isArray(row.commands) ? row.commands : [];
  const total = Math.max(row.command_count || 0, embedded.length);
  if (!total) return null;
  const list = h('div', { class: 'entry-kids' });
  let all = total > embedded.length ? null : embedded; // 列表只带了最近一部分时，展开要整份取
  let open = false;

  const more = h('button', { type: 'button', class: 'entry-more' });
  const paint = () => {
    const cmds = open ? all : (all || embedded).slice(0, KIDS_SHOWN);
    list.replaceChildren(...cmds.map(renderKid));
    more.hidden = total <= KIDS_SHOWN;
    more.textContent = open ? t('收起') : t('更多 {n} 条', { n: total - KIDS_SHOWN });
  };
  more.addEventListener('click', async () => {
    if (open) {
      open = false;
      animateHeight(list, paint);
      return;
    }
    if (!all) {
      more.disabled = true;
      more.textContent = t('加载中');
      try {
        all = await listAllKids(row.id);
      } catch (err) {
        more.textContent = err?.message || t('加载失败');
        return;
      } finally {
        more.disabled = false;
      }
    }
    open = true;
    animateHeight(list, paint);
  });
  paint();
  return [list, more];
}

function renderDetail(row) {
  if (!row.detail || row.action === 'shell') return null;
  return foldLine(withMasks(String(row.detail)), 'entry-detail');
}

export function renderEntry(row, { showConnection = true } = {}) {
  const [label, icon] = actionMeta()[row.action] || [row.action, 'info'];
  const res = describeOutcome(row);
  return h(
    'div',
    // data-row-key：loadInto 刷新时靠它认出新增、变了的记录，让底色亮一下
    { class: 'entry', dataset: { rowKey: row.id } },
    h('span', { class: 'entry-time' }, clock(row.ts)),
    h(
      'div',
      { class: 'entry-what' },
      h('span', { class: 'entry-act' }, svgIcon(icon, 14), label),
      showConnection && row.connection
        ? h('a', { class: 'mono', href: `#/machines/${encodeURIComponent(row.connection)}` }, row.connection)
        : null,
      row.actor ? h('span', { class: 'entry-who' }, actorLabel(row.actor)) : null,
    ),
    h('span', { class: ['entry-res', res.tone ? `is-${res.tone}` : ''] }, res.text),
    renderDetail(row),
    res.note ? foldLine(res.note, 'entry-note') : null,
    // 报错长的（带指纹、Cloudflare 原文）也只占一行，放不下时右侧「展开」
    res.error ? foldLine(res.error, 'entry-err') : null,
    renderOutputLine(row, () => withMasks(String(row.detail || ''))),
    renderRecordingLine(row),
    row.action === 'shell' ? renderKids(row) : null,
  );
}

/** 整本账：按天插入日期行 */
export function renderLedger(rows, opts = {}) {
  const box = h('div', { class: 'ledger' });
  let lastDay = '';
  for (const r of rows) {
    const day = dayLabel(r.ts);
    if (day !== lastDay) {
      box.appendChild(h('div', { class: 'ledger-day' }, day));
      lastDay = day;
    }
    box.appendChild(renderEntry(r, opts));
  }
  return box;
}
