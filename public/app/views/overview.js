// 总览页：全局指标卡、活动柱状图、Top 排行（机器 / 身份 / 操作）、最近失败与审计保留状态

import { actorLabel } from '../actor.js';
import { getOverview } from '../api.js';
import { msToLocal } from '../audit-export.js';
import { clear, formatTime, h, iconButton, loadInto, renderEmpty, svgEl, svgIcon } from '../dom.js';
import { lang, locale, t } from '../i18n.js';
import { actionMeta as ledgerActionMeta } from '../ledger.js';

const RANGES = ['24h', '7d', '30d'];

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

// 操作名和图标沿用审计页；排行里 upload.prepare 和 upload 分开计数，单独起名免得看着像重复
const actionMeta = byLang(() => ({ ...ledgerActionMeta(), 'upload.prepare': [t('准备上传'), 'upload'] }));

const numFormatter = byLang(() => new Intl.NumberFormat(locale));
const pctFormatter = byLang(() => new Intl.NumberFormat(locale, { style: 'percent', maximumFractionDigits: 1 }));

const fmtNum = (n) => numFormatter().format(Number(n) || 0);
const fmtPct = (ratio) => pctFormatter().format(ratio);
const pad2 = (n) => String(n).padStart(2, '0');

function normalizeRange(raw) {
  return RANGES.includes(raw) ? raw : '7d';
}

function rangeOptions() {
  return [
    ['24h', t('24 小时')],
    ['7d', t('7 天')],
    ['30d', t('30 天')],
  ];
}

/**
 * 跳到审计页并带上筛选条件。since 是总览窗口的起点：总览按 UTC 整点、整天分格，
 * 审计页的「最近 7 天」是从现在往前滚动算的，两边数不一样，所以换成从这一刻起的自定义范围
 */
function auditHref({ since, ...params }) {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') qs.set(k, String(v));
  }
  if (since !== undefined) {
    qs.set('range', 'custom');
    qs.set('from', msToLocal(since));
  }
  const s = qs.toString();
  return s ? `#/audit?${s}` : '#/audit';
}

/** 横轴刻度短文字：24h 显示本地小时，7d/30d 按 UTC 日期（与服务端分桶对齐） */
function tickLabel(ts, range) {
  const d = new Date(ts);
  if (range === '24h') return `${pad2(d.getHours())}:00`;
  return `${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`;
}

/** 柱子提示和无障碍表格用的完整时间 */
function bucketLabel(ts, range) {
  const d = new Date(ts);
  if (range === '24h') {
    return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:00`;
  }
  return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())} UTC`;
}

/** 横轴刻度位置：major 在 375px 窄屏也保留，minor 仅宽屏显示 */
function pickTicks(range, count) {
  if (count <= 0) return [];
  if (range === '24h' && count === 24) {
    const major = new Set([0, 8, 16, 23]);
    return [0, 4, 8, 12, 16, 20, 23].map((i) => ({ i, major: major.has(i) }));
  }
  if (range === '7d' && count === 7) {
    const major = new Set([0, 2, 4, 6]);
    return [0, 1, 2, 3, 4, 5, 6].map((i) => ({ i, major: major.has(i) }));
  }
  if (range === '30d' && count === 30) {
    const major = new Set([0, 10, 20, 29]);
    return [0, 5, 10, 15, 20, 25, 29].map((i) => ({ i, major: major.has(i) }));
  }
  const last = count - 1;
  const mid = Math.floor(last / 2);
  return [...new Set([0, mid, last])].map((i) => ({ i, major: true }));
}

function chartSummaryText(range, totalOps, failCount) {
  const params = { total: fmtNum(totalOps), fail: fmtNum(failCount) };
  if (range === '24h') return t('最近 24 小时内共 {total} 次操作，{fail} 次失败', params);
  if (range === '30d') return t('最近 30 天内共 {total} 次操作，{fail} 次失败', params);
  return t('最近 7 天内共 {total} 次操作，{fail} 次失败', params);
}

function tokenSubtext(tokens) {
  const exp = Number(tokens.expiringSoon) || 0;
  const near = Number(tokens.nearLimit) || 0;
  const expired = Number(tokens.expired) || 0;
  const exhausted = Number(tokens.exhausted) || 0;
  if (exp > 0 && near > 0) {
    return { text: t('{a} 个即将到期，{b} 个快用完', { a: fmtNum(exp), b: fmtNum(near) }), warn: true };
  }
  if (exp > 0) return { text: t('{n} 个即将到期', { n: exp }), warn: true };
  if (near > 0) return { text: t('{n} 个快用完', { n: near }), warn: true };
  if (expired > 0 && exhausted > 0) {
    return { text: t('{a} 个已过期，{b} 个已用完', { a: fmtNum(expired), b: fmtNum(exhausted) }), warn: false };
  }
  if (expired > 0) return { text: t('{n} 个已过期', { n: expired }), warn: false };
  if (exhausted > 0) return { text: t('{n} 个已用完', { n: exhausted }), warn: false };
  return { text: t('无即将到期或快用完'), warn: false };
}

function renderKpis(data, range) {
  const totals = data.totals || { ok: 0, fail: 0, running: 0 };
  const totalOps = (Number(totals.ok) || 0) + (Number(totals.fail) || 0) + (Number(totals.running) || 0);
  const failCount = Number(totals.fail) || 0;
  const okCount = Number(totals.ok) || 0;
  const runCount = Number(totals.running) || 0;
  const tokSub = tokenSubtext(data.tokens || {});

  const opsSub =
    runCount > 0
      ? t('成功 {ok}，进行中 {running}', { ok: fmtNum(okCount), running: fmtNum(runCount) })
      : t('成功 {ok}', { ok: fmtNum(okCount) });
  const failSub = failCount > 0 && totalOps > 0 ? t('占比 {pct}', { pct: fmtPct(failCount / totalOps) }) : t('无失败记录');

  const card = ({ key, href, label, value, sub, valueTone = '', subWarn = false }) =>
    h(
      'a',
      { href, class: 'ov-kpi', dataset: { rowKey: key } },
      h('span', { class: 'ov-kpi-label' }, label),
      h('span', { class: ['ov-kpi-value', valueTone ? `is-${valueTone}` : ''] }, value),
      h('span', { class: ['ov-kpi-sub', subWarn ? 'is-warn' : ''] }, sub),
    );

  return h(
    'div',
    { class: 'ov-kpi-grid' },
    card({
      key: 'kpi-machines',
      href: '#/machines',
      label: t('机器'),
      value: fmtNum(data.machines?.total ?? 0),
      sub: t('已配置的连接'),
    }),
    card({
      key: 'kpi-tokens',
      href: '#/tokens',
      label: t('有效令牌'),
      value: fmtNum(data.tokens?.active ?? 0),
      sub: tokSub.text,
      subWarn: tokSub.warn,
    }),
    card({
      key: 'kpi-ops',
      href: auditHref({ since: data.from }),
      label: t('操作次数'),
      value: fmtNum(totalOps),
      sub: opsSub,
    }),
    card({
      key: 'kpi-fail',
      href: auditHref({ outcome: 'failure', since: data.from }),
      label: t('失败次数'),
      value: fmtNum(failCount),
      sub: failSub,
      valueTone: failCount > 0 ? 'err' : '',
    }),
  );
}

function renderChart(data, range) {
  const buckets = Array.isArray(data.activity) ? data.activity : [];
  const totals = data.totals || { ok: 0, fail: 0, running: 0 };
  const totalOps = (Number(totals.ok) || 0) + (Number(totals.fail) || 0) + (Number(totals.running) || 0);
  const hasRunning = (Number(totals.running) || 0) > 0;
  const maxTotal = buckets.reduce((m, b) => Math.max(m, (b.ok || 0) + (b.fail || 0) + (b.running || 0)), 0);
  const summary = chartSummaryText(range, totalOps, totals.fail || 0);

  const count = Math.max(buckets.length, 1);
  const slotW = 100;
  const barW = count <= 10 ? 52 : 66;
  const padX = (slotW - barW) / 2;
  const W = count * slotW;
  const H = 140;
  const topY = 4;
  const usable = H - topY;

  const grid = svgEl(
    'g',
    { class: 'ov-chart-grid', 'aria-hidden': 'true' },
    svgEl('line', { x1: 0, y1: topY, x2: W, y2: topY, class: 'ov-grid-line', 'vector-effect': 'non-scaling-stroke' }),
    svgEl('line', {
      x1: 0,
      y1: topY + usable / 2,
      x2: W,
      y2: topY + usable / 2,
      class: 'ov-grid-line ov-grid-mid',
      'vector-effect': 'non-scaling-stroke',
    }),
    svgEl('line', { x1: 0, y1: H, x2: W, y2: H, class: 'ov-grid-base', 'vector-effect': 'non-scaling-stroke' }),
  );

  const cols = buckets.map((b, i) => {
    const ok = Number(b.ok) || 0;
    const fail = Number(b.fail) || 0;
    const running = Number(b.running) || 0;
    const xSlot = i * slotW;
    const xBar = xSlot + padX;
    const timeText = bucketLabel(b.t, range);
    const tipText =
      running > 0
        ? t('{time}：成功 {ok} 次，失败 {fail} 次，进行中 {running} 次', {
            time: timeText,
            ok: fmtNum(ok),
            fail: fmtNum(fail),
            running: fmtNum(running),
          })
        : t('{time}：成功 {ok} 次，失败 {fail} 次', {
            time: timeText,
            ok: fmtNum(ok),
            fail: fmtNum(fail),
          });

    const shapes = [svgEl('title', null, tipText), svgEl('rect', { x: xSlot, y: 0, width: slotW, height: H, class: 'ov-bar-hit' })];
    if (maxTotal > 0 && ok + fail + running > 0) {
      let hOk = ok > 0 ? Math.max(2, (ok / maxTotal) * usable) : 0;
      let hFail = fail > 0 ? Math.max(2, (fail / maxTotal) * usable) : 0;
      let hRun = running > 0 ? Math.max(2, (running / maxTotal) * usable) : 0;
      const sumH = hOk + hFail + hRun;
      if (sumH > usable) {
        const s = usable / sumH;
        hOk *= s;
        hFail *= s;
        hRun *= s;
      }
      let y = H;
      if (hOk > 0) {
        y -= hOk;
        shapes.push(svgEl('rect', { x: xBar, y: y.toFixed(2), width: barW, height: hOk.toFixed(2), class: 'ov-bar ov-bar-ok' }));
      }
      if (hFail > 0) {
        y -= hFail;
        shapes.push(svgEl('rect', { x: xBar, y: y.toFixed(2), width: barW, height: hFail.toFixed(2), class: 'ov-bar ov-bar-fail' }));
      }
      if (hRun > 0) {
        y -= hRun;
        shapes.push(svgEl('rect', { x: xBar, y: y.toFixed(2), width: barW, height: hRun.toFixed(2), class: 'ov-bar ov-bar-run' }));
      }
    }
    return svgEl('g', { class: 'ov-bar-col' }, shapes);
  });

  const svg = svgEl(
    'svg',
    {
      class: 'ov-chart-svg',
      viewBox: `0 0 ${W} ${H}`,
      preserveAspectRatio: 'none',
      role: 'img',
      'aria-label': summary,
    },
    grid,
    cols,
  );

  const yAxis = h(
    'div',
    { class: 'ov-y-axis', 'aria-hidden': 'true' },
    h('span', null, fmtNum(maxTotal)),
    maxTotal >= 2 ? h('span', null, fmtNum(Math.round(maxTotal / 2))) : h('span', null, ''),
    h('span', null, '0'),
  );

  const ticks = pickTicks(range, buckets.length);
  const xAxis = h(
    'div',
    { class: 'ov-x-axis', 'aria-hidden': 'true' },
    ticks.map(({ i, major }) => {
      const isFirst = i === 0;
      const isLast = i === buckets.length - 1;
      const style = isFirst ? { left: '0%' } : isLast ? { right: '0%' } : { left: `${((i + 0.5) / buckets.length) * 100}%` };
      return h(
        'span',
        {
          class: ['ov-x-tick', isFirst ? 'is-start' : isLast ? 'is-end' : 'is-mid', major ? '' : 'ov-tick-minor'],
          style,
        },
        tickLabel(buckets[i].t, range),
      );
    }),
  );

  const srTable = h(
    'table',
    { class: 'sr-only' },
    h('caption', null, summary),
    h(
      'thead',
      null,
      h(
        'tr',
        null,
        h('th', { scope: 'col' }, t('时间')),
        h('th', { scope: 'col' }, t('成功')),
        h('th', { scope: 'col' }, t('失败')),
        h('th', { scope: 'col' }, t('进行中')),
      ),
    ),
    h(
      'tbody',
      null,
      buckets.map((b) =>
        h(
          'tr',
          null,
          h('th', { scope: 'row' }, bucketLabel(b.t, range)),
          h('td', null, fmtNum(b.ok)),
          h('td', null, fmtNum(b.fail)),
          h('td', null, fmtNum(b.running)),
        ),
      ),
    ),
  );

  const legend = h(
    'div',
    { class: 'ov-legend', 'aria-hidden': 'true' },
    h('span', { class: 'ov-legend-item' }, h('span', { class: 'ov-swatch is-ok' }), t('成功')),
    h('span', { class: 'ov-legend-item' }, h('span', { class: 'ov-swatch is-fail' }), t('失败')),
    hasRunning ? h('span', { class: 'ov-legend-item' }, h('span', { class: 'ov-swatch is-run' }), t('进行中')) : null,
  );

  return h(
    'section',
    { class: 'card ov-chart-card' },
    h('div', { class: 'card-header' }, h('h2', { class: 'card-title' }, t('操作趋势')), legend),
    h(
      'div',
      { class: 'card-body' },
      h(
        'div',
        { class: 'ov-chart-wrap' },
        yAxis,
        h(
          'div',
          { class: 'ov-chart-plot' },
          h(
            'div',
            { class: 'ov-chart-stage' },
            svg,
            maxTotal === 0 ? h('div', { class: 'ov-chart-empty' }, t('这段时间没有操作记录')) : null,
          ),
          xAxis,
        ),
      ),
      srTable,
    ),
  );
}

function renderRankCard({ title, items, keyPrefix, hrefOf, labelOf, monoLabel = true }) {
  const maxCount = items.reduce((m, it) => Math.max(m, Number(it.count) || 0), 0);
  const body =
    items.length === 0
      ? h('div', { class: 'ov-empty-inline' }, t('暂无记录'))
      : h(
          'ul',
          { class: 'ov-rank-list' },
          items.map((it) => {
            const count = Number(it.count) || 0;
            const fail = Number(it.fail) || 0;
            const ratio = maxCount > 0 ? Math.max(4, Math.round((count / maxCount) * 100)) : 0;
            const rawKey = it.name ?? it.action ?? '';
            return h(
              'li',
              { class: 'ov-rank-item', dataset: { rowKey: `${keyPrefix}:${rawKey}` } },
              h(
                'a',
                { href: hrefOf(it), class: 'ov-rank-link' },
                h('span', { class: ['ov-rank-name', monoLabel ? 'mono' : ''] }, labelOf(it)),
                h(
                  'span',
                  { class: 'ov-rank-nums' },
                  fail > 0 ? h('span', { class: 'ov-rank-fail' }, t('{n} 失败', { n: fmtNum(fail) })) : null,
                  h('span', { class: 'ov-rank-count mono' }, fmtNum(count)),
                ),
                h('span', { class: 'ov-rank-bar', 'aria-hidden': 'true' }, h('span', { style: { width: `${ratio}%` } })),
              ),
            );
          }),
        );

  return h(
    'section',
    { class: 'card ov-rank-card' },
    h('div', { class: 'card-header' }, h('h2', { class: 'card-title' }, title)),
    h('div', { class: 'card-body card-body-flush' }, body),
  );
}

function renderRankings(data, range) {
  const meta = actionMeta();
  return h(
    'div',
    { class: 'ov-rank-grid' },
    renderRankCard({
      title: t('最常用机器'),
      items: Array.isArray(data.topMachines) ? data.topMachines : [],
      keyPrefix: 'm',
      hrefOf: (it) => auditHref({ connection: it.name, since: data.from }),
      labelOf: (it) => it.name,
      monoLabel: true,
    }),
    renderRankCard({
      title: t('最活跃身份'),
      items: Array.isArray(data.topActors) ? data.topActors : [],
      keyPrefix: 'a',
      hrefOf: (it) => auditHref({ actor: it.name, since: data.from }),
      labelOf: (it) => actorLabel(it.name),
      monoLabel: true,
    }),
    renderRankCard({
      title: t('最常见操作'),
      items: Array.isArray(data.topActions) ? data.topActions : [],
      keyPrefix: 'act',
      hrefOf: (it) => auditHref({ action: it.action, since: data.from }),
      labelOf: (it) => {
        const hit = meta[it.action];
        return hit ? [svgIcon(hit[1], 14), hit[0]] : [svgIcon('info', 14), it.action];
      },
      monoLabel: false,
    }),
  );
}

function renderRecentFailures(data, range) {
  const rows = Array.isArray(data.recentFailures) ? data.recentFailures : [];
  const meta = actionMeta();
  const failTotal = Number(data.totals?.fail) || 0;

  const body =
    rows.length === 0
      ? h('div', { class: 'ov-empty-inline' }, t('这段时间没有失败记录'))
      : h(
          'div',
          { class: 'ov-fail-list' },
          rows.map((r) => {
            const [label, icon] = meta[r.action] || [r.action, 'info'];
            // 任务里失败的步骤：审计页会列出所在的任务，open 让它一进来就展开
            const href = auditHref({
              actor: r.actor || undefined,
              action: r.action || undefined,
              connection: r.connection || undefined,
              outcome: 'failure',
              open: r.parent_id || undefined,
              since: data.from,
            });
            return h(
              'a',
              { href, class: 'ov-fail-row', dataset: { rowKey: `fail:${r.id}` } },
              h('span', { class: 'ov-fail-time mono' }, formatTime(r.ts)),
              h(
                'span',
                { class: 'ov-fail-meta' },
                h('span', { class: 'ov-fail-act' }, svgIcon(icon, 14), label),
                r.connection ? h('span', { class: 'ov-fail-conn mono' }, r.connection) : null,
                r.actor ? h('span', { class: 'ov-fail-actor' }, actorLabel(r.actor)) : null,
              ),
              h('span', { class: 'ov-fail-outcome', title: r.outcome || '' }, r.outcome || ''),
            );
          }),
        );

  return h(
    'section',
    { class: 'card ov-fail-card' },
    h(
      'div',
      { class: 'card-header' },
      h('h2', { class: 'card-title' }, t('最近失败')),
      failTotal > 0 ? h('a', { href: auditHref({ outcome: 'failure', since: data.from }), class: 'ov-more-link' }, t('查看全部')) : null,
    ),
    h('div', { class: 'card-body card-body-flush' }, body),
  );
}

function renderRetentionFooter(retention) {
  const days = retention ? retention.days : null;
  const lastPrune = retention ? retention.lastPrune : null;
  const daysText = days === null ? t('审计记录永久保留') : t('审计记录保留 {n} 天', { n: days });
  let pruneText = null;
  if (lastPrune && lastPrune.at) {
    pruneText = t('上次清理：{time}', { time: formatTime(lastPrune.at) });
  } else if (days !== null) {
    pruneText = t('上次清理：尚未运行');
  }
  return h(
    'footer',
    { class: 'ov-retention' },
    h('span', null, daysText),
    pruneText ? h('span', { class: 'ov-retention-sep', 'aria-hidden': 'true' }, '·') : null,
    pruneText ? h('span', null, pruneText) : null,
    h('a', { href: '#/settings', class: 'ov-retention-link' }, t('前往设置')),
  );
}

export function renderOverview(container, ctx) {
  clear(container);

  let range = normalizeRange(ctx.query.get('range'));
  const contentWrap = h('div', { class: 'ov-body' });

  const refreshBtn = iconButton('refresh', t('刷新'), () => reload({ mark: true }), { bordered: true });

  const rangeGroup = h(
    'div',
    { class: 'radio-group', role: 'radiogroup', 'aria-label': t('时间范围') },
    rangeOptions().map(([value, label]) =>
      h(
        'label',
        { class: 'radio-pill' },
        h('input', {
          type: 'radio',
          name: 'overviewRange',
          value,
          checked: range === value,
          onChange: () => {
            if (range === value) return;
            range = value;
            const nextHash = `#/overview?range=${value}`;
            if (location.hash !== nextHash) history.pushState(null, '', nextHash);
            reload({ mark: false, enter: true });
          },
        }),
        label,
      ),
    ),
  );

  container.appendChild(
    h(
      'div',
      { class: 'page-header' },
      h('div', { class: 'page-title-wrap' }, h('h1', { class: 'page-title' }, t('总览'))),
      h('div', { class: 'page-actions ov-actions' }, rangeGroup, refreshBtn),
    ),
  );
  container.appendChild(contentWrap);

  const reload = loadInto(contentWrap, {
    load: () => getOverview(range),
    render: (data) => {
      const totals = data.totals || { ok: 0, fail: 0, running: 0 };
      const totalOps = (Number(totals.ok) || 0) + (Number(totals.fail) || 0) + (Number(totals.running) || 0);
      if ((data.machines?.total ?? 0) === 0 && totalOps === 0) {
        return [
          h(
            'div',
            { class: 'card' },
            renderEmpty(
              t('还没有机器和记录'),
              null,
              h('a', { href: '#/machines/new', class: 'btn btn-primary' }, svgIcon('plus', 14), t('添加机器')),
              'server',
            ),
          ),
          renderRetentionFooter(data.retention),
        ];
      }
      return h(
        'div',
        { class: 'stack-lg' },
        renderKpis(data, range),
        renderChart(data, range),
        renderRankings(data, range),
        renderRecentFailures(data, range),
        renderRetentionFooter(data.retention),
      );
    },
    isCurrent: ctx.isCurrent,
    lock: refreshBtn,
    card: true,
  });

  reload({ mark: false });
}
