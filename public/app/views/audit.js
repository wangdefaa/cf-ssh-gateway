// 审计页：关键字搜索和筛选（写进地址栏 hash）、分页浏览的记录、按筛选条件导出 CSV / JSON Lines。
// 一条记录一行，点一行在原地展开详情（终端会话的命令、录像回放、留存的输出），见 audit-book.js

import { aliasOf } from '../aliases.js';
import { finishAuditExport, listAudit, listAuditPage, listConnections, listOAuthGrants, listTokens, startAuditExport } from '../api.js';
import {
  EXPORT_MAX_ROWS,
  Q_MAX,
  activeFilterCount,
  collectAuditRows,
  emptyFilters,
  exportFileName,
  filtersFromQuery,
  filtersToApi,
  filtersToQuery,
  hasFilters,
  msToLocal,
  rangeActive,
  toCsv,
  toJsonl,
} from '../audit-export.js';
import {
  alertSlot,
  busyAfter,
  clear,
  collapsible,
  formatTime,
  h,
  iconButton,
  loadInto,
  openModal,
  pageState,
  pager,
  renderEmpty,
  svgIcon,
} from '../dom.js';
import { bookEnv, renderBookRows } from '../audit-book.js';
import { lang, locale, t } from '../i18n.js';

const SEARCH_DELAY = 300;

/** 动作下拉框：值是网关的 action，以点结尾的是一类（前缀） */
function actionOptions() {
  return [
    ['', t('全部动作')],
    ['exec', t('命令')],
    ['exec.output.', t('命令输出清理')],
    ['recording.', t('查看和清理录像')],
    ['shell', t('终端')],
    ['run', t('任务')],
    ['upload.', t('上传')],
    ['download', t('下载')],
    ['read-file', t('读文件')],
    ['write-file', t('写文件')],
    ['mkdirp', t('建目录')],
    ['walk', t('列目录')],
    ['trust-host', t('登记指纹')],
    ['probe', t('探测指纹')],
    ['test', t('测试连接')],
    ['session.close', t('断开连接')],
    ['conn.', t('机器变更')],
    ['key.', t('密钥变更')],
    ['token.', t('令牌变更')],
    ['oauth.', t('OAuth 授权')],
    ['known-hosts.', t('删除指纹')],
    ['host-ca.', t('主机 CA 变更')],
    ['settings.', t('设置变更')],
    ['vpc.', t('VPC 网络变更')],
    ['audit.', t('审计清理和导出')],
  ];
}

function outcomeOptions() {
  return [
    ['', t('全部结果')],
    ['success', t('成功')],
    ['failure', t('失败')],
    ['running', t('进行中')],
  ];
}

function rangeOptions() {
  return [
    ['', t('全部')],
    ['24h', t('24 小时')],
    ['7d', t('7 天')],
    ['30d', t('30 天')],
    ['custom', t('自定义')],
  ];
}

const fmt = (n) => Number(n).toLocaleString(locale);

// 筛选栏收起后只留搜索框。这次打开网页期间记住（离开审计页再回来照旧），不写进存储
let filtersOpen = true;

export function renderAudit(container, ctx) {
  clear(container);

  let filters = filtersFromQuery(ctx.query);
  // 接口参数在每次重新查询时算一次：「最近 24 小时」翻页期间不跟着时间漂移
  let apiFilters = filtersToApi(filters);
  let connections = [];
  const paging = pageState();
  // 翻页游标：cursors.get(p) 是第 p 页第一条的 id + 1，只取比它小的记录。
  // 第一页的游标定下来后，新写入的记录不会挤乱页码；挨着翻页时每页只读这一页，不用跳过前面的行
  let cursors = new Map();
  // 已经数到的条数。网关每次最多往后数 1000 条，more 表示后面还有，翻到最后一页时再接着数
  let total = null;
  let more = false;
  // 第一页数完时网关顺带给的分类小计（成功、失败、被拒绝、进行中）；没数完或没数时是 null
  let outcomes = null;
  // 这一轮查询先不数总数：只按关键字搜（没有机器、时间范围圈住范围）要扫表，数一遍等于再扫一遍。
  // 打字停顿时这样查；回车、或者翻到已知的最后一页时再数
  let lazyCount = false;
  let loadSeq = 0;
  // 机器和令牌给筛选栏的下拉、候选用，只取一次（第一次没取成的话下次接着取）
  let needMeta = true;
  let searchTimer = 0;
  // 连续打字只在历史里留一条：第一次生效时 push，之后 replace
  let typingEntry = false;

  let env = bookEnv();
  let tokenList = [];
  // 展开着的记录：刷新、翻页回来照样展开。地址里带 open=<id> 时一进来就展开那条（总览的「最近失败」点进任务时用）
  const openIds = new Set();
  const openParam = Number(ctx.query?.get('open'));
  if (Number.isSafeInteger(openParam) && openParam > 0) openIds.add(openParam);

  const listWrap = h('div', { class: 'aud-list' });

  // ---------- 页头 ----------
  // 刷新：新写入的记录底色亮一下。翻页、换筛选条件是换了一批数据，不标（见 load 的 mark）
  const refreshBtn = iconButton('refresh', t('刷新'), () => restart({ mark: true }), { bordered: true });
  const exportBtn = h(
    'button',
    { type: 'button', class: 'btn btn-secondary', onClick: () => openExportModal() },
    svgIcon('download', 14),
    t('导出'),
  );
  const countEl = h('span', { class: 'page-count' }, '');

  container.appendChild(
    h(
      'div',
      { class: 'page-header' },
      h('div', { class: 'page-title-wrap' }, h('h1', { class: 'page-title' }, t('审计')), countEl),
      h('div', { class: 'page-actions' }, exportBtn, refreshBtn),
    ),
  );

  // ---------- 筛选栏 ----------
  const searchInput = h('input', {
    type: 'search',
    class: 'input',
    value: filters.q,
    maxlength: String(Q_MAX),
    placeholder: t('搜索命令、身份、机器…'),
    'aria-label': t('搜索审计记录'),
    onInput: () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => applySearch(false), SEARCH_DELAY);
    },
    onKeyDown: (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        clearTimeout(searchTimer);
        applySearch(true);
      }
    },
  });

  const connSelect = h('select', {
    id: 'audit-f-conn',
    class: 'select',
    'aria-label': t('机器'),
    onChange: () => setFilter({ connection: connSelect.value }),
  });

  const actorSelect = h('select', {
    id: 'audit-f-actor',
    class: 'select',
    'aria-label': t('身份'),
    onChange: () => setFilter({ actor: actorSelect.value }),
  });

  const actionSelect = h('select', {
    id: 'audit-f-action',
    class: 'select',
    'aria-label': t('动作'),
    onChange: () => setFilter({ action: actionSelect.value }),
  });

  const outcomeSelect = h(
    'select',
    {
      id: 'audit-f-outcome',
      class: 'select',
      'aria-label': t('结果'),
      onChange: () => setFilter({ outcome: outcomeSelect.value }),
    },
    outcomeOptions().map(([v, label]) => h('option', { value: v }, label)),
  );

  const fromInput = h('input', {
    id: 'audit-f-from',
    type: 'datetime-local',
    class: 'input',
    value: filters.from,
    onChange: () => setFilter({ from: fromInput.value }),
  });
  const toInput = h('input', {
    id: 'audit-f-to',
    type: 'datetime-local',
    class: 'input',
    value: filters.to,
    onChange: () => setFilter({ to: toInput.value }),
  });
  const customBox = collapsible(
    h(
      'div',
      { class: 'audit-range-custom' },
      h('label', { class: 'field' }, h('span', { class: 'field-label' }, t('从')), fromInput),
      h('label', { class: 'field' }, h('span', { class: 'field-label' }, t('到')), toInput),
    ),
    { open: filters.range === 'custom', flushTop: true },
  );
  const rangeGroup = h(
    'div',
    { class: 'radio-group', role: 'radiogroup', 'aria-labelledby': 'audit-range-label' },
    rangeOptions().map(([v, label]) =>
      h(
        'label',
        { class: 'radio-pill' },
        h('input', {
          type: 'radio',
          name: 'auditRange',
          value: v,
          checked: filters.range === v,
          onChange: () => pickRange(v),
        }),
        label,
      ),
    ),
  );

  const clearBtn = h(
    'button',
    { type: 'button', class: 'btn btn-ghost btn-sm aud-clear', onClick: () => clearFilters() },
    svgIcon('close', 13),
    t('清除筛选'),
  );
  // 一行小计：共多少条，第一页数完时再按结果分开数
  const sumText = h('span', { class: 'aud-sum-text', role: 'status' });

  // 搜索框旁边的「收起筛选」：收起后按钮上标出搜索之外生效的条件有几个
  const toggleLabel = h('span', null);
  const toggleCount = h('span', { class: 'aud-toggle-n' });
  const toggleBtn = h(
    'button',
    { type: 'button', class: 'btn btn-secondary aud-toggle', 'aria-controls': 'audit-filter-more', onClick: () => setFiltersOpen(!filtersOpen) },
    svgIcon('filter', 14),
    toggleLabel,
    toggleCount,
  );
  const moreBox = collapsible(
    h(
      'div',
      { class: 'aud-fold-body' },
      h('div', { class: 'aud-selects' }, actorSelect, connSelect, actionSelect, outcomeSelect),
      h(
        'div',
        { class: 'aud-range' },
        h('span', { class: 'field-label', id: 'audit-range-label' }, t('时间')),
        rangeGroup,
      ),
      customBox,
    ),
    { open: filtersOpen },
  );
  moreBox.id = 'audit-filter-more';
  moreBox.classList.add('aud-fold');

  // 筛选条件：搜索框一直在；四个下拉和时间可以收起
  container.append(
    h(
      'div',
      { class: 'aud-filters', role: 'search' },
      h('div', { class: 'aud-bar' }, h('div', { class: 'toolbar-search audit-search' }, svgIcon('search', 15), searchInput), toggleBtn),
      moreBox,
      h('div', { class: 'aud-sum' }, sumText, clearBtn),
    ),
    listWrap,
  );
  populateActorList([]);

  function populateConnOptions() {
    clear(connSelect);
    connSelect.appendChild(h('option', { value: '' }, t('全部机器')));
    let hasSelected = filters.connection === '';
    for (const c of connections) {
      if (c.name === filters.connection) hasSelected = true;
      connSelect.appendChild(h('option', { value: c.name }, c.name));
    }
    if (filters.connection && !hasSelected) {
      connSelect.appendChild(h('option', { value: filters.connection }, t('{name}（已删除）', { name: filters.connection })));
    }
    connSelect.value = filters.connection;
  }

  function populateActionOptions() {
    clear(actionSelect);
    const opts = actionOptions();
    for (const [v, label] of opts) actionSelect.appendChild(h('option', { value: v }, label));
    // 地址栏里手写的动作（如 token.create）不在列表里，原样加一项
    if (filters.action && !opts.some(([v]) => v === filters.action)) {
      actionSelect.appendChild(h('option', { value: filters.action }, filters.action));
    }
    actionSelect.value = filters.action;
  }

  /**
   * 身份的候选：管理员、自己（SSO 登录时）、定时任务，以及签发过的令牌（有效的在前，吊销的在后）。
   * 选令牌名时网关连同它的 MCP 调用（名字/mcp）和经 Access 的调用（名字(邮箱)）一起找
   */
  function populateActorList(tokens, grants = []) {
    clear(actorSelect);
    const seen = new Set();
    const add = (value, label = value) => {
      if (seen.has(value)) return;
      seen.add(value);
      actorSelect.appendChild(h('option', { value }, label));
    };
    add('', t('全部身份'));
    add('admin');
    // 自己的身份配了用户名映射时，选项上写起的名字（筛选照旧按原来的身份）
    if (ctx.user && typeof ctx.user.name === 'string' && ctx.user.name) add(ctx.user.name, aliasOf(ctx.user.name) || ctx.user.name);
    add('system');
    const named = tokens.filter((x) => x && typeof x.name === 'string' && x.name);
    const byName = (a, b) => a.name.localeCompare(b.name);
    for (const tok of named.filter((x) => !x.revokedAt).sort(byName)) add(tok.name);
    for (const tok of named.filter((x) => x.revokedAt).sort(byName)) add(tok.name, t('{name}（已吊销）', { name: tok.name }));
    // OAuth 授权的身份（oauth:名字），同样有效的在前
    const oauth = grants.filter((g) => g && typeof g.actor === 'string' && g.actor).map((g) => ({ name: g.actor, revokedAt: g.revokedAt }));
    for (const g of oauth.filter((x) => !x.revokedAt).sort(byName)) add(g.name);
    for (const g of oauth.filter((x) => x.revokedAt).sort(byName)) add(g.name, t('{name}（已吊销）', { name: g.name }));
    // 地址栏里手写的身份（如 laptop/mcp）不在列表里，原样加一项
    if (filters.actor) add(filters.actor);
    actorSelect.value = filters.actor;
  }

  /** 控件状态跟着 filters 走（清除筛选时用） */
  function syncControls() {
    searchInput.value = filters.q;
    connSelect.value = filters.connection;
    if (filters.actor && ![...actorSelect.options].some((o) => o.value === filters.actor)) {
      actorSelect.appendChild(h('option', { value: filters.actor }, filters.actor));
    }
    actorSelect.value = filters.actor;
    populateActionOptions();
    outcomeSelect.value = filters.outcome;
    for (const input of rangeGroup.querySelectorAll('input')) input.checked = input.value === filters.range;
    rangeGroup.dispatchEvent(new Event('change'));
    fromInput.value = filters.from;
    toInput.value = filters.to;
    customBox.setOpen(filters.range === 'custom');
  }

  function paintFilterState() {
    clearBtn.hidden = !hasFilters(filters);
    paintToggle();
  }

  function paintToggle() {
    toggleBtn.setAttribute('aria-expanded', String(filtersOpen));
    toggleLabel.textContent = filtersOpen ? t('收起筛选') : t('筛选');
    const n = filtersOpen ? 0 : activeFilterCount(filters);
    toggleCount.textContent = n ? fmt(n) : '';
    toggleCount.hidden = !n;
    if (n) toggleBtn.setAttribute('aria-label', t('筛选，{n} 个条件生效', { n }));
    else toggleBtn.removeAttribute('aria-label');
  }

  function setFiltersOpen(on) {
    filtersOpen = on;
    moreBox.setOpen(on);
    paintToggle();
  }

  /** 「共 186 条」里的数字加粗：text 是按数字算好单复数的整句，把里面的数字换成粗体 */
  function withCount(text, n, shown = fmt(n)) {
    const i = text.indexOf(String(n));
    if (i < 0) return [text];
    return [text.slice(0, i), h('b', null, shown), text.slice(i + String(n).length)];
  }

  function paintSummary() {
    if (total === null) {
      sumText.replaceChildren();
      return;
    }
    const parts = [withCount(t('共 {n} 条', { n: total }), total, `${fmt(total)}${more ? '+' : ''}`)];
    if (outcomes) {
      const o = outcomes;
      parts.push(withCount(t('成功 {n}', { n: o.success }), o.success), withCount(t('失败 {n}', { n: o.failure }), o.failure));
      if (o.denied) parts.push(withCount(t('被拒绝 {n}', { n: o.denied }), o.denied));
      if (o.running) parts.push(withCount(t('进行中 {n}', { n: o.running }), o.running));
    }
    sumText.replaceChildren(...parts.flatMap((p, i) => (i ? [' · ', ...p] : p)));
  }

  /** 筛选条件写进地址栏：push 留一条历史（后退能回到上一组条件），replace 不留 */
  function writeHash(mode) {
    const qs = filtersToQuery(filters);
    const next = qs ? `#/audit?${qs}` : '#/audit';
    if (location.hash === next) return;
    if (mode === 'push') history.pushState(null, '', next);
    else history.replaceState(null, '', next);
  }

  function apply(mode = 'push', { lazy = false } = {}) {
    if (mode === 'push') typingEntry = false;
    writeHash(mode);
    paintFilterState();
    restart({ lazy });
  }

  function setFilter(patch) {
    const next = { ...filters, ...patch };
    if (filtersToQuery(next) === filtersToQuery(filters) && rangeActive(next) === rangeActive(filters)) {
      filters = next;
      return;
    }
    filters = next;
    apply('push');
  }

  /** explicit：按了回车。打字停顿生效的那次先不数总数（见 lazyCount） */
  function applySearch(explicit) {
    const q = searchInput.value.trim().slice(0, Q_MAX);
    if (q === filters.q) {
      // 停顿时已经按这个关键字查过，只是没数总数：回车补数一遍
      if (explicit && lazyCount) restart();
      return;
    }
    filters = { ...filters, q };
    if (explicit) apply('push');
    else {
      apply(typingEntry ? 'replace' : 'push', { lazy: true });
      typingEntry = true;
    }
  }

  function pickRange(v) {
    const patch = { range: v };
    if (v === 'custom' && !filters.from && !filters.to && filters.range && filters.range !== 'custom') {
      // 从「最近 7 天」这类切到自定义：起点先填成同一个时间，免得结果突然变成全部
      patch.from = msToLocal(filtersToApi(filters).from);
      fromInput.value = patch.from;
    }
    customBox.setOpen(v === 'custom');
    setFilter(patch);
  }

  function clearFilters() {
    clearTimeout(searchTimer);
    filters = emptyFilters();
    syncControls();
    apply('push');
  }

  /** 找不超过 page 的最近一个已知游标，剩下的页用 offset 跳过 */
  function cursorFor(page) {
    let base = 0;
    for (const p of cursors.keys()) if (p <= page && p > base) base = p;
    if (!base) return { base: 1, before: undefined, offset: (page - 1) * paging.size };
    return { base, before: cursors.get(base), offset: (page - base) * paging.size };
  }

  function render(rows) {
    if (rows.length === 0) {
      if (hasFilters(filters)) {
        const reset = h('button', { type: 'button', class: 'btn btn-secondary', onClick: () => clearFilters() }, t('清除筛选'));
        return renderEmpty(t('没有符合条件的记录'), null, reset, 'audit');
      }
      return renderEmpty(t('没有记录'), null, null, 'audit');
    }
    const days = renderBookRows(rows, env, { open: openIds });
    const nav = pager({
      total,
      more,
      page: paging.page,
      size: paging.size,
      onChange: (p, size) => {
        if (size !== paging.size) {
          // 游标按页码记，换了每页条数只留第一页的
          const first = cursors.get(1);
          cursors = new Map(first ? [[1, first]] : []);
          paging.size = size;
        }
        paging.page = p;
        return load().then(() => listWrap.scrollIntoView({ block: 'start' }));
      },
    });
    return [days, nav];
  }

  function resetPaging({ lazy = false } = {}) {
    apiFilters = filtersToApi(filters);
    paging.reset();
    cursors = new Map();
    total = null;
    more = false;
    outcomes = null;
    // 有机器或时间范围时网关能圈住扫描范围，照常数
    lazyCount = lazy && Boolean(filters.q) && !filters.connection && !rangeActive(filters);
  }

  /** 从第一页重新查。mark 为真（点刷新）时新写入的记录底色亮一下；lazy 为真时先不数总数（见 lazyCount） */
  function restart({ mark = false, lazy = false } = {}) {
    resetPaging({ lazy });
    return load({ mark });
  }

  /** 取当前这一页。被更新的一次加载顶掉时结果作废（loadInto 不会画它） */
  async function fetchPage() {
    const seq = ++loadSeq;
    for (;;) {
      const page = paging.page;
      const size = paging.size;
      const { base, before, offset } = cursorFor(page);
      // 还不知道总数：先不数的这一轮跳过；已经知道一部分、翻到了已知的最后一页：接着数
      const needCount = total === null ? !lazyCount : more && page >= Math.ceil(total / size);
      // 不数总数的第一页多取一条，看后面还有没有
      const peek = total === null && !needCount;
      const meta = needMeta;
      let got;
      try {
        got = await Promise.all([
          // 机器列表没取到时是 null：下次加载接着取，也不会把所有机器都标成「已删除」
          meta ? listConnections().catch(() => null) : Promise.resolve(null),
          meta ? listTokens().catch(() => []) : Promise.resolve(null),
          meta ? listOAuthGrants().catch(() => []) : Promise.resolve(null),
          listAuditPage({ limit: peek ? size + 1 : size, offset, before, filters: apiFilters, count: needCount }),
        ]);
      } catch (err) {
        if (meta && seq === loadSeq && ctx.isCurrent()) {
          populateConnOptions();
          populateActorList([]);
        }
        throw err;
      }
      const [conns, tokens, grants, res] = got;
      if (peek) {
        // 多出来的那一条不画：后面至少还有一条，总数记成「这一页 + 1」并标上还有更多，翻到下一页时网关接着数
        res.more = res.rows.length > size;
        res.rows = res.rows.slice(0, size);
        res.total = res.rows.length + (res.more ? 1 : 0);
      }
      if (seq !== loadSeq || res.rows.length || page === 1) {
        return { conns, tokens, grants, res, page, base, counted: needCount || peek, exact: needCount };
      }
      // 这一页的记录已经被清理掉了：回到第一页重新数
      resetPaging();
    }
  }

  // 旧的一页留着不清空，慢了才变淡；新的一页回来直接换进去，高度平滑过渡
  const reload = loadInto(listWrap, {
    load: fetchPage,
    render: ({ conns, tokens, grants, res, page, base, counted, exact }) => {
      if (conns) {
        needMeta = false;
        connections = Array.isArray(conns) ? conns : [];
        populateConnOptions();
      }
      if (tokens) {
        tokenList = Array.isArray(tokens) ? tokens : [];
        populateActorList(tokenList, Array.isArray(grants) ? grants : []);
      }
      // 机器列表没取到时不标「已删除」
      env = bookEnv({ tokens: tokenList, connections: needMeta ? null : connections });
      if (counted) {
        total = (base - 1) * paging.size + res.total;
        more = res.more;
      }
      // 分类小计只认从第一页开头数的那次；后面的页接着数时只是补总数
      if (exact && page === 1) outcomes = res.outcomes || null;
      if (res.rows.length) {
        cursors.set(page, res.rows[0].id + 1);
        cursors.set(page + 1, res.rows[res.rows.length - 1].id);
      }
      countEl.textContent = total ? `${total}${more ? '+' : ''}` : '';
      paintSummary();
      return render(res.rows);
    },
    isCurrent: ctx.isCurrent,
    lock: refreshBtn,
  });

  /** 翻页、换筛选条件默认不标变化的行：整批都是「新」的，全亮没有意义 */
  const load = ({ mark = false } = {}) => reload({ mark });

  // ---------- 导出 ----------

  /** 在浏览器里生成文件再下载；网关只负责分页给数据，导出前后各记一次审计 */
  function openExportModal() {
    // 搜索框里刚改的关键字还在等防抖：先让它生效，导出才是按眼前这组条件
    clearTimeout(searchTimer);
    applySearch(false);

    let format = 'csv';
    let running = false;
    let controller = null;

    const formatGroup = h(
      'div',
      { class: 'radio-group', role: 'radiogroup', 'aria-label': t('格式') },
      [
        ['csv', 'CSV'],
        ['jsonl', 'JSON Lines'],
      ].map(([v, label]) =>
        h(
          'label',
          { class: 'radio-pill' },
          h('input', { type: 'radio', name: 'auditExportFormat', value: v, checked: v === format, onChange: () => (format = v) }),
          label,
        ),
      ),
    );

    const scopeNote = hasFilters(filters)
      ? t('按当前的筛选条件导出，最多 {n} 条，终端里的命令也算在内。', { n: fmt(EXPORT_MAX_ROWS) })
      : t('没有筛选条件，导出全部记录，最多 {n} 条，终端里的命令也算在内。', { n: fmt(EXPORT_MAX_ROWS) });

    const progressText = h('div', { class: 'audit-export-status', role: 'status', 'aria-live': 'polite' });
    // 进度条、提示、报错都展开出来，对话框的高度不会一下跳
    const progressBar = collapsible(h('div', { class: 'audit-export-bar' }, h('span')));
    progressBar.classList.add('alert-slot');
    const resultBox = alertSlot({ tone: 'warning' });
    const errBox = alertSlot();

    const startBtn = h('button', { type: 'button', class: 'btn btn-primary', onClick: () => run() }, svgIcon('download', 14), t('开始导出'));
    const cancelBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-secondary',
        onClick: () => {
          if (running && controller) {
            controller.abort();
            cancelBtn.disabled = true;
            progressText.textContent = t('正在取消…');
          } else modal.close();
        },
      },
      t('取消'),
    );

    const modal = openModal({
      title: t('导出审计'),
      body: h(
        'div',
        { class: 'stack-md' },
        h('div', { class: 'field' }, h('span', { class: 'field-label' }, t('格式')), formatGroup),
        h('p', { class: 'field-hint' }, scopeNote),
        // 导出拿库里存的原文：界面是英文时说一声，网关写的说明在文件里是中文
        lang === 'en' ? h('p', { class: 'field-hint' }, t('导出的是库里存的原文，网关写的说明是中文，不随界面语言翻译。')) : null,
        progressBar,
        progressText,
        resultBox,
        errBox,
      ),
      footer: [cancelBtn, startBtn],
    });

    function done(label) {
      running = false;
      modal.setBusy(false);
      progressBar.setOpen(false);
      cancelBtn.disabled = false;
      cancelBtn.textContent = label;
      startBtn.hidden = true;
    }

    async function run() {
      running = true;
      controller = new AbortController();
      modal.setBusy(true);
      for (const input of formatGroup.querySelectorAll('input')) input.disabled = true;
      // 导出很快时按钮不闪忙碌态；stopBusy 等按钮恢复了再显示结果
      const stopBusy = busyAfter(startBtn, t('导出中…'));
      progressBar.setOpen(true);
      progressText.textContent = t('正在登记导出…');
      let exp = null;
      let fetched = 0;
      try {
        exp = await startAuditExport({ format, filters: apiFilters });
        const res = await collectAuditRows({
          before: exp.before,
          // 导出拿库里存的原文：不让网关逐条翻译，每页 1000 条也不会超出 Worker 的 CPU 限额
          fetchPage: ({ before, limit }) =>
            listAuditPage({ limit, before, filters: apiFilters, lang: 'zh' }).then((r) => r.rows),
          fetchChildren: ({ parent, after, limit }) => listAudit({ parent, after, limit, lang: 'zh' }),
          signal: controller.signal,
          onProgress: ({ rows, ts }) => {
            fetched = rows;
            progressText.textContent = ts
              ? t('已取 {n} 条，进行到 {time}', { n: fmt(rows), time: formatTime(ts) })
              : t('已取 {n} 条', { n: fmt(rows) });
          },
        });
        fetched = res.rows.length;
        if (res.cancelled) {
          await finishAuditExport({ id: exp.id, rows: fetched, status: 'cancelled' }).catch(() => {});
          await stopBusy();
          done(t('关闭'));
          progressText.textContent = t('已取消，没有生成文件。');
          return;
        }
        const text = format === 'csv' ? toCsv(res.rows) : toJsonl(res.rows);
        const type = format === 'csv' ? 'text/csv;charset=utf-8' : 'application/x-ndjson;charset=utf-8';
        download(new Blob([text], { type }), exportFileName(format));
        await finishAuditExport({ id: exp.id, rows: fetched, status: res.truncated ? 'truncated' : 'done' }).catch(() => {});
        await stopBusy();
        done(t('关闭'));
        progressText.textContent = t('已导出 {n} 条，文件开始下载了。', { n: fmt(fetched) });
        if (res.truncated) {
          resultBox.show(
            t('记录超过 {max} 条，只导出了最新的 {max} 条。缩小时间范围，分几次导出剩下的。', {
              max: fmt(EXPORT_MAX_ROWS),
            }),
            'warning',
          );
        }
      } catch (err) {
        if (exp) await finishAuditExport({ id: exp.id, rows: fetched, status: 'failed' }).catch(() => {});
        await stopBusy();
        done(t('关闭'));
        progressText.textContent = '';
        errBox.show(err?.message || t('导出失败'));
      }
    }
  }

  /** Blob 用 <a download> 存成文件，过一会儿再释放 */
  function download(blob, name) {
    const url = URL.createObjectURL(blob);
    const a = h('a', { href: url, download: name, class: 'sr-only' });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }

  populateActionOptions();
  outcomeSelect.value = filters.outcome;
  populateConnOptions();
  paintFilterState();
  load();

  return () => clearTimeout(searchTimer);
}
