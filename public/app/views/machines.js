// 机器列表页

import { deleteConnection, listConnections, listHostCas, listKnownHosts } from '../api.js';
import { hostCaFor } from '../hostkey.js';
import {
  clear,
  confirmModal,
  h,
  hostPortKey,
  iconButton,
  loadInto,
  pageState,
  pager,
  renderEmpty,
  svgIcon,
  tagList,
  toast,
} from '../dom.js';
import { locale, t } from '../i18n.js';
import { osIcon, sysinfoText } from '../os-icons.js';

/** 名字前的系统图标，悬停看系统和架构。没读过系统的不放 */
function osMark(conn) {
  const icon = conn.sysinfo && conn.sysinfo.os ? osIcon(conn.sysinfo.os, 14) : null;
  if (!icon) return null;
  return h('span', { class: 'os-mark', dataset: { tip: sysinfoText(conn.sysinfo) } }, icon);
}

function authNode(conn) {
  if (conn.authType === 'password') return h('span', { class: 'with-icon' }, svgIcon('lock', 14), t('密码'));
  if (conn.keyId) {
    return h('a', { class: 'with-icon', href: '#/keys' }, svgIcon('key', 14), conn.keyName || conn.keyId);
  }
  return h('span', { class: 'with-icon' }, svgIcon('key', 14), t('私钥'));
}

export function renderMachines(container, ctx) {
  clear(container);

  let allConnections = [];
  let knownHostSet = new Set();
  let hostCas = [];
  let searchQuery = '';
  let selectedGroup = '__all__';
  const paging = pageState();

  const listWrap = h('div', { class: 'stack-lg' });

  const searchInput = h('input', {
    type: 'search',
    class: 'input',
    placeholder: t('筛选'),
    'aria-label': t('搜索机器'),
    onInput: () => {
      searchQuery = searchInput.value.trim().toLowerCase();
      paging.reset();
      renderList();
    },
  });

  const groupSelect = h(
    'select',
    {
      class: 'select select-inline',
      'aria-label': t('按分组筛选'),
      onChange: () => {
        selectedGroup = groupSelect.value;
        paging.reset();
        renderList();
      },
    },
    h('option', { value: '__all__' }, t('全部分组')),
  );

  const refreshBtn = iconButton('refresh', t('刷新'), () => loadData(), { bordered: true });
  const countEl = h('span', { class: 'page-count' }, '');
  const header = h(
    'div',
    { class: 'page-header' },
    h('div', { class: 'page-title-wrap' }, h('h1', { class: 'page-title' }, t('机器')), countEl),
    h(
      'div',
      { class: 'page-actions' },
      h('div', { class: 'toolbar-search' }, svgIcon('search', 15), searchInput),
      groupSelect,
      refreshBtn,
      h('a', { href: '#/machines/new', class: 'btn btn-primary' }, svgIcon('plus', 14), t('新增')),
    ),
  );
  container.appendChild(header);
  container.appendChild(listWrap);

  function rebuildGroupOptions() {
    const groups = new Set();
    let hasUngrouped = false;
    for (const c of allConnections) {
      if (c.group) groups.add(c.group);
      else hasUngrouped = true;
    }
    const sorted = Array.from(groups).sort((a, b) => a.localeCompare(b, locale));
    const prev = selectedGroup;
    clear(groupSelect);
    groupSelect.appendChild(h('option', { value: '__all__' }, t('全部分组')));
    for (const g of sorted) {
      groupSelect.appendChild(h('option', { value: g }, g));
    }
    if (hasUngrouped) {
      groupSelect.appendChild(h('option', { value: '__none__' }, t('未分组')));
    }
    // 没有分组时不显示分组筛选
    groupSelect.hidden = sorted.length === 0;
    const valid = prev === '__all__' || (prev === '__none__' && hasUngrouped) || groups.has(prev);
    selectedGroup = valid ? prev : '__all__';
    groupSelect.value = selectedGroup;
  }

  function matchesFilter(c) {
    if (selectedGroup === '__none__' && c.group) return false;
    if (selectedGroup !== '__all__' && selectedGroup !== '__none__' && c.group !== selectedGroup) return false;
    if (!searchQuery) return true;
    const hay = [
      c.name,
      c.host,
      c.username,
      `${c.username}@${c.host}:${c.port}`,
      ...(c.tags || []),
      ...(c.jumpHosts || []),
      c.network || '',
    ]
      .join(' ')
      .toLowerCase();
    return hay.includes(searchQuery);
  }

  async function handleDelete(conn) {
    const usedAsJumpBy = Array.isArray(conn.usedAsJumpBy) ? conn.usedAsJumpBy : [];
    if (usedAsJumpBy.length > 0) {
      await confirmModal({
        title: t('删除机器：{name}', { name: conn.name }),
        message: t('这台机器是 {machines} 的跳板，先修改它们才能删除', { machines: usedAsJumpBy.join(t('、')) }),
        confirmText: t('确认删除'),
        danger: true,
        confirmDisabled: true,
      });
      return;
    }
    await confirmModal({
      title: t('删除机器：{name}', { name: conn.name }),
      message: t('连接配置和凭据会一起删除，已打开的终端会断开。审计记录保留。'),
      confirmText: t('确认删除'),
      danger: true,
      requireInput: conn.name,
      requireLabel: t('请输入机器名以确认删除：'),
      onConfirm: async () => {
        try {
          await deleteConnection(conn.name);
        } catch (err) {
          if (err && err.status === 409 && Array.isArray(err.usedBy) && err.usedBy.length > 0) {
            throw new Error(t('这台机器是 {machines} 的跳板，先修改它们才能删除', { machines: err.usedBy.join(t('、')) }));
          }
          throw err;
        }
        toast(t('已删除机器 {name}', { name: conn.name }), 'success');
        await loadData();
      },
    });
  }

  const caOf = (c) => hostCaFor(c.host, hostCas);

  function renderMachineRow(c) {
    const isKnown = knownHostSet.has(hostPortKey(c.host, c.port));
    const wl = c.commandWhitelist?.length || 0;
    const bl = c.commandBlacklist?.length || 0;
    const hops = Array.isArray(c.jumpHosts) ? c.jumpHosts : [];
    const detailHref = `#/machines/${encodeURIComponent(c.name)}`;
    // 从列表进编辑页：取消、保存后回到列表，不去详情页
    const editHref = `#/machines/${encodeURIComponent(c.name)}/edit?from=list`;

    const policyNodes = [];
    if (wl) policyNodes.push(h('span', { class: 'tag' }, t('白名单 {n}', { n: wl })));
    if (bl) policyNodes.push(h('span', { class: 'tag' }, t('黑名单 {n}', { n: bl })));

    const jumpBadge =
      hops.length > 0
        ? h(
            'span',
            {
              class: 'tag jump-tag',
              dataset: { tip: t('网关 → {hops} → {target}', { hops: hops.join(' → '), target: `${c.host}:${c.port}` }) },
            },
            hops.length === 1 ? t('经 {hop}', { hop: hops[0] }) : t('经 {n} 级跳板', { n: hops.length }),
          )
        : c.network
          ? h(
              'span',
              {
                class: 'tag jump-tag',
                dataset: { tip: t('经 VPC 网络 {network} → {target}', { network: c.network, target: `${c.host}:${c.port}` }) },
              },
              t('经网络 {network}', { network: c.network }),
            )
          : null;

    return h(
      'tr',
      { dataset: { rowKey: c.name } },
      h(
        'td',
        { dataset: { label: t('名称') }, class: 'cell-name' },
        h('a', { href: detailHref, class: 'machine-name-link' }, osMark(c), c.name),
        c.tags && c.tags.length > 0
          ? tagList(c.tags, (tag) => h('span', { class: 'tag' }, tag))
          : null,
      ),
      h(
        'td',
        { dataset: { label: t('地址') }, class: 'cell-addr no-label' },
        h('div', { class: 'addr-line' }, h('span', { class: 'mono' }, `${c.username}@${c.host}:${c.port}`), jumpBadge),
      ),
      h('td', { dataset: { label: t('认证') }, class: 'no-label' }, authNode(c)),
      h(
        'td',
        { dataset: { label: t('主机公钥') } },
        isKnown
          ? h('span', { class: 'badge badge-success' }, t('已登记'))
          : caOf(c)
            ? h(
                'span',
                { class: 'badge badge-neutral', dataset: { tip: t('没登记指纹，主机出示 {ca} 签发的证书时可以连', { ca: caOf(c).name }) } },
                t('主机 CA'),
              )
            : h('a', { class: 'badge badge-warning', href: detailHref }, t('未登记')),
      ),
      h(
        'td',
        { dataset: { label: t('命令策略') }, class: policyNodes.length ? 'no-label' : '' },
        policyNodes.length > 0 ? h('div', { class: 'tag-list' }, policyNodes) : h('span', { class: 'text-subtle' }, '—'),
      ),
      h(
        'td',
        { class: 'cell-actions' },
        h(
          'div',
          { class: 'row-actions' },
          iconButton('terminal', t('终端'), () => ctx.openTerminal(c.name), { tone: 'accent' }),
          iconButton('play', t('命令'), () => ctx.navigate(detailHref)),
          iconButton('edit', t('编辑'), () => ctx.navigate(editHref)),
          iconButton('trash', t('删除'), () => handleDelete(c), { tone: 'danger' }),
        ),
      ),
    );
  }

  function renderList() {
    clear(listWrap);

    if (allConnections.length === 0) {
      listWrap.appendChild(
        h(
          'div',
          { class: 'card' },
          renderEmpty(
            t('还没有机器'),
            null,
            h('a', { href: '#/machines/new', class: 'btn btn-primary' }, svgIcon('plus', 14), t('新增')),
            'server',
          ),
        ),
      );
      return;
    }

    const filtered = allConnections.filter(matchesFilter);
    if (filtered.length === 0) {
      listWrap.appendChild(
        h(
          'div',
          { class: 'card' },
          renderEmpty(
            t('没有匹配的机器'),
            null,
            h(
              'button',
              {
                type: 'button',
                class: 'btn btn-secondary',
                onClick: () => {
                  searchQuery = '';
                  selectedGroup = '__all__';
                  searchInput.value = '';
                  groupSelect.value = '__all__';
                  renderList();
                },
              },
              t('清除筛选'),
            ),
          ),
        ),
      );
      return;
    }

    // 先按分组排好再分页，翻页时分组顺序不乱
    const groupOrder = (g) => (g ? `0${g}` : '1');
    filtered.sort((a, b) => groupOrder(a.group).localeCompare(groupOrder(b.group), locale));
    const pageItems = paging.slice(filtered);
    const byGroup = new Map();
    for (const c of pageItems) {
      const g = c.group || '';
      if (!byGroup.has(g)) byGroup.set(g, []);
      byGroup.get(g).push(c);
    }

    const groupKeys = Array.from(byGroup.keys()).sort((a, b) => {
      if (a === '' && b !== '') return 1;
      if (b === '' && a !== '') return -1;
      return a.localeCompare(b, locale);
    });

    const showGroups = groupKeys.length > 1 || groupKeys[0] !== '';
    for (const g of groupKeys) {
      const items = byGroup.get(g);
      const section = h(
        'section',
        { class: 'group-section' },
        showGroups
          ? h(
              'div',
              { class: 'group-header' },
              h('h2', { class: 'group-title' }, g || t('未分组')),
              h('span', { class: 'group-count' }, String(items.length)),
            )
          : null,
        h(
          'div',
          { class: 'card' },
          h(
            'div',
            { class: 'table-wrap' },
            h(
              'table',
              { class: 'data-table machines-table' },
              h(
                'thead',
                null,
                h(
                  'tr',
                  null,
                  h('th', null, t('名称')),
                  h('th', null, t('地址')),
                  h('th', null, t('认证')),
                  h('th', null, t('主机公钥')),
                  h('th', null, t('命令策略')),
                  h('th', { class: 'cell-actions' }, h('span', { class: 'sr-only' }, t('操作'))),
                ),
              ),
              h('tbody', null, items.map(renderMachineRow)),
            ),
          ),
        ),
      );
      listWrap.appendChild(section);
    }
    const nav = pager({
      total: filtered.length,
      page: paging.page,
      size: paging.size,
      onChange: (p, size) => {
        paging.page = p;
        paging.size = size;
        renderList();
        listWrap.scrollIntoView({ block: 'start' });
      },
    });
    if (nav) listWrap.appendChild(nav);
  }

  // 刷新时旧列表留着，新数据回来直接换进去
  const loadData = loadInto(listWrap, {
    load: () => Promise.all([listConnections(), listKnownHosts(), listHostCas().catch(() => [])]),
    render: ([conns, known, cas]) => {
      allConnections = Array.isArray(conns) ? conns : [];
      hostCas = Array.isArray(cas) ? cas : [];
      countEl.textContent = allConnections.length ? String(allConnections.length) : '';
      knownHostSet = new Set((Array.isArray(known) ? known : []).map((k) => hostPortKey(k.host, k.port)));
      rebuildGroupOptions();
      renderList();
    },
    isCurrent: ctx.isCurrent,
    lock: refreshBtn,
    card: true,
  });

  loadData();
}
