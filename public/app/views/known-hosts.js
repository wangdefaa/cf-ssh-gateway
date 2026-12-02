// 主机公钥（known_hosts）管理页：查看、探测核对后登记、删除

import { deleteKnownHost, listConnections, listKnownHosts } from '../api.js';
import {
  clear,
  confirmModal,
  copyButton,
  formatTime,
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
import { openHostKeyModal } from '../hostkey.js';
import { t } from '../i18n.js';

export function renderKnownHosts(container, ctx) {
  clear(container);

  let records = [];
  const paging = pageState();
  let connections = [];

  const listWrap = h('div', null);
  const probeSelect = h(
    'select',
    { class: 'select select-inline', 'aria-label': t('选择要探测的机器') },
    h('option', { value: '', hidden: true }, t('选择机器')),
  );
  const probeBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-primary',
      disabled: true,
      onClick: () => {
        const name = probeSelect.value;
        if (!name) return;
        openHostKeyModal(name, {
          onTrusted: () => loadData(),
        });
      },
    },
    svgIcon('shield', 14),
    t('探测'),
  );

  probeSelect.addEventListener('change', () => {
    probeBtn.disabled = !probeSelect.value;
  });

  const refreshBtn = iconButton('refresh', t('刷新'), () => loadData(), { bordered: true });
  const countEl = h('span', { class: 'page-count' }, '');

  container.appendChild(
    h(
      'div',
      { class: 'page-header' },
      h('div', { class: 'page-title-wrap' }, h('h1', { class: 'page-title' }, t('指纹')), countEl),
      h('div', { class: 'page-actions' }, probeSelect, probeBtn, refreshBtn),
    ),
  );
  container.appendChild(listWrap);

  function rebuildProbeSelect() {
    const prev = probeSelect.value;
    clear(probeSelect);
    probeSelect.appendChild(
      h('option', { value: '', hidden: connections.length > 0 }, connections.length > 0 ? t('选择机器') : t('没有机器')),
    );
    for (const c of connections) {
      probeSelect.appendChild(h('option', { value: c.name }, `${c.name} (${c.host}:${c.port})`));
    }
    if (prev && connections.some((c) => c.name === prev)) {
      probeSelect.value = prev;
    } else {
      probeSelect.value = '';
    }
    probeBtn.disabled = !probeSelect.value;
    probeSelect.hidden = connections.length === 0;
    probeBtn.hidden = connections.length === 0;
  }

  async function handleDelete(kh) {
    await confirmModal({
      title: t('删除指纹'),
      message: t('删除后要重新核对登记，相关的缓存连接会断开。'),
      detail: t('{host}:{port}（{keyType}）', { host: kh.host, port: kh.port, keyType: kh.key_type }),
      confirmText: t('确认删除'),
      danger: true,
      onConfirm: async () => {
        await deleteKnownHost({ host: kh.host, port: kh.port, keyType: kh.key_type });
        toast(t('已删除 {host}:{port} ({keyType})', { host: kh.host, port: kh.port, keyType: kh.key_type }), 'success');
        await loadData();
      },
    });
  }

  function renderTable() {
    clear(listWrap);
    if (records.length === 0) {
      listWrap.appendChild(
        h(
          'div',
          { class: 'card' },
          renderEmpty(t('还没有登记指纹'), null, null, 'fingerprint'),
        ),
      );
      return;
    }

    const machinesByHostPort = new Map();
    for (const c of connections) {
      const k = hostPortKey(c.host, c.port);
      if (!machinesByHostPort.has(k)) machinesByHostPort.set(k, []);
      machinesByHostPort.get(k).push(c.name);
    }

    listWrap.appendChild(
      h(
        'div',
        { class: 'card' },
        h(
          'div',
          { class: 'table-wrap' },
          h(
            'table',
            { class: 'data-table hosts-table' },
            h(
              'thead',
              null,
              h(
                'tr',
                null,
                h('th', null, t('主机')),
                h('th', null, t('类型')),
                h('th', null, t('公钥指纹')),
                h('th', null, t('登记')),
                h('th', null, t('机器')),
                h('th', { class: 'cell-actions' }, h('span', { class: 'sr-only' }, t('操作'))),
              ),
            ),
            h(
              'tbody',
              null,
              paging.slice(records).map((kh) => {
                const matched = machinesByHostPort.get(hostPortKey(kh.host, kh.port)) || [];
                return h(
                  'tr',
                  { dataset: { rowKey: `${kh.host}:${kh.port}/${kh.key_type}` } },
                  h('td', { dataset: { label: t('主机') }, class: 'mono nowrap' }, `${kh.host}:${kh.port}`),
                  h('td', { dataset: { label: t('类型') } }, h('span', { class: 'badge badge-neutral mono' }, kh.key_type)),
                  h(
                    'td',
                    { dataset: { label: t('公钥指纹') } },
                    h(
                      'div',
                      { class: 'mono-copy-row' },
                      h('code', { class: 'mono fp-trunc', title: kh.fingerprint }, kh.fingerprint),
                      copyButton(kh.fingerprint, t('复制指纹'), t('已复制指纹')),
                    ),
                  ),
                  h(
                    'td',
                    { dataset: { label: t('登记') } },
                    h('div', { class: 'mono nowrap small' }, formatTime(kh.added_at)),
                    kh.added_by ? h('div', { class: 'text-subtle small' }, kh.added_by) : null,
                  ),
                  h(
                    'td',
                    { dataset: { label: t('机器') } },
                    matched.length > 0
                      ? tagList(matched, (name) =>
                          h('a', { href: `#/machines/${encodeURIComponent(name)}`, class: 'tag' }, name),
                        )
                      : h('span', { class: 'text-subtle' }, '—'),
                  ),
                  h(
                    'td',
                    { class: 'cell-actions' },
                    h('div', { class: 'row-actions' }, iconButton('trash', t('删除'), () => handleDelete(kh), { tone: 'danger' })),
                  ),
                );
              }),
            ),
          ),
        ),
      ),
    );
    const nav = pager({
      total: records.length,
      page: paging.page,
      size: paging.size,
      onChange: (p, size) => {
        paging.page = p;
        paging.size = size;
        renderTable();
        listWrap.scrollIntoView({ block: 'start' });
      },
    });
    if (nav) listWrap.appendChild(nav);
  }

  // 刷新时旧列表留着，新数据回来直接换进去
  const loadData = loadInto(listWrap, {
    load: () => Promise.all([listKnownHosts(), listConnections()]),
    render: ([known, conns]) => {
      records = Array.isArray(known) ? known : [];
      countEl.textContent = records.length ? String(records.length) : '';
      connections = Array.isArray(conns) ? conns : [];
      rebuildProbeSelect();
      renderTable();
    },
    isCurrent: ctx.isCurrent,
    lock: refreshBtn,
    card: true,
  });

  loadData();
}
