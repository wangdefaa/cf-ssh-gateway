// 主机公钥（known_hosts）管理页：查看、探测核对后登记、删除

import { actorLabel } from '../actor.js';
import { addHostCa, deleteHostCa, deleteKnownHost, listConnections, listHostCas, listKnownHosts } from '../api.js';
import {
  alertSlot,
  busyAfter,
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
  openModal,
  svgIcon,
  tagList,
  toast,
  withTip,
} from '../dom.js';
import { openHostKeyModal, weakKeyBadge } from '../hostkey.js';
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

  // 主机 CA：没登记公钥的主机出示它签的证书就能连（见说明页）
  let cas = [];
  const caWrap = h('div', null);
  const addCaBtn = h(
    'button',
    { type: 'button', class: 'btn btn-secondary btn-sm', onClick: () => openAddCaModal() },
    svgIcon('plus', 14),
    t('登记主机 CA'),
  );
  container.appendChild(
    h(
      'section',
      { class: 'card ca-card' },
      h(
        'div',
        { class: 'card-header' },
        withTip(
          h('h2', { class: 'card-title' }, t('主机 CA')),
          t('主机出示有效证书且主机名匹配时，无需单独登记指纹；已登记指纹的主机仍只认指纹。删除 CA 会断开凭它连上的缓存连接。'),
        ),
        addCaBtn,
      ),
      caWrap,
    ),
  );

  function renderCas() {
    if (!cas.length) return renderEmpty(t('还没有登记主机 CA'), null, null, 'certificate');
    return h(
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
            h('th', null, t('名称')),
            h('th', null, t('类型')),
            h('th', null, t('公钥指纹')),
            h('th', null, t('负责的主机')),
            h('th', null, t('登记')),
            h('th', { class: 'cell-actions' }, h('span', { class: 'sr-only' }, t('操作'))),
          ),
        ),
        h(
          'tbody',
          null,
          cas.map((ca) =>
            h(
              'tr',
              { dataset: { rowKey: ca.id } },
              h('td', { dataset: { label: t('名称') }, class: 'mono nowrap' }, ca.name),
              h(
                'td',
                { dataset: { label: t('类型') } },
                h(
                  'div',
                  { class: 'tag-list' },
                  h('span', { class: 'badge badge-neutral mono' }, ca.keyType),
                  weakKeyBadge(ca.keyType, t('256 位椭圆曲线，安全性可能已被削弱；建议换用 P-384 或 RSA 3072+ 主机 CA')),
                ),
              ),
              h(
                'td',
                { dataset: { label: t('公钥指纹') } },
                h(
                  'div',
                  { class: 'mono-copy-row' },
                  h('code', { class: 'mono fp-trunc', title: ca.fingerprint }, ca.fingerprint),
                  copyButton(ca.publicKey, t('复制公钥'), t('已复制公钥')),
                ),
              ),
              h(
                'td',
                { dataset: { label: t('负责的主机') } },
                tagList(ca.hosts, (p) => h('span', { class: 'tag' }, p)),
              ),
              h(
                'td',
                { dataset: { label: t('登记') } },
                h('div', { class: 'mono nowrap small' }, formatTime(ca.addedAt)),
                ca.addedBy ? h('div', { class: 'text-subtle small' }, actorLabel(ca.addedBy)) : null,
              ),
              h(
                'td',
                { class: 'cell-actions' },
                h('div', { class: 'row-actions' }, iconButton('trash', t('删除'), () => handleDeleteCa(ca), { tone: 'danger' })),
              ),
            ),
          ),
        ),
      ),
    );
  }

  const loadCas = loadInto(caWrap, {
    load: () => listHostCas(),
    render: (list) => {
      cas = Array.isArray(list) ? list : [];
      return renderCas();
    },
    isCurrent: ctx.isCurrent,
  });

  async function handleDeleteCa(ca) {
    await confirmModal({
      title: t('删除主机 CA'),
      message: t('没登记指纹、靠这把 CA 的证书连接的机器会连不上，凭它连上的缓存连接会断开。'),
      detail: t('{name}（{fingerprint}）', { name: ca.name, fingerprint: ca.fingerprint }),
      confirmText: t('确认删除'),
      danger: true,
      onConfirm: async () => {
        const res = await deleteHostCa(ca.id);
        // CA 删掉了，但凭它连上的连接有没断开的：说清楚是哪些机器，它们要等空闲超时或终端关闭才断
        if (res && res.closeIncomplete) {
          const names = Array.isArray(res.closeFailed) && res.closeFailed.length ? res.closeFailed.join(', ') : t('未知');
          toast(t('已删除主机 CA {name}，但这些机器的连接没能断开：{machines}', { name: ca.name, machines: names }), 'error', 10000);
        } else toast(t('已删除主机 CA {name}', { name: ca.name }), 'success');
        await loadCas();
      },
    });
  }

  function openAddCaModal() {
    const errBox = alertSlot();
    const nameInput = h('input', { id: 'ca-name', type: 'text', class: 'input mono', placeholder: t('例如 prod-host-ca'), autocomplete: 'off' });
    const keyInput = h('textarea', {
      id: 'ca-key',
      class: 'textarea mono',
      rows: 4,
      placeholder: 'ecdsa-sha2-nistp384 AAAA… host-ca\n@cert-authority *.example.com ecdsa-sha2-nistp384 AAAA…',
      spellcheck: 'false',
    });
    const hostsInput = h('input', {
      id: 'ca-hosts',
      type: 'text',
      class: 'input mono',
      placeholder: '*.example.com, 10.0.0.*',
      autocomplete: 'off',
    });
    const submitBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, t('登记'));
    const cancelBtn = h('button', { type: 'button', class: 'btn btn-secondary', onClick: () => modal.close() }, t('取消'));
    const form = h(
      'form',
      {
        class: 'stack-md',
        onSubmit: async (e) => {
          e.preventDefault();
          const name = nameInput.value.trim();
          const publicKey = keyInput.value.trim();
          if (!name || !publicKey) {
            errBox.show(t('名称和 CA 公钥都要填'));
            return;
          }
          const payload = { name, publicKey };
          const hosts = hostsInput.value.split(/[\s,]+/).filter(Boolean);
          if (hosts.length) payload.hosts = hosts;
          modal.setBusy(true);
          cancelBtn.disabled = true;
          const done = busyAfter(submitBtn, t('登记中…'));
          try {
            await addHostCa(payload);
            await done();
            modal.close();
            toast(t('已登记主机 CA {name}', { name }), 'success');
            await loadCas();
          } catch (err) {
            await done();
            errBox.show(err?.message || t('登记失败'));
          } finally {
            modal.setBusy(false);
            cancelBtn.disabled = false;
          }
        },
      },
      errBox,
      h('div', { class: 'field' }, h('label', { class: 'field-label', for: 'ca-name' }, t('名称')), nameInput),
      h(
        'div',
        { class: 'field' },
        withTip(
          h('label', { class: 'field-label', for: 'ca-key' }, t('CA 公钥')),
          t('填签主机证书用的 CA 公钥（.pub），也可直接贴 known_hosts 的 @cert-authority 行。'),
        ),
        keyInput,
      ),
      h(
        'div',
        { class: 'field' },
        withTip(
          h('label', { class: 'field-label', for: 'ca-hosts' }, t('负责的主机')),
          t('按机器 host 匹配，逗号分隔，支持 * 和 ?（全部填 *）；贴 @cert-authority 行时可留空。证书内也须包含该 host。'),
        ),
        hostsInput,
      ),
      h('div', { class: 'row-actions', style: { justifyContent: 'flex-end' } }, cancelBtn, submitBtn),
    );
    const modal = openModal({ title: t('登记主机 CA'), body: form, size: 'md' });
    nameInput.focus();
  }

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
                  h(
                    'td',
                    { dataset: { label: t('类型') } },
                    h(
                      'div',
                      { class: 'tag-list' },
                      h('span', { class: 'badge badge-neutral mono' }, kh.key_type),
                      weakKeyBadge(
                        kh.key_type,
                        t('256 位椭圆曲线，安全性可能已被削弱；重新探测可优先获取 RSA 或 P-384 公钥，登记新指纹后再删除此条'),
                      ),
                    ),
                  ),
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
                    kh.added_by ? h('div', { class: 'text-subtle small' }, actorLabel(kh.added_by)) : null,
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
  loadCas();
}
