// 密钥库页：生成密钥（默认 P-384）、导入私钥、查看/复制公钥、一键安装到机器、删除

import { actorLabel } from '../actor.js';
import { createKey, deleteKey, installKey, listConnections, listKeys } from '../api.js';
import {
  alertSlot,
  busyAfter,
  clear,
  collapsible,
  confirmModal,
  copyButton,
  copyText,
  formatTime,
  h,
  iconButton,
  loadInto,
  openModal,
  pageState,
  pager,
  renderEmpty,
  svgIcon,
  tagList,
  toast,
  withTip,
} from '../dom.js';
import { openHostKeyModal, weakKeyBadge } from '../hostkey.js';
import { t } from '../i18n.js';

const PEM_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;

// 256 位椭圆曲线：还能生成（老服务器可能只认它们），选项上标「不推荐」
const WEAK_ALGORITHMS = ['ed25519', 'ecdsa-p256'];

// 和网关 KEY_ALGORITHMS 一一对应（推荐算法排前面）
const ALGORITHMS = [
  ['ecdsa-p384', 'ECDSA P-384'],
  ['ecdsa-p521', 'ECDSA P-521'],
  ['rsa-3072', 'RSA 3072'],
  ['rsa-4096', 'RSA 4096'],
  ['rsa-2048', 'RSA 2048'],
  ['ed25519', 'Ed25519'],
  ['ecdsa-p256', 'ECDSA P-256'],
];

export function renderKeys(container, ctx) {
  clear(container);

  const listWrap = h('div', null);
  let keys = [];
  const paging = pageState();

  const refreshBtn = iconButton('refresh', t('刷新'), () => loadKeys(), { bordered: true });

  const importBtn = h(
    'button',
    { type: 'button', class: 'btn btn-secondary', onClick: () => openImportModal() },
    svgIcon('upload', 14),
    t('导入'),
  );

  const generateBtn = h(
    'button',
    { type: 'button', class: 'btn btn-primary', onClick: () => openGenerateModal() },
    svgIcon('plus', 14),
    t('生成'),
  );

  const countEl = h('span', { class: 'page-count' }, '');
  container.appendChild(
    h(
      'div',
      { class: 'page-header' },
      h('div', { class: 'page-title-wrap' }, h('h1', { class: 'page-title' }, t('密钥')), countEl),
      h('div', { class: 'page-actions' }, refreshBtn, importBtn, generateBtn),
    ),
  );
  container.appendChild(listWrap);

  function openPublicKeyModal(key, { justGenerated = false } = {}) {
    const pubBox = h('pre', { class: 'pre-box' }, key.publicKey || '');
    const copyBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-primary',
        onClick: () => copyText(key.publicKey || '', t('已复制公钥')),
      },
      svgIcon('copy', 14),
      t('复制'),
    );
    const installFromModalBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-secondary',
        onClick: () => {
          modal.close();
          openInstallModal(key);
        },
      },
      t('安装到机器'),
    );
    const closeBtn = h(
      'button',
      { type: 'button', class: 'btn btn-secondary', onClick: () => modal.close() },
      t('关闭'),
    );

    const modal = openModal({
      title: justGenerated ? t('已生成 {name}', { name: key.name }) : key.name,
      body: h(
        'div',
        { class: 'stack-md' },
        h(
          'dl',
          { class: 'kv-grid' },
          h('dt', null, t('类型')),
          h('dd', { class: 'mono' }, key.keyType),
          h('dt', null, t('公钥指纹')),
          h('dd', { class: 'mono break-all' }, key.fingerprint),
        ),
        h(
          'div',
          { class: 'field' },
          h('label', { class: 'field-label' }, t('公钥')),
          pubBox,
        ),
      ),
      footer: [closeBtn, installFromModalBtn, copyBtn],
      size: 'md',
    });
  }

  function openGenerateModal() {
    const errBox = alertSlot();
    const nameInput = h('input', {
      id: 'gen-key-name',
      type: 'text',
      class: 'input mono',
      placeholder: t('例如 deploy-2026'),
      autocomplete: 'off',
      required: true,
    });
    const commentInput = h('input', {
      id: 'gen-key-comment',
      type: 'text',
      class: 'input mono',
      placeholder: t('默认用名称'),
      autocomplete: 'off',
    });
    const algoSelect = h(
      'select',
      { id: 'gen-key-algo', class: 'select' },
      ALGORITHMS.map(([v, label]) =>
        h(
          'option',
          { value: v, selected: v === 'ecdsa-p384' },
          WEAK_ALGORITHMS.includes(v) ? t('{name}（不推荐）', { name: label }) : label,
        ),
      ),
    );
    const submitBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, t('生成'));
    const cancelBtn = h(
      'button',
      { type: 'button', class: 'btn btn-secondary', onClick: () => modal.close() },
      t('取消'),
    );

    const form = h(
      'form',
      {
        class: 'stack-md',
        onSubmit: async (e) => {
          e.preventDefault();
          const name = nameInput.value.trim();
          const comment = commentInput.value.trim();
          if (!name) {
            errBox.show(t('请输入密钥名称'));
            nameInput.focus();
            return;
          }
          modal.setBusy(true);
          const done = busyAfter(submitBtn, t('生成中…'));
          cancelBtn.disabled = true;
          try {
            const payload = { name, generate: true, algorithm: algoSelect.value };
            if (comment) payload.comment = comment;
            const created = await createKey(payload);
            await done();
            modal.close();
            toast(t('已生成密钥 {name}', { name: created.name }), 'success');
            await loadKeys();
            openPublicKeyModal(created, { justGenerated: true });
          } catch (err) {
            await done();
            errBox.show(err?.message || t('生成密钥失败'));
          } finally {
            modal.setBusy(false);
            cancelBtn.disabled = false;
          }
        },
      },
      errBox,
      h(
        'div',
        { class: 'field' },
        h('label', { class: 'field-label', for: 'gen-key-name' }, t('名称'), h('span', { class: 'field-required' }, '*')),
        nameInput,
      ),
      h(
        'div',
        { class: 'field' },
        withTip(
          h('label', { class: 'field-label', for: 'gen-key-algo' }, t('算法')),
          t('默认 P-384；Ed25519 和 P-256 仅用于不支持其他算法的旧服务器（256 位椭圆曲线已不再推荐）。'),
        ),
        algoSelect,
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { class: 'field-label', for: 'gen-key-comment' }, t('注释')),
        commentInput,
      ),
      h('div', { class: 'row-actions', style: { justifyContent: 'flex-end' } }, cancelBtn, submitBtn),
    );

    const modal = openModal({
      title: t('生成密钥'),
      body: form,
      size: 'sm',
    });
  }

  function openImportModal() {
    const errBox = alertSlot();
    const nameInput = h('input', {
      id: 'imp-key-name',
      type: 'text',
      class: 'input mono',
      placeholder: t('例如 prod-rsa'),
      autocomplete: 'off',
      required: true,
    });
    const privInput = h('textarea', {
      id: 'imp-key-priv',
      class: 'textarea mono',
      rows: '7',
      placeholder: '-----BEGIN OPENSSH PRIVATE KEY-----\n...\n-----END OPENSSH PRIVATE KEY-----',
      required: true,
    });
    const passInput = h('input', {
      id: 'imp-key-pass',
      type: 'password',
      class: 'input',
      autocomplete: 'new-password',
      placeholder: t('没有就留空'),
    });
    const fileStatus = h('span', { class: 'field-hint' });
    const fileInput = h('input', {
      type: 'file',
      class: 'sr-only',
      onChange: () => {
        const file = fileInput.files && fileInput.files[0];
        if (!file) return;
        if (file.size > 512 * 1024) {
          toast(t('所选文件过大，不像是 SSH 私钥文件'), 'error');
          fileInput.value = '';
          return;
        }
        const reader = new FileReader();
        reader.onload = () => {
          privInput.value = String(reader.result || '');
          fileStatus.textContent = file.name;
        };
        reader.onerror = () => toast(t('读取本地文件失败'), 'error');
        reader.readAsText(file);
        fileInput.value = '';
      },
    });

    const submitBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, t('导入'));
    const cancelBtn = h(
      'button',
      { type: 'button', class: 'btn btn-secondary', onClick: () => modal.close() },
      t('取消'),
    );

    const form = h(
      'form',
      {
        class: 'stack-md',
        onSubmit: async (e) => {
          e.preventDefault();
          const name = nameInput.value.trim();
          const privateKey = privInput.value.trim();
          const passphrase = passInput.value;
          if (!name) {
            errBox.show(t('请输入密钥名称'));
            nameInput.focus();
            return;
          }
          if (!PEM_RE.test(privateKey)) {
            errBox.show(t('私钥格式无效，必须以 -----BEGIN ... PRIVATE KEY----- 开头'));
            privInput.focus();
            return;
          }
          modal.setBusy(true);
          const done = busyAfter(submitBtn, t('导入中…'));
          cancelBtn.disabled = true;
          try {
            const payload = { name, privateKey };
            if (passphrase) payload.passphrase = passphrase;
            const created = await createKey(payload);
            await done();
            modal.close();
            toast(t('已导入密钥 {name}', { name: created.name }), 'success');
            await loadKeys();
          } catch (err) {
            await done();
            errBox.show(err?.message || t('导入私钥失败'));
          } finally {
            modal.setBusy(false);
            cancelBtn.disabled = false;
          }
        },
      },
      errBox,
      h(
        'div',
        { class: 'field' },
        h('label', { class: 'field-label', for: 'imp-key-name' }, t('名称'), h('span', { class: 'field-required' }, '*')),
        nameInput,
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { class: 'field-label', for: 'imp-key-priv' }, t('私钥'), h('span', { class: 'field-required' }, '*')),
        h(
          'div',
          { class: 'file-row' },
          h(
            'button',
            { type: 'button', class: 'btn btn-secondary btn-sm', onClick: () => fileInput.click() },
            svgIcon('upload', 14),
            t('选择文件'),
          ),
          fileInput,
          fileStatus,
        ),
        privInput,
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { class: 'field-label', for: 'imp-key-pass' }, t('口令')),
        passInput,
      ),
      h('div', { class: 'row-actions', style: { justifyContent: 'flex-end' } }, cancelBtn, submitBtn),
    );

    const modal = openModal({
      title: t('导入私钥'),
      body: form,
      size: 'md',
    });
  }

  function openInstallModal(key) {
    const content = h('div', { class: 'stack-md' });
    const modal = openModal({
      title: t('安装 {name}', { name: key.name }),
      body: content,
      size: 'md',
    });

    function renderInstall(conns) {
      const usedSet = new Set(key.usedBy || []);
      const eligible = (Array.isArray(conns) ? conns : []).filter(
        (c) => c.keyId !== key.id && !usedSet.has(c.name),
      );

      const intro = h(
        'div',
        { class: 'alert alert-info' },
        t('用机器现有凭据登录，把公钥追加到 ~/.ssh/authorized_keys，再用这把密钥登录验证。'),
      );

      if (eligible.length === 0) {
        return [
          intro,
          h('div', { class: 'alert alert-warning' }, t('没有可安装的机器')),
          h(
            'div',
            { class: 'row-actions', style: { justifyContent: 'flex-end' } },
            h('button', { type: 'button', class: 'btn btn-secondary', onClick: () => modal.close() }, t('关闭')),
          ),
        ];
      }

      const selectEl = h(
        'select',
        { id: 'install-machine-select', class: 'select' },
        eligible.map((c) => h('option', { value: c.name }, `${c.name} (${c.username}@${c.host}:${c.port})`)),
      );
      const switchCheckbox = h('input', { type: 'checkbox', checked: true });
      // 安装结果：上一次的结果留到这一次有结果才换
      const resultSlot = alertSlot();
      const submitBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, t('安装'));
      const closeBtn = h(
        'button',
        { type: 'button', class: 'btn btn-secondary', onClick: () => modal.close() },
        t('关闭'),
      );
      // 装好以后：表单收起，底部换成「完成」；还有别的机器能装时多一个「安装到其他机器」
      const doneBtn = h('button', { type: 'button', class: 'btn btn-primary', hidden: true, onClick: () => modal.close() }, t('完成'));
      const againBtn = h('button', { type: 'button', class: 'btn btn-secondary', hidden: true, onClick: () => resume() }, t('安装到其他机器'));
      const formBox = collapsible(
        h(
          'div',
          { class: 'stack-md' },
          h(
            'div',
            { class: 'field' },
            h('label', { class: 'field-label', for: 'install-machine-select' }, t('目标机器')),
            selectEl,
          ),
          h('label', { class: 'checkbox-row' }, switchCheckbox, t('验证通过后改用这把密钥登录')),
        ),
        { open: true },
      );

      function showFinished(connection) {
        for (const opt of [...selectEl.options]) if (opt.value === connection) opt.remove();
        formBox.setOpen(false);
        submitBtn.hidden = true;
        closeBtn.hidden = true;
        againBtn.hidden = selectEl.options.length === 0;
        doneBtn.hidden = false;
        doneBtn.focus({ preventScroll: true });
      }

      function resume() {
        resultSlot.hide();
        formBox.setOpen(true);
        submitBtn.hidden = false;
        closeBtn.hidden = false;
        againBtn.hidden = true;
        doneBtn.hidden = true;
        selectEl.focus({ preventScroll: true });
      }

      async function doInstall() {
        const connection = selectEl.value;
        const switchAuth = switchCheckbox.checked;
        modal.setBusy(true);
        const done = busyAfter(submitBtn, t('安装中…'));
        closeBtn.disabled = true;
        selectEl.disabled = true;
        switchCheckbox.disabled = true;
        const unlock = () => {
          modal.setBusy(false);
          closeBtn.disabled = false;
          selectEl.disabled = false;
          switchCheckbox.disabled = false;
        };

        try {
          const res = await installKey(key.id, { connection, switchAuth });
          await done();
          resultSlot.show(
            [
              h('div', { class: 'alert-title' }, t('已安装到 {connection}', { connection })),
              h(
                'dl',
                { class: 'kv-grid', style: { marginTop: '8px' } },
                h('dt', null, t('公钥写入')),
                h('dd', null, res.installed === 'added' ? t('已写入') : t('原本就有')),
                h('dt', null, t('登录验证')),
                h('dd', null, res.verified ? t('通过') : t('未通过')),
                h('dt', null, t('登录方式')),
                h('dd', null, res.switched ? t('已改用这把密钥') : t('不变')),
              ),
            ],
            'success',
          );
          toast(t('公钥已安装到 {connection}', { connection }), 'success');
          showFinished(connection);
          await loadKeys();
        } catch (err) {
          await done();
          if (err && err.status === 412) {
            unlock();
            openHostKeyModal(connection, {
              reason: err.message || t('主机公钥未登记，登记后自动重试'),
              onTrusted: () => doInstall(),
            });
            return;
          }
          const extraNote = err?.installed
            ? err.installed === 'added'
              ? t('公钥已写入，但用它登录失败，登录方式没变。')
              : t('远端原本就有这把公钥，但用它登录失败，登录方式没变。')
            : null;
          resultSlot.show([
            h('div', { class: 'alert-title' }, t('安装失败')),
            h('div', { class: 'alert-body' }, err?.message || t('请求出错')),
            extraNote ? h('div', { class: 'alert-body', style: { marginTop: '6px' } }, extraNote) : null,
          ]);
        } finally {
          unlock();
        }
      }

      return [
        intro,
        h(
          'form',
          {
            class: 'stack-md',
            onSubmit: (e) => {
              e.preventDefault();
              doInstall();
            },
          },
          formBox,
          resultSlot,
          h('div', { class: 'row-actions', style: { justifyContent: 'flex-end' } }, closeBtn, againBtn, submitBtn, doneBtn),
        ),
      ];
    }

    // 机器列表很快回来时不闪「加载中」；内容出来时弹窗高度平滑撑开
    loadInto(content, {
      load: () => listConnections(),
      render: renderInstall,
      error: (err) => h('div', { class: 'alert alert-error' }, err?.message || t('加载机器列表失败')),
      reserve: true,
    })();
  }

  async function handleDeleteKey(key) {
    await confirmModal({
      title: t('删除密钥 {name}', { name: key.name }),
      message: t('删除后无法恢复。还有机器在用时不能删。'),
      confirmText: t('确认删除'),
      danger: true,
      onConfirm: async () => {
        try {
          await deleteKey(key.id);
        } catch (err) {
          if (err && err.status === 409 && Array.isArray(err.usedBy) && err.usedBy.length > 0) {
            throw new Error(t('还在用的机器：{machines}', { machines: err.usedBy.join(t('、')) }));
          }
          throw err;
        }
        toast(t('已删除密钥 {name}', { name: key.name }), 'success');
        await loadKeys();
      },
    });
  }

  function renderTable() {
    clear(listWrap);
    if (keys.length === 0) {
      listWrap.appendChild(
        h(
          'div',
          { class: 'card' },
          renderEmpty(
            t('还没有密钥'),
            null,
            h(
              'div',
              { class: 'row-actions' },
              h('button', { type: 'button', class: 'btn btn-primary', onClick: () => openGenerateModal() }, svgIcon('plus', 14), t('生成')),
              h('button', { type: 'button', class: 'btn btn-secondary', onClick: () => openImportModal() }, svgIcon('upload', 14), t('导入')),
            ),
            'key',
          ),
        ),
      );
      return;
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
            { class: 'data-table keys-table' },
            h(
              'thead',
              null,
              h(
                'tr',
                null,
                h('th', null, t('密钥名称')),
                h('th', null, t('公钥指纹')),
                h('th', null, t('使用中')),
                h('th', null, t('创建时间')),
                h('th', { class: 'cell-actions' }, h('span', { class: 'sr-only' }, t('操作'))),
              ),
            ),
            h(
              'tbody',
              null,
              paging.slice(keys).map((k) => {
                const usedBy = Array.isArray(k.usedBy) ? k.usedBy : [];
                return h(
                  'tr',
                  { dataset: { rowKey: k.id } },
                  h(
                    'td',
                    { dataset: { label: t('密钥名称') } },
                    h('div', { class: 'key-name' }, h('strong', null, k.name)),
                    h(
                      'div',
                      { class: 'tag-list key-meta' },
                      h('span', { class: 'badge badge-neutral mono' }, k.keyType),
                      weakKeyBadge(
                        k.keyType,
                        t('256 位椭圆曲线，安全性可能已被削弱；建议改用 P-384 或 RSA 3072+ 新密钥安装并替换'),
                      ),
                      k.encrypted ? h('span', { class: 'badge badge-warning' }, t('带口令')) : null,
                    ),
                    k.comment && k.comment !== k.name
                      ? h('div', { class: 'text-subtle key-comment', title: k.comment }, k.comment)
                      : null,
                  ),
                  h(
                    'td',
                    { dataset: { label: t('公钥指纹') } },
                    h(
                      'div',
                      { class: 'mono-copy-row' },
                      h('code', { class: 'mono fp-trunc', title: k.fingerprint }, k.fingerprint),
                      copyButton(k.fingerprint, t('复制指纹'), t('已复制指纹')),
                    ),
                  ),
                  h(
                    'td',
                    { dataset: { label: t('使用中') } },
                    usedBy.length > 0
                      ? tagList(usedBy, (m) => h('a', { href: `#/machines/${encodeURIComponent(m)}`, class: 'tag' }, m))
                      : h('span', { class: 'text-subtle' }, '—'),
                  ),
                  h(
                    'td',
                    { dataset: { label: t('创建时间') } },
                    h('div', { class: 'mono nowrap small' }, formatTime(k.createdAt)),
                    k.createdBy ? h('div', { class: 'text-subtle small' }, actorLabel(k.createdBy)) : null,
                  ),
                  h(
                    'td',
                    { class: 'cell-actions' },
                    h(
                      'div',
                      { class: 'row-actions' },
                      iconButton('eye', t('公钥'), () => openPublicKeyModal(k)),
                      iconButton('upload', t('安装到机器'), () => openInstallModal(k), { tone: 'accent' }),
                      iconButton('trash', t('删除'), () => handleDeleteKey(k), { tone: 'danger' }),
                    ),
                  ),
                );
              }),
            ),
          ),
        ),
      ),
    );
    const nav = pager({
      total: keys.length,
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
  const loadKeys = loadInto(listWrap, {
    load: () => listKeys(),
    render: (data) => {
      keys = Array.isArray(data) ? data : [];
      countEl.textContent = keys.length ? String(keys.length) : '';
      renderTable();
    },
    isCurrent: ctx.isCurrent,
    lock: refreshBtn,
    card: true,
  });

  loadKeys();
}
