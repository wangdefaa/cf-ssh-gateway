// 设置页：审计记录的保留期限和归档（R2）、命令输出留存和终端录像。每一块是开关或下拉加一两行状态；
// 归档文件的列表放在弹窗里。再往下是用户名映射（Access 身份显示成什么名字）；最后一块是 VPC 网络绑定，自己单独加载

import { actorLabel } from '../actor.js';
import { setActorAliases } from '../aliases.js';
import {
  downloadAuditArchive,
  getSettings,
  getVpc,
  listAuditArchives,
  purgeExecOutputs,
  putVpc,
  updateSettings,
} from '../api.js';
import {
  alertSlot,
  busyAfter,
  clear,
  collapsible,
  confirmModal,
  copyButton,
  formatBytes,
  formatTime,
  h,
  iconButton,
  infoTip,
  loadInto,
  openModal,
  pageState,
  pager,
  renderEmpty,
  richText,
  svgIcon,
  tagList,
  toast,
  withTip,
} from '../dom.js';
import { lang, locale, t } from '../i18n.js';
import { animateHeight } from '../motion.js';

const RETENTION_PRESETS = [30, 90, 180, 365];
const OUTPUT_RETENTION_PRESETS = [7, 30, 90, 180];

/** 新的保留期限比原来短（会多删东西）时要确认 */
function isShorter(next, prev) {
  if (next === null) return false;
  return prev === null || next < prev;
}

function formatRange(item) {
  if (item.minTs && item.maxTs) {
    const a = formatTime(item.minTs);
    const b = formatTime(item.maxTs);
    return a === b ? a : `${a} – ${b}`;
  }
  return formatTime(item.uploaded);
}

/** Blob 用 <a download> 存成文件，过一会儿再释放 */
function triggerDownload(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = h('a', { href: url, download: name, class: 'sr-only' });
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

/** 状态里的时间用等宽字 */
const stamp = (ts) => h('span', { class: 'mono' }, formatTime(ts));

/** 带 {time} 的整句（其余参数已经填好），把 {time} 换成等宽的时间 */
const withTime = (template, ts) => richText(template, { time: stamp(ts) });

/** 上次清理审计记录的结果，一句话；失败时下面多一行原因 */
function renderLastPrune(el, s) {
  clear(el);
  const p = s.auditLastPrune;
  if (!p) {
    el.textContent = s.auditRetentionDays === null ? t('永久保留，不清理') : t('还没清理过');
    return;
  }
  const hasArchiveInfo = typeof p.archived === 'number';
  const objects = typeof p.objects === 'number' ? p.objects : 0;

  let summary;
  if (p.error) {
    if (p.deleted > 0 || (hasArchiveInfo && p.archived > 0)) {
      summary = hasArchiveInfo
        ? t('{time}，已归档 {archived} 条（{objects} 个对象）、删除 {deleted} 条后中断', {
            archived: p.archived,
            objects,
            deleted: p.deleted,
          })
        : t('{time}，已删除 {n} 条后中断', { n: p.deleted });
    } else {
      summary = t('{time}，清理失败');
    }
  } else if (p.deleted <= 0 && !(hasArchiveInfo && p.archived > 0)) {
    summary = t('{time}，没有要删的');
  } else if (hasArchiveInfo) {
    summary = p.more
      ? t('{time}，归档 {archived} 条（{objects} 个对象）并删除 {deleted} 条，还有没删完的，明天继续', {
          archived: p.archived,
          objects,
          deleted: p.deleted,
        })
      : t('{time}，归档 {archived} 条（{objects} 个对象）并删除 {deleted} 条', {
          archived: p.archived,
          objects,
          deleted: p.deleted,
        });
  } else if (p.more) {
    summary = t('{time}，删除 {n} 条，还有没删完的，明天继续', { n: p.deleted });
  } else {
    summary = t('{time}，删除 {n} 条', { n: p.deleted });
  }

  el.append(...withTime(summary, p.at));
  if (p.error) el.appendChild(h('div', { class: 'settings-prune-err' }, t('失败原因：{error}', { error: p.error })));
}

/** 上次清理命令输出（或终端录像，recording 为真）的结果 */
function renderOutputPrune(el, p, recording = false) {
  clear(el);
  if (!p) {
    el.textContent = t('还没清理过');
    return;
  }
  const n = p.deleted;
  let summary;
  if (p.error) {
    if (n <= 0) summary = t('{time}，清理失败');
    else summary = recording ? t('{time}，已删除 {n} 段后中断', { n }) : t('{time}，已删除 {n} 份后中断', { n });
  } else if (n <= 0) summary = t('{time}，没有要删的');
  else if (p.more) {
    summary = recording
      ? t('{time}，删除 {n} 段，还有没删完的，明天继续', { n })
      : t('{time}，删除 {n} 份，还有没删完的，明天继续', { n });
  } else summary = recording ? t('{time}，删除 {n} 段', { n }) : t('{time}，删除 {n} 份', { n });
  el.append(...withTime(summary, p.at));
  if (p.error) el.appendChild(h('div', { class: 'settings-prune-err' }, t('失败原因：{error}', { error: p.error })));
}

/** 每一块底下的状态：几项并成一行小字，项之间用「·」隔开（样式加），一行放不下就折行 */
function statusLine(pairs) {
  return h(
    'dl',
    { class: 'set-foot' },
    pairs.map(([label, value]) => h('div', { class: 'set-foot-item' }, h('dt', null, label), value)),
  );
}

/** 一项设置：左边名字和说明，右边控件 */
function settingRow(label, control, { labelFor = null, labelId = null, tip = null, note = null, danger = false } = {}) {
  const labelEl = labelFor
    ? h('label', { class: 'field-label', for: labelFor }, label)
    : h('span', { class: 'field-label', id: labelId }, label);
  return h(
    'div',
    { class: ['set-row', danger ? 'is-danger' : ''] },
    h('div', { class: 'set-row-text' }, tip ? h('span', { class: 'label-with-tip' }, labelEl, infoTip(tip)) : labelEl, note),
    h('div', { class: 'set-row-control' }, control),
  );
}

/** 停用 / 启用 的分段开关。返回的元素带 set(on)（只改样子，不触发 onChange）和 lock(disabled) */
function switchControl(name, labelId, onChange) {
  const inputs = [false, true].map((value) =>
    h('input', {
      type: 'radio',
      name,
      value: value ? 'on' : 'off',
      onChange: () => onChange(value),
    }),
  );
  const group = h(
    'div',
    { class: 'radio-group', role: 'radiogroup', 'aria-labelledby': labelId },
    h('label', { class: 'radio-pill' }, inputs[0], t('停用')),
    h('label', { class: 'radio-pill' }, inputs[1], t('启用')),
  );
  group.set = (on) => {
    inputs[0].checked = !on;
    inputs[1].checked = Boolean(on);
    // 滑块跟着选中的那一项走（dom.js 的 radio-group 听 change）
    group.dispatchEvent(new Event('change'));
  };
  group.lock = (disabled) => {
    for (const input of inputs) input.disabled = disabled;
  };
  return group;
}

/** 没配 R2 桶时的说明（放在说明图标里）：template 是整句（已翻译），里面的 {config}、{r2}、{binding}、{doc} 换成代码样式 */
function bucketNote(template) {
  const deployDoc = lang === 'en' ? 'docs/en/deploy.md' : 'docs/deploy.md';
  return richText(template, {
    config: h('code', null, 'wrangler.jsonc'),
    r2: h('code', null, 'r2_buckets'),
    binding: h('code', null, 'ARCHIVE'),
    doc: h('code', null, deployDoc),
  });
}

/** 归档文件的列表放在弹窗里：按时间倒序分页，逐个下载（下载会记审计） */
function openArchivesModal() {
  let open = true;
  const paging = pageState();
  let cursors = new Map();
  let knownTotal = 0;
  let hasMore = false;

  const listWrap = h('div', { class: 'stack-md' });
  const refreshBtn = iconButton('refresh', t('刷新'), () => refresh(), { bordered: true });
  const closeBtn = h('button', { type: 'button', class: 'btn btn-secondary', onClick: () => modal.close() }, t('关闭'));

  async function handleDownload(item, btn) {
    const done = busyAfter(btn, t('下载中…'));
    try {
      const { blob, filename } = await downloadAuditArchive(item.key);
      triggerDownload(blob, filename);
    } catch (err) {
      toast(err?.message || t('下载失败'), 'error');
    } finally {
      await done();
    }
  }

  function renderTable(items) {
    if (items.length === 0) return renderEmpty(t('还没有归档文件'), null, null, 'audit');
    const fmtNum = (n) => Number(n).toLocaleString(locale);
    const table = h(
      'div',
      { class: 'table-wrap' },
      h(
        'table',
        { class: 'data-table archives-table' },
        h(
          'thead',
          null,
          h(
            'tr',
            null,
            h('th', null, t('时间范围')),
            h('th', null, t('条数')),
            h('th', null, t('大小')),
            h('th', { class: 'cell-actions' }, h('span', { class: 'sr-only' }, t('操作'))),
          ),
        ),
        h(
          'tbody',
          null,
          items.map((item) => {
            const dlBtn = h(
              'button',
              {
                type: 'button',
                class: 'btn btn-secondary btn-sm',
                onClick: () => handleDownload(item, dlBtn),
              },
              svgIcon('download', 14),
              t('下载'),
            );
            const subMeta = item.minId !== null && item.maxId !== null ? `#${item.minId}–#${item.maxId}` : item.key;
            return h(
              'tr',
              { dataset: { rowKey: item.key } },
              h(
                'td',
                { dataset: { label: t('时间范围') } },
                h('div', { class: 'mono archive-range', title: item.key }, formatRange(item)),
                h(
                  'div',
                  { class: 'text-subtle small mono archive-sub', title: item.key },
                  subMeta,
                  // 窄屏不单列条数和大小，跟在编号后面，一个文件只占两行
                  h(
                    'span',
                    { class: 'archive-sub-extra' },
                    item.rows !== null && item.rows !== undefined ? ` · ${t('{n} 条', { n: item.rows })}` : '',
                    ` · ${formatBytes(item.size)}`,
                  ),
                ),
              ),
              h(
                'td',
                { dataset: { label: t('条数') }, class: 'mono nowrap archive-num' },
                item.rows !== null && item.rows !== undefined ? fmtNum(item.rows) : '—',
              ),
              h('td', { dataset: { label: t('大小') }, class: 'mono nowrap archive-num' }, formatBytes(item.size)),
              h('td', { class: 'cell-actions' }, h('div', { class: 'row-actions' }, dlBtn)),
            );
          }),
        ),
      ),
    );
    const nav = pager({
      total: knownTotal,
      more: hasMore,
      page: paging.page,
      size: paging.size,
      onChange: (p, size) => {
        if (size !== paging.size) {
          paging.size = size;
          paging.page = 1;
          cursors = new Map();
          knownTotal = 0;
          hasMore = false;
        } else {
          paging.page = p;
        }
        return load({ mark: false }).then(() => {
          modal.bodyEl.scrollTop = 0;
        });
      },
    });
    return [table, nav];
  }

  const load = loadInto(listWrap, {
    load: async () => {
      const page = paging.page;
      const size = paging.size;
      const res = await listAuditArchives({ limit: size, cursor: cursors.get(page) });
      return { res, page, size };
    },
    render: ({ res, page, size }) => {
      const items = Array.isArray(res?.items) ? res.items : [];
      if (res?.cursor) {
        cursors.set(page + 1, res.cursor);
        knownTotal = Math.max(knownTotal, (page - 1) * size + items.length + 1);
        hasMore = true;
      } else {
        knownTotal = (page - 1) * size + items.length;
        hasMore = false;
      }
      return renderTable(items);
    },
    isCurrent: () => open,
    lock: refreshBtn,
    reserve: true,
  });

  function refresh() {
    paging.reset();
    cursors = new Map();
    knownTotal = 0;
    hasMore = false;
    load({ mark: true });
  }

  const modal = openModal({
    title: t('归档文件'),
    size: 'lg',
    body: h(
      'div',
      { class: 'stack-md' },
      h(
        'div',
        { class: 'archives-head' },
        h('p', { class: 'field-hint' }, t('每个文件是一批审计记录（.jsonl.gz，每行一条原文），新的在前。下载会记进审计。')),
        refreshBtn,
      ),
      listWrap,
    ),
    footer: [closeBtn],
    onClose: () => {
      open = false;
    },
  });
  load({ mark: false });
  return modal;
}

// ---------- VPC 网络 ----------

/** 绑定名的规则，和网关的 NETWORK_NAME（src/network.ts）一致 */
const VPC_NAME = /^VPC(?:_[A-Z0-9_]{1,60})?$/;
const VPC_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const VPC_MAX = 20;

/** 目标的写法：cf1:network、cf1:vnet:<id> 或隧道 id，统一成小写；格式不对返回 null */
function normalizeTarget(raw) {
  const v = String(raw || '')
    .trim()
    .toLowerCase();
  if (v === 'cf1:network' || VPC_UUID.test(v)) return v;
  if (v.startsWith('cf1:vnet:') && VPC_UUID.test(v.slice(9))) return v;
  return null;
}

/** 长 id 只显示开头 8 位，悬停看全 */
const shortId = (id) => (id.length > 8 ? `${id.slice(0, 8)}…` : id);

/** 目标的显示文字：cf1:network 写成「整个账号网络」，虚拟网络和隧道的 id 缩短 */
function targetText(target) {
  if (target === 'cf1:network') return t('整个账号网络');
  if (target.startsWith('cf1:vnet:')) return t('虚拟网络 {id}', { id: shortId(target.slice(9)) });
  if (VPC_UUID.test(target)) return t('隧道 {id}', { id: shortId(target) });
  return target;
}

/** 不能改的原因：只读那一行和变灰按钮的悬停提示共用 */
function vpcBlockedText(blocked) {
  if (blocked === 'no-access') return t('没开 Cloudflare Access，只能查看');
  if (blocked === 'no-access-user') return t('只有经 Cloudflare Access 登录的人能改（服务令牌不行）');
  if (blocked === 'not-admin') return t('只有管理员能改');
  if (blocked === 'no-api-token') return t('没配 Cloudflare API Token，只能查看');
  if (blocked === 'read-failed') return t('读不到 Cloudflare 上的绑定，暂时不能改');
  return t('现在不能改');
}

/** 只读那一行旁边的说明：没开 Access、没配 Token 时说怎么配；别的原因不用说明 */
function vpcBlockedTip(blocked) {
  if (blocked === 'no-access') {
    return () => t('需先为网关配置 Cloudflare Access 并从 Access 登录，见「说明」页。');
  }
  if (blocked !== 'no-api-token') return null;
  return () =>
    richText(t('需配置 API Token（{perm}）为 {token}，并设置 {account}，见 {doc}。'), {
      perm: 'Individual Workers → Editor + Connectivity Directory → Bind',
      token: h('code', null, 'CF_API_TOKEN'),
      account: h('code', null, 'CF_ACCOUNT_ID'),
      doc: h('code', null, lang === 'en' ? 'docs/en/deploy.md' : 'docs/deploy.md'),
    });
}

const vpcNameTip = () =>
  t('填 VPC 或 VPC_ 开头的大写字母、数字、下划线（如 VPC_HOME）。保存后不可改名，因为机器凭据密文绑定了网络名。');

const vpcTargetTip = () =>
  richText(t('整个账号网络写 {network}；只连一个虚拟网络写 {vnet}；也可以直接填隧道 ID。'), {
    network: h('code', null, 'cf1:network'),
    vnet: h('code', null, 'cf1:vnet:<ID>'),
  });

/** 有机器在用时删除按钮的提示：最多列 5 台 */
function inUseText(machines) {
  if (!machines.length) return null;
  const list = machines.slice(0, 5).join(t('、'));
  return machines.length > 5
    ? t('{machines} 等 {n} 台机器在用，不能删除', { machines: list, n: machines.length })
    : t('{machines} 在用，不能删除', { machines: list });
}

/**
 * VPC 网络卡片：网关能用的 Workers VPC 网络绑定。能改时，新增、删除、改目标先记在页面上，点「保存」整体提交；
 * 不能改时整块只读，按钮变灰，悬停说原因。自己加载（first 是提前发出的请求），读取失败只影响这一块
 */
function vpcCard(ctx, first) {
  let vpc = null; // 最近一次读到或保存后返回的结果
  let rows = []; // 页面上的列表，含没保存的改动：{ name, target, orig, machines, live, added, removed }
  let saving = false;
  let firstLoad = first;
  let unknownResult = false; // 上次保存结果未知：刷新确认之前不再提交，也不劝「重新应用」
  let carry = null; // 刷新时带到新数据上的页面改动（draftOps 的结果）

  const blockedOf = () => (vpc ? vpc.blocked || (vpc.editable ? null : 'unknown') : null);
  const reason = () => {
    const b = blockedOf();
    return b ? vpcBlockedText(b) : null;
  };
  const changed = (r) => r.added || r.removed || r.target !== r.orig;
  const dirty = () => rows.some(changed);
  const kept = () => rows.filter((r) => !r.removed);

  /** 按钮能不能点：why 是不能点的原因（悬停显示）；能点时悬停显示按钮自己的说明（只有图标的按钮才有） */
  function setLock(btn, why) {
    btn.disabled = saving || Boolean(why);
    if (why) btn.dataset.tip = why;
    else if (btn.baseTip) btn.dataset.tip = btn.baseTip;
    else delete btn.dataset.tip;
  }

  // ---- 卡片头、部署覆盖的提示、安全提醒 ----
  const refreshBtn = iconButton('refresh', t('刷新'), () => refresh(), { bordered: true });
  refreshBtn.baseTip = t('刷新');

  const reapplyBtn = h(
    'button',
    { type: 'button', class: 'btn btn-secondary btn-sm', 'data-vpc-action': 'reapply', onClick: () => reapply() },
    svgIcon('refresh', 14),
    t('重新应用'),
  );
  const driftCode = h('code', { class: 'mono' });
  const driftNodes = [
    h('div', { class: 'alert-title' }, t('部署覆盖了网页上配的网络')),
    h(
      'div',
      null,
      richText(t('现在生效的和上次在网页上保存的不一样。重新应用一次，或者把下面这段写进 {config}。'), {
        config: h('code', null, 'wrangler.jsonc'),
      }),
    ),
    h('div', { class: 'code-copy-box' }, driftCode, copyButton(() => vpc?.snippet || '', t('复制'), t('已复制'))),
    h('div', { class: 'vpc-drift-actions' }, reapplyBtn),
  ];
  const driftSlot = alertSlot({ tone: 'warning' });
  driftSlot.classList.add('vpc-drift');

  // 一直看得见，不收进说明图标
  const warnEl = h(
    'p',
    { class: 'field-hint is-warn' },
    t('此功能需要网关持有可改 Worker 的 API Token，仅在开启 Cloudflare Access 后可用。'),
  );

  // ---- 只读的原因、列表 ----
  const lockEl = h('div', { class: 'vpc-lock', hidden: true });
  const tableBox = h('div', null);

  // ---- 新增 ----
  const addBtn = h(
    'button',
    { type: 'button', class: 'btn btn-secondary btn-sm', 'data-vpc-action': 'add', 'aria-expanded': 'false', onClick: () => toggleAdd() },
    svgIcon('plus', 14),
    t('新增网络'),
  );
  const nameInput = h('input', {
    id: 'vpc-add-name',
    class: 'input mono',
    placeholder: 'VPC_HOME',
    autocomplete: 'off',
    autocapitalize: 'characters',
    spellcheck: 'false',
  });
  const targetInput = h('input', {
    id: 'vpc-add-target',
    class: 'input mono',
    placeholder: 'cf1:network',
    autocomplete: 'off',
    autocapitalize: 'off',
    spellcheck: 'false',
  });
  const addErr = alertSlot({ field: true });
  for (const input of [nameInput, targetInput]) input.addEventListener('input', () => input.classList.remove('is-invalid'));
  const addForm = h(
    'form',
    {
      class: 'vpc-add',
      novalidate: true,
      onSubmit: (e) => {
        e.preventDefault();
        submitAdd();
      },
    },
    h(
      'div',
      { class: 'field' },
      h('span', { class: 'label-with-tip' }, h('label', { class: 'field-label', for: 'vpc-add-name' }, t('名字')), infoTip(vpcNameTip)),
      nameInput,
    ),
    h(
      'div',
      { class: 'field' },
      h('span', { class: 'label-with-tip' }, h('label', { class: 'field-label', for: 'vpc-add-target' }, t('目标')), infoTip(vpcTargetTip)),
      targetInput,
    ),
    h(
      'div',
      { class: 'vpc-add-actions' },
      h('button', { type: 'button', class: 'btn btn-secondary', onClick: () => closeAdd() }, t('取消')),
      h('button', { type: 'submit', class: 'btn btn-primary' }, t('加到列表')),
    ),
    addErr,
  );
  const addBox = collapsible(addForm, { flushTop: true });

  // ---- 保存、上次应用、wrangler.jsonc 片段 ----
  const appliedEl = h('dd', null);
  const snippetBtn = h(
    'button',
    { type: 'button', class: 'btn btn-secondary btn-sm', 'aria-expanded': 'false', onClick: () => toggleSnippet() },
    t('wrangler.jsonc 写法'),
  );
  const undoBtn = h(
    'button',
    { type: 'button', class: 'btn btn-secondary btn-sm', 'data-vpc-action': 'undo', onClick: () => undo() },
    t('撤销改动'),
  );
  const saveBtn = h(
    'button',
    { type: 'button', class: 'btn btn-primary btn-sm', 'data-vpc-action': 'save', onClick: () => save() },
    t('保存'),
  );
  const errSlot = alertSlot();
  const snippetCode = h('code', { class: 'mono' });
  const snippetBox = collapsible(
    h(
      'div',
      { class: 'stack-sm' },
      h(
        'p',
        { class: 'field-hint' },
        richText(t('下次部署会按 {config} 覆盖这里的绑定。把这段写进 {config}，或者部署后点「重新应用」。'), {
          config: h('code', null, 'wrangler.jsonc'),
        }),
      ),
      h('div', { class: 'code-copy-box' }, snippetCode, copyButton(() => vpc?.snippet || '', t('复制'), t('已复制'))),
    ),
    { flushTop: true },
  );

  const content = h(
    'div',
    { class: 'stack-sm vpc-content' },
    lockEl,
    tableBox,
    h('div', { class: 'vpc-add-bar' }, addBtn),
    addBox,
    errSlot,
    h(
      'div',
      { class: 'set-status set-status-line vpc-foot' },
      h('dl', { class: 'kv-grid' }, h('dt', null, t('上次应用')), appliedEl),
      h('div', { class: 'row-actions' }, snippetBtn, undoBtn, saveBtn),
    ),
    snippetBox,
  );

  const listWrap = h('div', null);
  const card = h(
    'section',
    { class: 'card vpc-card', id: 'settings-vpc' },
    h(
      'div',
      { class: 'card-header' },
      h(
        'span',
        { class: 'label-with-tip' },
        h('h2', { class: 'card-title' }, t('VPC 网络')),
        infoTip(() =>
          t('经 Cloudflare Tunnel 连内网用的 Workers VPC 绑定。保存会发布新版本，几秒后生效，已打开的终端和缓存连接可能断开；其他绑定原样保留。'),
        ),
      ),
      h('div', { class: 'vpc-head-side' }, refreshBtn),
    ),
    h('div', { class: 'card-body stack-md' }, driftSlot, warnEl, listWrap),
  );

  /** 服务端的列表换成页面上的行（丢掉没保存的改动） */
  function fromServer() {
    return (Array.isArray(vpc?.bindings) ? vpc.bindings : []).map((b) => ({
      name: String(b.name),
      target: b.target || null,
      orig: b.target || null,
      machines: Array.isArray(b.machines) ? b.machines.map(String) : [],
      live: b.live !== false,
      added: false,
      removed: false,
    }));
  }

  /** 上次读到的绑定（只取名字和目标）：保存时一起交给网关，它据此判断这期间有没有被别人改过 */
  const baseList = () =>
    (Array.isArray(vpc?.bindings) ? vpc.bindings : []).map((b) => ({ name: String(b.name), target: b.target || null }));

  /** 页面上的改动，换成和行无关的几步操作：刷新后照着再做一遍 */
  function draftOps() {
    return {
      added: rows.filter((r) => r.added).map(({ name, target }) => ({ name, target })),
      removed: rows.filter((r) => r.removed && !r.added).map((r) => r.name),
      retarget: rows.filter((r) => !r.added && !r.removed && r.target !== r.orig).map(({ name, target }) => ({ name, target })),
    };
  }

  /**
   * 把刷新前的改动放到新数据上：删除只对还在、没人用的网络生效；改目标只对还在的网络生效；
   * 新增的名字已经有了就当成改目标，目标一样就不算改动
   */
  function applyOps(ops) {
    const byName = new Map(rows.map((r) => [r.name, r]));
    for (const name of ops.removed) {
      const r = byName.get(name);
      if (r && !r.machines.length) r.removed = true;
    }
    for (const c of ops.retarget) {
      const r = byName.get(c.name);
      if (r && !r.removed) r.target = c.target;
    }
    for (const c of ops.added) {
      const r = byName.get(c.name);
      if (r) {
        if (!r.removed) r.target = c.target;
      } else if (rows.length < VPC_MAX) {
        rows.push({ name: c.name, target: c.target, orig: null, machines: [], live: true, added: true, removed: false });
      }
    }
  }

  function setData(data, opts) {
    vpc = data && typeof data === 'object' ? data : {};
    rows = fromServer();
    unknownResult = false;
    // 只读了就不再带着改动（反正提交不了）
    if (carry && !reason()) applyOps(carry);
    carry = null;
    paint(opts);
  }

  /** 刷新：换成网关上现在的数据，页面上没保存的改动照着再做一遍，留着 */
  function refresh() {
    if (saving) return;
    carry = dirty() ? draftOps() : null;
    reload();
  }

  /** 保存或重新应用失败：被别人改过（stale）、结果未知（unknown）时给刷新入口；结果未知时刷新之前不再提交 */
  function showSaveError(err) {
    const stale = err?.status === 409 && err?.data?.stale === true;
    const unknown = err?.status === 504 && err?.data?.unknown === true;
    if (unknown) unknownResult = true;
    const msg = err?.message || t('保存失败');
    if (!stale && !unknown) {
      errSlot.show(msg);
      return;
    }
    errSlot.show([
      h('div', null, msg),
      h(
        'div',
        { class: 'vpc-err-actions' },
        h(
          'button',
          { type: 'button', class: 'btn btn-secondary btn-sm', onClick: () => refresh() },
          svgIcon('refresh', 14),
          stale ? t('刷新，没保存的改动留着') : t('刷新'),
        ),
      ),
    ]);
  }

  /** 这次失败要不要留在卡片上（而不是确认框里）显示 */
  const isStaleOrUnknown = (err) => (err?.status === 409 && err?.data?.stale === true) || (err?.status === 504 && err?.data?.unknown === true);

  function renderRow(r, why) {
    let mark = null;
    if (r.removed) mark = h('span', { class: 'badge badge-neutral' }, t('待删除'));
    else if (changed(r)) mark = h('span', { class: 'badge badge-neutral' }, t('未保存'));
    else if (!r.live) {
      mark = h(
        'span',
        { class: 'badge badge-warning', tabindex: '0', dataset: { tip: t('新版本还在部署，几秒后刷新看看') } },
        t('生效中'),
      );
    }

    const editBtn = iconButton('edit', t('改目标'), () => editTarget(r), { attrs: { 'data-vpc-action': 'edit' } });
    editBtn.baseTip = t('改目标');
    setLock(editBtn, why || (r.removed ? t('已标记删除') : null));

    let delBtn;
    if (r.removed) {
      delBtn = h(
        'button',
        {
          type: 'button',
          class: 'btn btn-secondary btn-sm',
          'data-vpc-action': 'restore',
          onClick: () => {
            r.removed = false;
            afterEdit();
          },
        },
        t('撤销删除'),
      );
      setLock(delBtn, why);
    } else {
      delBtn = iconButton('trash', t('删除'), () => removeRow(r), { tone: 'danger', attrs: { 'data-vpc-action': 'delete' } });
      delBtn.baseTip = t('删除');
      setLock(delBtn, why || inUseText(r.machines));
    }

    return h(
      'tr',
      { class: r.removed ? 'is-removed' : null, dataset: { rowKey: r.name } },
      h('td', { dataset: { label: t('名字') } }, h('div', { class: 'vpc-name' }, h('span', { class: 'mono' }, r.name), mark)),
      h(
        'td',
        { dataset: { label: t('目标') } },
        r.target
          ? h('span', { class: 'vpc-target', tabindex: '0', dataset: { tip: r.target } }, targetText(r.target))
          : h('span', { class: 'text-subtle', tabindex: '0', dataset: { tip: t('当前只读，未从 Cloudflare 读取目标') } }, '—'),
      ),
      h(
        'td',
        { dataset: { label: t('在用的机器') } },
        r.machines.length ? tagList(r.machines, (m) => h('span', { class: 'tag' }, m)) : h('span', { class: 'text-subtle' }, '—'),
      ),
      h('td', { class: 'cell-actions' }, h('div', { class: 'row-actions' }, editBtn, delBtn)),
    );
  }

  function renderTable(why) {
    if (!rows.length) return h('p', { class: 'vpc-empty' }, t('还没有 VPC 网络'));
    return h(
      'div',
      { class: 'table-wrap' },
      h(
        'table',
        { class: 'data-table vpc-table' },
        h(
          'thead',
          null,
          h(
            'tr',
            null,
            h('th', null, t('名字')),
            h('th', null, t('目标')),
            h('th', null, t('在用的机器')),
            h('th', { class: 'cell-actions' }, h('span', { class: 'sr-only' }, t('操作'))),
          ),
        ),
        h(
          'tbody',
          null,
          rows.map((r) => renderRow(r, why)),
        ),
      ),
    );
  }

  /** 按 vpc 和页面上的改动重画。animate 为假时表格高度不做过渡（整块加载时由 loadInto 过渡） */
  function paint({ animate = true } = {}) {
    const blocked = blockedOf();
    const why = reason();
    card.dataset.vpcState = blocked || 'editable';

    clear(lockEl);
    lockEl.hidden = !blocked;
    if (blocked) {
      const tip = vpcBlockedTip(blocked);
      lockEl.append(svgIcon('lock', 14), h('span', null, why));
      if (tip) lockEl.appendChild(infoTip(tip));
      if (blocked === 'read-failed' && vpc.readError) {
        lockEl.appendChild(h('div', { class: 'settings-prune-err' }, t('失败原因：{error}', { error: vpc.readError })));
      }
    }

    const fill = () => tableBox.replaceChildren(renderTable(why));
    if (animate) animateHeight(tableBox, fill);
    else fill();

    const d = dirty();
    if (why && addBox.isOpen()) closeAdd();
    setLock(addBtn, why || (kept().length >= VPC_MAX ? t('最多 {n} 个网络', { n: VPC_MAX }) : null));
    const unsure = unknownResult ? t('上次保存的结果未知，先刷新确认') : null;
    setLock(saveBtn, why || unsure || (d ? null : t('没有要保存的改动')));
    setLock(undoBtn, why || (d ? null : t('没有改动')));
    // 刷新不丢页面上的改动（见 refresh），有改动时也能点
    setLock(refreshBtn, null);
    // 片段只在网页上保存过时有用：没保存过时 wrangler.jsonc 里的就是现在的配置
    const snippetOk = Boolean(vpc.snippet) && Array.isArray(vpc.saved);
    setLock(snippetBtn, snippetOk ? null : t('还没在网页上保存过'));
    if (!snippetOk && snippetBox.isOpen()) toggleSnippet(false);
    snippetCode.textContent = vpc.snippet || '';
    driftCode.textContent = vpc.snippet || '';

    setLock(
      reapplyBtn,
      why || unsure || (!Array.isArray(vpc.saved) ? t('还没在网页上保存过') : d ? t('先保存或撤销改动') : null),
    );
    // 结果未知时只提示刷新：不劝重新应用
    const showDrift = Boolean(vpc.drift) && !unknownResult;
    if (showDrift && !driftSlot.isOpen()) driftSlot.show(driftNodes);
    else if (!showDrift) driftSlot.hide();

    clear(appliedEl);
    const la = vpc.lastApplied;
    if (la && la.at) {
      appliedEl.append(...richText(t('{time}，{by}', { time: formatTime(la.at) }), { by: la.by ? actorLabel(la.by) : '-' }));
      if (la.versionId) {
        // 版本 id 悬停看全，wrangler rollback 用得上
        const ver = (id) => h('span', { class: 'mono', tabindex: '0', dataset: { tip: id } }, shortId(id));
        const to = ver(String(la.versionId));
        appliedEl.append(
          ' · ',
          ...(la.fromVersionId
            ? richText(t('版本从 {from} 改到 {to}'), { from: ver(String(la.fromVersionId)), to })
            : richText(t('版本 {id}'), { id: to })),
        );
      }
    } else {
      appliedEl.textContent = t('还没在网页上改过');
    }
  }

  function openAdd() {
    addBox.setOpen(true);
    addBtn.setAttribute('aria-expanded', 'true');
    nameInput.focus();
  }

  function closeAdd() {
    // 焦点在表单里时交还给「新增网络」，不落到收起的区域里
    if (addForm.contains(document.activeElement)) addBtn.focus();
    addBox.setOpen(false);
    addBtn.setAttribute('aria-expanded', 'false');
    addErr.hide();
    nameInput.classList.remove('is-invalid');
    targetInput.classList.remove('is-invalid');
  }

  function toggleAdd() {
    if (addBox.isOpen()) closeAdd();
    else openAdd();
  }

  function toggleSnippet(on = !snippetBox.isOpen()) {
    snippetBox.setOpen(on);
    snippetBtn.setAttribute('aria-expanded', String(on));
  }

  /** 新增一行（先记在页面上）：名字合规、不重复，目标格式对 */
  function submitAdd() {
    if (saving || reason()) return;
    const name = nameInput.value.trim().toUpperCase();
    const rawTarget = targetInput.value.trim();
    const target = normalizeTarget(rawTarget);
    const same = rows.find((r) => r.name === name);
    let msg = null;
    let bad = null;
    if (!name) [msg, bad] = [t('填上名字'), nameInput];
    else if (!VPC_NAME.test(name)) [msg, bad] = [t('名字是 VPC 或 VPC_ 开头，只用大写字母、数字和下划线'), nameInput];
    else if (same) {
      msg = same.removed ? t('{name} 标了删除，点「撤销删除」把它恢复', { name }) : t('已经有 {name} 了', { name });
      bad = nameInput;
    } else if (kept().length >= VPC_MAX) [msg, bad] = [t('最多 {n} 个网络', { n: VPC_MAX }), nameInput];
    else if (!rawTarget) [msg, bad] = [t('填上目标'), targetInput];
    else if (!target) [msg, bad] = [t('目标格式不对：写 cf1:network、cf1:vnet:<ID> 或隧道 ID'), targetInput];
    nameInput.classList.toggle('is-invalid', bad === nameInput);
    targetInput.classList.toggle('is-invalid', bad === targetInput);
    if (msg) {
      addErr.show(msg);
      bad.focus();
      return;
    }
    rows.push({ name, target, orig: null, machines: [], live: true, added: true, removed: false });
    nameInput.value = '';
    targetInput.value = '';
    closeAdd();
    afterEdit();
  }

  function removeRow(r) {
    if (saving || reason()) return;
    if (r.added) rows = rows.filter((x) => x !== r);
    else r.removed = true;
    afterEdit();
  }

  function undo() {
    if (saving) return;
    rows = fromServer();
    closeAdd();
    afterEdit();
  }

  /** 页面上的列表改了：上次保存失败的报错已经不对应现在的列表，收起来再重画 */
  function afterEdit() {
    errSlot.hide();
    paint();
  }

  /** 改目标：弹窗里说清楚换目标等于换网络，改完先记在页面上 */
  function editTarget(r) {
    if (saving || reason() || r.removed) return;
    const input = h('input', {
      id: 'vpc-edit-target',
      class: 'input mono',
      value: r.target || '',
      autocomplete: 'off',
      autocapitalize: 'off',
      spellcheck: 'false',
    });
    const err = alertSlot({ field: true });
    const apply = () => {
      const v = normalizeTarget(input.value);
      if (!v) {
        input.classList.add('is-invalid');
        err.show(input.value.trim() ? t('目标格式不对：写 cf1:network、cf1:vnet:<ID> 或隧道 ID') : t('填上目标'));
        input.focus();
        return;
      }
      r.target = v;
      modal.close();
      afterEdit();
    };
    input.addEventListener('input', () => input.classList.remove('is-invalid'));
    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        apply();
      }
    });
    const modal = openModal({
      title: t('改 {name} 的目标', { name: r.name }),
      size: 'sm',
      body: h(
        'div',
        { class: 'stack-md' },
        h(
          'p',
          { class: 'confirm-message' },
          t('修改目标会切换底层网络，使用该网络的机器将连向新目标；已登记的主机指纹仍会拦截错连。'),
        ),
        r.machines.length
          ? h(
              'div',
              { class: 'vpc-modal-machines' },
              h('span', { class: 'field-hint' }, t('在用的机器')),
              tagList(r.machines, (m) => h('span', { class: 'tag' }, m), { max: 8 }),
            )
          : null,
        h(
          'div',
          { class: 'field' },
          h('span', { class: 'label-with-tip' }, h('label', { class: 'field-label', for: 'vpc-edit-target' }, t('目标')), infoTip(vpcTargetTip)),
          input,
          err,
          h('p', { class: 'field-hint' }, t('改完点「保存」才生效。')),
        ),
      ),
      footer: [
        h('button', { type: 'button', class: 'btn btn-secondary', onClick: () => modal.close() }, t('取消')),
        h('button', { type: 'button', class: 'btn btn-primary', onClick: apply }, t('改目标')),
      ],
    });
  }

  /**
   * 保存：整个列表连同上次读到的绑定（base）提交，网关先写审计再调 Cloudflare API。
   * 失败时报错留在卡片里，改动不丢，不自动重试
   */
  async function save() {
    if (saving || reason() || unknownResult || !dirty()) return;
    const list = kept().map(({ name, target }) => ({ name, target }));
    closeAdd();
    saving = true;
    const done = busyAfter(saveBtn, t('保存中…'));
    paint({ animate: false });
    let next = null;
    let failed = null;
    try {
      next = await putVpc(list, baseList());
    } catch (err) {
      failed = err;
    }
    await done();
    saving = false;
    if (!ctx.isCurrent()) return;
    if (failed) {
      showSaveError(failed);
      paint({ animate: false });
      return;
    }
    errSlot.hide();
    setData(next);
    toast(t('已保存，新版本几秒后生效'), 'success');
  }

  /** 重新应用：把上次在网页上保存的列表原样再提交一次。被别人改过、结果未知时关掉确认框，报错放到卡片上 */
  async function reapply() {
    if (saving || reason() || unknownResult || dirty() || !Array.isArray(vpc?.saved)) return;
    const list = vpc.saved.map(({ name, target }) => ({ name, target }));
    const base = baseList();
    let next = null;
    let late = null;
    const ok = await confirmModal({
      title: t('重新应用？'),
      message: t('按上次在网页上保存的列表重新设置，网关会部署一个新版本，几秒后生效。现在生效、但不在列表里的网络会被去掉。'),
      detail: list.length ? list.map((b) => h('div', null, `${b.name} → ${b.target}`)) : t('列表是空的，会去掉所有 VPC 网络。'),
      confirmText: t('重新应用'),
      onConfirm: async () => {
        try {
          next = await putVpc(list, base);
        } catch (err) {
          if (!isStaleOrUnknown(err)) throw err;
          late = err;
        }
      },
    });
    if (!ctx.isCurrent()) return;
    if (late) {
      showSaveError(late);
      paint({ animate: false });
      return;
    }
    if (!ok || !next) return;
    errSlot.hide();
    setData(next);
    toast(t('已重新应用，新版本几秒后生效'), 'success');
  }

  const reload = loadInto(listWrap, {
    load: () => {
      const p = firstLoad || getVpc();
      firstLoad = null;
      return p;
    },
    render: (data) => {
      // 新数据到了，上次保存的报错（包括「被改过」「结果未知」）都过时了
      errSlot.hide();
      setData(data, { animate: false });
      return content;
    },
    isCurrent: ctx.isCurrent,
    lock: refreshBtn,
  });
  reload();
  // 用户名映射改了：「上次应用」里的身份跟着换
  card.repaint = () => {
    if (vpc) paint({ animate: false });
  };
  return card;
}

export function renderSettings(container, ctx) {
  clear(container);
  container.appendChild(
    h('div', { class: 'page-header' }, h('div', { class: 'page-title-wrap' }, h('h1', { class: 'page-title' }, t('设置')))),
  );
  const wrap = h('div', null);
  container.appendChild(wrap);

  // VPC 网络卡片的数据和设置一起发出去，卡片跟着设置一起出来；它读不出来只影响那一块
  let vpcFirst = getVpc();
  vpcFirst.catch(() => {});

  let settings = null;
  let saving = false;

  // ---------- 审计记录 ----------
  const retentionSelect = h('select', { id: 'set-retention', class: 'select', onChange: () => onRetentionChange() });
  const pruneEl = h('dd', null);
  const changedEl = h('dd', null);

  const archiveSwitch = switchControl('setAuditArchive', 'set-archive-label', (on) => onArchiveChange(on));

  // ---------- 命令输出和终端录像 ----------
  const outputBadge = h('span', { class: 'set-state' });
  const outputSwitch = switchControl('setExecOutput', 'set-output-label', (on) => onOutputChange(on));
  const recordingSwitch = switchControl('setRecording', 'set-recording-label', (on) => onRecordingChange(on));
  const outputSelect = h('select', { id: 'set-output-retention', class: 'select', onChange: () => onOutputRetentionChange() });
  const outputPruneEl = h('dd', null);
  const recordingPruneEl = h('dd', null);
  const outputPurgeBtn = h(
    'button',
    { type: 'button', class: 'btn btn-danger-outline btn-sm', onClick: () => onPurgeOutputs() },
    svgIcon('trash', 14),
    t('删除全部…'),
  );
  const outputBody = h('div', { class: 'card-body set-body' });
  let outputRetentionBox = null;
  // 这一页上开过留存或录像：停用后期限那一行也留着，管理员可以缩短期限，让存过的早点删掉
  let outputEverOn = false;
  /** 网关还没有录像这几个字段时按「没开、没清理过」算 */
  const recordingOn = (s) => Boolean(s.recording);
  const recordingPrune = (s) => s.recordingLastPrune || null;
  /** 开着留存或录像，或者可能还有存过的（以前开过、清理跑过）时显示保留期限 */
  const outputRetentionVisible = (s) =>
    s.archiveBucket &&
    (s.execOutput || recordingOn(s) || outputEverOn || s.execOutputLastPrune !== null || recordingPrune(s) !== null);

  // ---------- 身份别名 ----------
  const aliasWrap = h('div', null);
  const aliasAddBtn = h(
    'button',
    { type: 'button', class: 'btn btn-secondary btn-sm', 'data-alias-action': 'add', onClick: () => openAliasModal(null) },
    svgIcon('plus', 14),
    t('添加别名'),
  );
  const aliasList = () => (Array.isArray(settings?.actorAliases) ? settings.actorAliases : []);
  let vpcSection = null;

  const controls = [retentionSelect, outputSelect, outputPurgeBtn, aliasAddBtn];
  function lock(on) {
    saving = on;
    for (const el of controls) el.disabled = on;
    archiveSwitch.lock(on || !settings.archiveBucket);
    // 没配桶时一般锁住；但以前开过（去掉绑定前的值还在）时让人能关掉，免得重新配桶后悄悄恢复保存
    outputSwitch.lock(on || (!settings.archiveBucket && !settings.execOutput));
    recordingSwitch.lock(on || (!settings.archiveBucket && !recordingOn(settings)));
  }

  /** 改一项设置：期间锁住所有控件，成功后按返回的设置重画，失败恢复原样 */
  async function save(patch, okMessage) {
    lock(true);
    try {
      settings = await updateSettings(patch);
      if (!ctx.isCurrent()) return;
      toast(okMessage, 'success');
    } catch (err) {
      toast(err?.message || t('保存失败'), 'error');
    } finally {
      if (ctx.isCurrent()) {
        lock(false);
        paint();
      }
    }
  }

  function badge(el, state) {
    clear(el);
    el.appendChild(
      state === 'on'
        ? h('span', { class: 'badge badge-success' }, t('已启用'))
        : h('span', { class: 'badge badge-neutral' }, state === 'off' ? t('已停用') : t('未配置')),
    );
  }

  function fillSelect(select, presets, days, defaultDays, allowForever) {
    clear(select);
    const values = [...presets];
    if (days !== null && !values.includes(days)) values.push(days);
    values.sort((a, b) => a - b);
    for (const v of values) {
      select.appendChild(h('option', { value: String(v) }, v === defaultDays ? t('{n} 天（默认）', { n: v }) : t('{n} 天', { n: v })));
    }
    if (allowForever) select.appendChild(h('option', { value: 'off' }, t('永久保留')));
    select.value = days === null ? 'off' : String(days);
  }

  /** 控件和状态都按 settings 重画（不重建节点，开关的滑块、展开收起才有过渡） */
  function paint() {
    const s = settings;
    fillSelect(retentionSelect, RETENTION_PRESETS, s.auditRetentionDays, 90, true);
    renderLastPrune(pruneEl, s);
    if (s.updatedAt) {
      changedEl.replaceChildren(
        ...richText(t('{time}，{by}'), { time: stamp(s.updatedAt), by: s.updatedBy ? actorLabel(s.updatedBy) : '-' }),
      );
    }
    else changedEl.textContent = t('没改过（默认 90 天）');

    archiveSwitch.set(s.archiveBucket && s.auditArchive);

    badge(outputBadge, !s.archiveBucket ? 'none' : s.execOutput || recordingOn(s) ? 'on' : 'off');
    outputSwitch.set(s.execOutput);
    recordingSwitch.set(recordingOn(s));
    fillSelect(outputSelect, OUTPUT_RETENTION_PRESETS, s.execOutputRetentionDays, 30, false);
    if (s.execOutput || recordingOn(s)) outputEverOn = true;
    renderOutputPrune(outputPruneEl, s.execOutputLastPrune);
    renderOutputPrune(recordingPruneEl, recordingPrune(s), true);
    if (outputRetentionBox) outputRetentionBox.setOpen(outputRetentionVisible(s));
    paintAliases();
    lock(saving);
  }

  function paintAliases() {
    const list = aliasList();
    aliasWrap.replaceChildren(
      list.length
        ? h(
            'div',
            { class: 'table-wrap' },
            h(
              'table',
              { class: 'data-table alias-table' },
              h(
                'thead',
                null,
                h(
                  'tr',
                  null,
                  h('th', null, t('身份')),
                  h('th', null, t('显示名')),
                  h('th', { class: 'cell-actions' }, h('span', { class: 'sr-only' }, t('操作'))),
                ),
              ),
              h(
                'tbody',
                null,
                list.map((a) =>
                  h(
                    'tr',
                    { dataset: { rowKey: a.identity } },
                    h('td', { dataset: { label: t('身份') }, class: 'mono alias-identity' }, a.identity),
                    h('td', { dataset: { label: t('显示名') }, class: 'alias-name' }, a.name),
                    h(
                      'td',
                      { class: 'cell-actions' },
                      h(
                        'div',
                        { class: 'row-actions' },
                        iconButton('edit', t('编辑'), () => openAliasModal(a)),
                        iconButton('trash', t('删除'), () => removeAlias(a), { tone: 'danger' }),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          )
        : renderEmpty(t('还没有身份别名'), null, null, 'token'),
    );
  }

  /** 整份提交用户名映射。存好以后页面上的身份当场按新的显示（侧边栏里自己的名字、这一页上的「谁改的」） */
  async function putAliases(next) {
    settings = await updateSettings({ actorAliases: next });
    setActorAliases(settings.actorAliases);
    if (!ctx.isCurrent()) return;
    ctx.refreshUser?.();
    paint();
    vpcSection?.repaint?.();
  }

  /** 添加（entry 为 null）或修改一条映射；网关的校验报错留在弹窗里 */
  function openAliasModal(entry) {
    const errBox = alertSlot();
    const idInput = h('input', {
      id: 'alias-identity',
      type: 'text',
      class: 'input mono',
      placeholder: 'alice@example.com',
      autocomplete: 'off',
      autocapitalize: 'off',
      spellcheck: 'false',
      maxlength: '128',
    });
    const nameInput = h('input', {
      id: 'alias-name',
      type: 'text',
      class: 'input',
      placeholder: t('例如 小王、CI'),
      autocomplete: 'off',
      maxlength: '32',
    });
    const mine = ctx.user?.sso && typeof ctx.user.name === 'string' ? ctx.user.name.toLowerCase() : '';
    if (entry) {
      idInput.value = entry.identity;
      nameInput.value = entry.name;
    } else if (mine && !aliasList().some((a) => a.identity === mine)) {
      // 自己是经 Access 登录的、还没起过名字：先把自己的邮箱填上
      idInput.value = mine;
    }
    const submitBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, t('保存'));
    const cancelBtn = h('button', { type: 'button', class: 'btn btn-secondary', onClick: () => modal.close() }, t('取消'));
    const form = h(
      'form',
      {
        class: 'stack-md',
        novalidate: true,
        onSubmit: async (e) => {
          e.preventDefault();
          const identity = idInput.value.trim().toLowerCase();
          const name = nameInput.value.trim();
          if (!identity || !name) {
            errBox.show(t('身份和显示名都要填'));
            return;
          }
          const rest = aliasList().filter((a) => a.identity !== entry?.identity);
          if (rest.some((a) => a.identity === identity)) {
            errBox.show(t('{identity} 已有别名，请直接编辑原条目', { identity }));
            return;
          }
          modal.setBusy(true);
          cancelBtn.disabled = true;
          const done = busyAfter(submitBtn, t('保存中…'));
          try {
            await putAliases([...rest, { identity, name }]);
            await done();
            modal.close();
            toast(t('已设置：{identity} → {name}', { identity, name }), 'success');
          } catch (err) {
            await done();
            errBox.show(err?.message || t('保存失败'));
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
        withTip(
          h('label', { class: 'field-label', for: 'alias-identity' }, t('身份')),
          t('Cloudflare Access 邮箱，或以 .access 结尾的服务令牌 ID（审计页悬停 Access 标签可查看），不区分大小写。'),
        ),
        idInput,
      ),
      h('div', { class: 'field' }, h('label', { class: 'field-label', for: 'alias-name' }, t('显示名')), nameInput),
      h('div', { class: 'row-actions', style: { justifyContent: 'flex-end' } }, cancelBtn, submitBtn),
    );
    const modal = openModal({ title: entry ? t('修改身份别名') : t('添加身份别名'), body: form, size: 'md' });
    (idInput.value ? nameInput : idInput).focus();
  }

  async function removeAlias(a) {
    await confirmModal({
      title: t('删除身份别名'),
      message: t('删除后恢复显示原始身份。'),
      detail: `${a.identity} → ${a.name}`,
      confirmText: t('确认删除'),
      danger: true,
      onConfirm: async () => {
        await putAliases(aliasList().filter((x) => x.identity !== a.identity));
        toast(t('已删除 {identity} 的别名', { identity: a.identity }), 'success');
      },
    });
  }

  async function onRetentionChange() {
    if (saving || !settings) return;
    const prev = settings.auditRetentionDays;
    const next = retentionSelect.value === 'off' ? null : Number(retentionSelect.value);
    if (next === prev) return;
    if (isShorter(next, prev)) {
      // 输出和录像不比审计记录留得更久：可能还有存过的、新期限又比它们现在的期限短时，一并说明
      const outputs =
        (settings.execOutput || recordingOn(settings) || settings.execOutputLastPrune !== null || recordingPrune(settings) !== null) &&
        next < settings.execOutputEffectiveDays;
      const message = settings.auditArchiveEnabled
        ? outputs
          ? t('改成 {n} 天后，下次清理会把 {n} 天前的审计记录归档到 R2 再从数据库删除；同一时间之前留存的命令输出和终端录像直接删除，找不回来。', { n: next })
          : t('改成 {n} 天后，下次清理会把 {n} 天前的审计记录归档到 R2 再从数据库删除。', { n: next })
        : outputs
          ? t('改成 {n} 天后，下次清理会删除 {n} 天前的审计记录、留存的命令输出和终端录像，删掉的找不回来。', { n: next })
          : t('改成 {n} 天后，下次清理会删除 {n} 天前的审计记录，删掉的找不回来。', { n: next });
      const ok = await confirmModal({
        title: t('缩短保留期限？'),
        message,
        confirmText: t('改成 {n} 天', { n: next }),
        danger: true,
      });
      if (!ok) return paint();
    }
    await save({ auditRetentionDays: next }, next === null ? t('审计记录改为永久保留') : t('审计记录改为保留 {n} 天', { n: next }));
  }

  async function onArchiveChange(on) {
    if (saving || !settings || on === settings.auditArchive) return;
    if (!on) {
      const ok = await confirmModal({
        title: t('停用审计归档？'),
        message: t('停用后，超过保留期限的审计记录清理时直接删除，删掉的找不回来。已经归档的文件还在，照样能下载。'),
        confirmText: t('停用归档'),
        danger: true,
      });
      if (!ok) return paint();
    }
    await save({ auditArchive: on }, on ? t('审计归档已启用') : t('审计归档已停用'));
  }

  async function onOutputChange(on) {
    if (saving || !settings || on === settings.execOutput) return;
    if (on) {
      const ok = await confirmModal({
        title: t('启用命令输出留存？'),
        message: t('启用后，每条命令的输出会加密存进 R2 桶，管理员能在审计页查看。输出按原样保存，不打码，里面可能有密码、密钥之类的内容。'),
        confirmText: t('启用留存'),
      });
      if (!ok) return paint();
    }
    await save({ execOutput: on }, on ? t('命令输出留存已启用') : t('命令输出留存已停用，存过的输出到期后删除'));
  }

  async function onRecordingChange(on) {
    if (saving || !settings || on === recordingOn(settings)) return;
    if (on) {
      const ok = await confirmModal({
        title: t('启用终端录像？'),
        message: t('启用后，网页终端的输出会加密存进 R2 桶，管理员能在审计页回放。录像按原样保存，不打码，屏幕上出现过的密码、密钥都会录进去。'),
        confirmText: t('启用录像'),
      });
      if (!ok) return paint();
    }
    await save({ recording: on }, on ? t('终端录像已启用，之后打开的终端开始录') : t('终端录像已停用，录好的到期后删除'));
  }

  async function onOutputRetentionChange() {
    if (saving || !settings) return;
    const prev = settings.execOutputRetentionDays;
    const next = Number(outputSelect.value);
    if (next === prev) return;
    if (isShorter(next, prev)) {
      const ok = await confirmModal({
        title: t('缩短保留期限？'),
        message: t('改成 {n} 天后，下次清理会删除 {n} 天前的命令输出和终端录像，删掉的找不回来。', { n: next }),
        confirmText: t('改成 {n} 天', { n: next }),
        danger: true,
      });
      if (!ok) return paint();
    }
    await save({ execOutputRetentionDays: next }, t('命令输出和录像改为保留 {n} 天', { n: next }));
  }

  /** 删除全部留存的输出和录像：网关先写审计再删；失败时报错留在确认框里 */
  async function onPurgeOutputs() {
    if (saving || !settings) return;
    let result = null;
    const ok = await confirmModal({
      title: t('删除全部已存的输出和录像？'),
      message: t('R2 里存下的命令输出和终端录像全部删除，审计记录本身留着。删掉的找不回来。'),
      confirmText: t('全部删除'),
      danger: true,
      onConfirm: async () => {
        lock(true);
        try {
          result = await purgeExecOutputs();
        } finally {
          if (ctx.isCurrent()) lock(false);
        }
      },
    });
    if (!ok || !result || !ctx.isCurrent()) return;
    settings = result.settings;
    const n = Number(result.deleted) || 0;
    const m = Number(result.recordingsDeleted) || 0;
    toast(
      result.more || result.recordingsMore
        ? t('已删除命令输出 {n} 份、终端录像 {m} 段，还有没删完的，再点一次接着删', { n, m })
        : t('已删除命令输出 {n} 份、终端录像 {m} 段', { n, m }),
      'success',
    );
    paint();
  }

  /** 保留期限的说明（命令输出和终端录像共用一个期限）：跟着当前设置变，显示的时候才算 */
  function outputRetentionText() {
    const s = settings;
    if (!s.execOutput && !recordingOn(s)) {
      return t('留存和录像都已停用，不再保存新的。存过的照样按期限清理：每天北京时间 03:00 删除超过 {n} 天的。', { n: s.execOutputEffectiveDays });
    }
    return s.execOutputEffectiveDays < s.execOutputRetentionDays
      ? t('命令输出和终端录像共用这个期限，超过的每天北京时间 03:00 删除。审计记录只保留 {n} 天，它们不会比审计记录留得更久，所以也按 {n} 天清理。', {
          n: s.execOutputEffectiveDays,
        })
      : t('命令输出和终端录像共用这个期限，超过的每天北京时间 03:00 删除，审计记录本身留着。');
  }

  /** 终端录像那一行的说明 */
  function recordingTipText() {
    if (!settings.archiveBucket) {
      return bucketNote(t('未绑定 R2 桶 {binding}。请在 {config} 中配置 {r2} 并重新部署（见 {doc}）。'));
    }
    const max = Number(settings.recordingMaxBytes) > 0 ? Number(settings.recordingMaxBytes) : 8 * 1024 * 1024;
    return [
      h('p', null, t('启用后录制之后新开的网页终端输出和窗口变化（不录按键），在审计页回放。')),
      h(
        'p',
        null,
        t('仅管理员可见，每次打开记审计；单段上限压缩后 {size}，超限或写入失败不影响终端使用。', {
          size: formatBytes(max).replace('.0 ', ' '),
        }),
      ),
    ];
  }

  /** 搭好三块（只在加载完成时搭一次），内容交给 paint() */
  function build() {
    const s = settings;
    // 保留期限和归档在一块：「上次清理」里已经写了归档了多少，不另起一行
    const auditCard = h(
      'section',
      { class: 'card' },
      h('div', { class: 'card-header' }, h('h2', { class: 'card-title' }, t('审计记录'))),
      h(
        'div',
        { class: 'card-body set-body' },
        settingRow(t('保留期限'), retentionSelect, {
          labelFor: 'set-retention',
          tip: () =>
            t('每天北京时间 03:00 清理超期记录（含终端子记录），单次最多 {n} 条，积压分日清理。', {
              n: settings.auditPruneMax,
            }),
        }),
        settingRow(t('归档到 R2'), archiveSwitch, {
          labelId: 'set-archive-label',
          tip: () =>
            settings.archiveBucket
              ? t('启用时，清理前先把超过期限的记录压缩存进 R2 桶，存好了再从数据库删除；停用时直接删除。')
              : bucketNote(t('未绑定 R2 桶 {binding}。请在 {config} 中配置 {r2} 并重新部署（见 {doc}）。')),
          note: s.archiveBucket ? null : h('p', { class: 'field-hint' }, t('未配置 R2 桶，超期记录直接删除。')),
        }),
        h(
          'div',
          { class: 'set-foot-row' },
          statusLine([
            [t('上次清理'), pruneEl],
            [t('上次修改'), changedEl],
          ]),
          s.archiveBucket
            ? h(
                'button',
                { type: 'button', class: 'btn btn-secondary btn-sm', onClick: () => openArchivesModal() },
                svgIcon('audit', 14),
                t('查看归档文件'),
              )
            : null,
        ),
      ),
    );

    // 存过东西（开着，或以前开过、清理跑过）才有期限可改、有东西可删
    outputRetentionBox = collapsible(
      [
        settingRow(t('保留期限'), outputSelect, { labelFor: 'set-output-retention', tip: outputRetentionText }),
        settingRow(t('删除全部输出和录像'), outputPurgeBtn, {
          danger: true,
          note: h('p', { class: 'field-hint' }, t('马上删掉已经存下的全部命令输出和终端录像，删了不能恢复。审计记录不受影响。')),
        }),
      ],
      { open: outputRetentionVisible(s) },
    );
    clear(outputBody);
    outputBody.append(
      settingRow(t('保存命令的输出'), outputSwitch, {
        labelId: 'set-output-label',
        tip: () =>
          settings.archiveBucket
            ? [
                h('p', null, t('启用后加密保存命令面板、cfssh 和 MCP 执行的 stdout / stderr，在审计页查看（不含终端和文件传输）。')),
                h(
                  'p',
                  null,
                  t('仅管理员可见，每次查看记审计；单条上限压缩后 {size}，超限仅留头尾。', {
                    // 256.0 KiB 写成 256 KiB
                    size: formatBytes(settings.execOutputMaxBytes).replace('.0 ', ' '),
                  }),
                ),
              ]
            : bucketNote(t('未绑定 R2 桶 {binding}。请在 {config} 中配置 {r2} 并重新部署（见 {doc}）。')),
        // 输出不打码这一点要一直看得见
        note: s.archiveBucket ? h('p', { class: 'field-hint is-warn' }, t('输出不打码，可能带着密码和密钥。')) : null,
      }),
      settingRow(t('录制网页终端'), recordingSwitch, {
        labelId: 'set-recording-label',
        tip: recordingTipText,
        note: s.archiveBucket ? h('p', { class: 'field-hint is-warn' }, t('录像不打码，屏幕上出现过的密码和密钥都会录进去。')) : null,
      }),
      outputRetentionBox,
      statusLine([
        [t('上次清理输出'), outputPruneEl],
        [t('上次清理录像'), recordingPruneEl],
      ]),
    );
    const outputCard = h(
      'section',
      { class: 'card' },
      h('div', { class: 'card-header' }, h('h2', { class: 'card-title' }, t('命令输出和终端录像')), outputBadge),
      outputBody,
    );

    const aliasCard = h(
      'section',
      { class: 'card alias-card', id: 'settings-aliases' },
      h(
        'div',
        { class: 'card-header' },
        withTip(
          h('h2', { class: 'card-title' }, t('身份别名')),
          t('把 Cloudflare Access 邮箱或服务令牌 ID 显示为易读的名称，悬停可看原身份；仅影响页面展示，审计、筛选和导出保留原值。'),
        ),
        aliasAddBtn,
      ),
      aliasWrap,
    );

    paint();
    vpcSection = vpcCard(ctx, vpcFirst);
    vpcFirst = null;
    return h('div', { class: 'stack-lg settings-stack' }, auditCard, outputCard, aliasCard, vpcSection);
  }

  loadInto(wrap, {
    load: () => getSettings(),
    render: (data) => {
      settings = data;
      return build();
    },
    isCurrent: ctx.isCurrent,
    card: true,
  })();
}
