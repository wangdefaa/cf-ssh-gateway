// API Token 管理页：查看、签发（仅展示一次明文）、修改范围（能访问的机器、命令黑白名单）、有效期和次数上限、吊销。
// 页面下半是 OAuth 授权（claude.ai 这类客户端经授权页连上来的）：查看、吊销

import { actorLabel, actorText } from '../actor.js';
import {
  createToken,
  deleteOAuthGrant,
  deleteToken,
  listConnections,
  listOAuthGrants,
  listTokens,
  revokeOAuthGrant,
  revokeToken,
  updateToken,
} from '../api.js';
import {
  alertSlot,
  appendCommonBlacklist,
  busyAfter,
  clear,
  collapsible,
  confirmModal,
  copyButton,
  formatTime,
  h,
  iconButton,
  infoTip,
  loadInto,
  openModal,
  pageState,
  pager,
  regexListField,
  regexListHint,
  renderEmpty,
  svgIcon,
  tagList,
  toast,
  withTip,
} from '../dom.js';
import { locale, t } from '../i18n.js';

export const INVALID_TOKEN_NAME_RE = /[\u0000-\u001f\u007f\s()/@]/;

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;
/** 和网关一致：有效期最长 3650 天，次数上限 1–1000000 */
export const MAX_TTL_DAYS = 3650;
const MAX_USES = 1_000_000;
export const EXPIRY_PRESETS = { '1d': DAY, '7d': 7 * DAY, '30d': 30 * DAY, '90d': 90 * DAY };

/** 令牌现在的状态：已吊销 > 已过期 > 次数已用完 > 有效 */
function tokenState(tok, now = Date.now()) {
  if (tok.revokedAt) return 'revoked';
  if (typeof tok.expiresAt === 'number' && tok.expiresAt <= now) return 'expired';
  if (typeof tok.maxUses === 'number' && (tok.useCount ?? 0) >= tok.maxUses) return 'exhausted';
  return 'active';
}

/** 相对时间：3 天后、2 小时前（按界面语言） */
export function relTime(ts, now = Date.now()) {
  const diff = ts - now;
  const abs = Math.abs(diff);
  let rtf;
  try {
    rtf = new Intl.RelativeTimeFormat(locale, { numeric: 'auto' });
  } catch {
    return formatTime(ts);
  }
  for (const [unit, ms] of [
    ['year', 365 * DAY],
    ['month', 30 * DAY],
    ['day', DAY],
    ['hour', HOUR],
    ['minute', MINUTE],
  ]) {
    if (abs >= ms) return rtf.format(Math.round(diff / ms), unit);
  }
  return rtf.format(Math.round(diff / 1000), 'second');
}

/** 毫秒转 datetime-local 的值（本地时间，精确到分钟） */
export function toLocalInput(ms) {
  const d = new Date(ms);
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

function renderStatus(tok) {
  const state = tokenState(tok);
  if (state === 'revoked') return h('span', { class: 'badge badge-danger', dataset: { tip: formatTime(tok.revokedAt) } }, t('已吊销'));
  if (state === 'expired') return h('span', { class: 'badge badge-warning', dataset: { tip: formatTime(tok.expiresAt) } }, t('已过期'));
  if (state === 'exhausted') return h('span', { class: 'badge badge-warning' }, t('次数已用完'));
  return h('span', { class: 'badge badge-success' }, t('有效'));
}

/** 「到期」一格：永不过期，或相对时间（悬停看具体时间） */
function renderExpiry(tok) {
  if (tok.source === 'secret') return h('span', { class: 'text-subtle' }, '—');
  if (typeof tok.expiresAt !== 'number') return h('span', { class: 'text-subtle' }, t('永不过期'));
  const past = tok.expiresAt <= Date.now();
  return h(
    'span',
    { class: ['token-expiry', past ? 'is-past' : ''], tabindex: '0', dataset: { tip: formatTime(tok.expiresAt) } },
    relTime(tok.expiresAt),
  );
}

/** 「用量」一格：12 / 100，或不限时 12 次 */
function renderUsage(tok) {
  if (tok.source === 'secret') return h('span', { class: 'text-subtle' }, '—');
  const used = Number(tok.useCount) || 0;
  if (typeof tok.maxUses !== 'number') return h('span', { class: 'mono' }, t('{n} 次', { n: used }));
  return h('span', { class: ['mono', used >= tok.maxUses ? 'token-usage-full' : ''] }, `${used} / ${tok.maxUses}`);
}

export function parseRegexLines(text) {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

export function validateRegexLines(lines) {
  for (let i = 0; i < lines.length; i++) {
    try {
      new RegExp(lines[i]);
    } catch (e) {
      return t('第 {index} 条正则「{pattern}」无效：{error}', { index: i + 1, pattern: lines[i], error: e.message });
    }
  }
  return null;
}

const sameList = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/** 机器范围是否相同：null（全部）只和 null 相同，数组不看顺序 */
function sameConns(a, b) {
  if (a === null || b === null) return a === b;
  return a.length === b.length && a.every((x) => b.includes(x));
}

/** 列表里的「范围」一格：全部机器 / 机器名标签，有命令名单时带一个小标记 */
function renderScope(tok) {
  const conns = Array.isArray(tok.connections) ? tok.connections : null;
  const wl = Array.isArray(tok.commandWhitelist) ? tok.commandWhitelist.length : 0;
  const bl = Array.isArray(tok.commandBlacklist) ? tok.commandBlacklist.length : 0;
  let where;
  if (conns === null) where = h('span', { class: 'text-subtle' }, t('全部机器'));
  else if (conns.length === 0) where = h('span', { class: 'badge badge-warning' }, t('无机器'));
  else {
    where = tagList(conns, (m) => h('a', { href: `#/machines/${encodeURIComponent(m)}`, class: 'tag' }, m), { max: 3 });
  }
  const policy = [wl ? t('白名单 {n}', { n: wl }) : '', bl ? t('黑名单 {n}', { n: bl }) : ''].filter(Boolean).join(' · ');
  return h(
    'div',
    { class: 'token-scope' },
    where,
    policy ? h('span', { class: 'with-icon small text-subtle nowrap' }, svgIcon('filter', 13), policy) : null,
  );
}

export function renderTokens(container, ctx) {
  clear(container);

  let tokens = [];
  let machines = [];
  const paging = pageState();
  const listWrap = h('div', null);

  const refreshBtn = iconButton('refresh', t('刷新'), () => Promise.all([loadTokens(), loadGrants()]), { bordered: true });

  const createBtn = h(
    'button',
    { type: 'button', class: 'btn btn-primary', onClick: () => openTokenModal() },
    svgIcon('plus', 14),
    t('签发'),
  );

  const countEl = h('span', { class: 'page-count' }, '');
  container.appendChild(
    h(
      'div',
      { class: 'page-header' },
      h('div', { class: 'page-title-wrap' }, h('h1', { class: 'page-title' }, t('令牌')), countEl),
      h('div', { class: 'page-actions' }, refreshBtn, createBtn),
    ),
  );
  container.appendChild(listWrap);

  function openTokenCreatedModal(res) {
    const origin = location.origin;
    const cliCmd = `cfssh init --url ${origin} --token-stdin`;
    const mcpCmd = `claude mcp add --transport http cf-ssh ${origin}/mcp --header "Authorization: Bearer ${res.token}"`;
    // claude.ai 的请求头输入框会吞掉手敲的结尾空格，给一整串直接粘
    const authHeader = `Bearer ${res.token}`;

    const closeBtn = h(
      'button',
      { type: 'button', class: 'btn btn-primary', onClick: () => modal.close() },
      t('已保存'),
    );

    const modal = openModal({
      title: t('已签发 {name}', { name: res.name }),
      body: h(
        'div',
        { class: 'stack-md' },
        h(
          'div',
          { class: 'alert alert-warning' },
          h('div', { class: 'alert-title' }, t('只显示这一次，关闭后找不回')),
        ),
        h(
          'div',
          { class: 'field' },
          h('label', { class: 'field-label' }, t('令牌内容')),
          h(
            'div',
            { class: 'code-copy-box' },
            h('code', { class: 'mono break-all' }, res.token),
            copyButton(res.token, t('复制令牌'), t('已复制令牌')),
          ),
        ),
        h(
          'div',
          { class: 'callout' },
          h('div', { class: 'callout-label' }, t('命令行（令牌从标准输入传入）')),
          h(
            'div',
            { class: 'code-copy-box' },
            h('code', { class: 'mono' }, cliCmd),
            copyButton(cliCmd, t('复制命令'), t('已复制')),
          ),
        ),
        h(
          'div',
          { class: 'callout' },
          h('div', { class: 'callout-label' }, 'Claude MCP'),
          h(
            'div',
            { class: 'code-copy-box' },
            h('code', { class: 'mono' }, mcpCmd),
            copyButton(mcpCmd, t('复制命令'), t('已复制')),
          ),
        ),
        h(
          'div',
          { class: 'callout' },
          h(
            'div',
            { class: 'callout-label label-with-tip' },
            t('Authorization 请求头（claude.ai）'),
            infoTip(
              t(
                '只适合个人账号：claude.ai 自定义连接器选 No sign-in，在 Request headers 添加 authorization 并整串粘贴（先敲 Bearer 再粘令牌，空格会被吞掉）。Team / Enterprise 组织里请求头全组织共用，成员都能用这个令牌，要改用 OAuth（见说明页）。',
              ),
            ),
          ),
          h(
            'div',
            { class: 'code-copy-box' },
            h('code', { class: 'mono break-all' }, authHeader),
            copyButton(authHeader, t('复制'), t('已复制')),
          ),
        ),
      ),
      footer: [closeBtn],
      size: 'lg',
    });
  }

  /** 签发和编辑共用：tok 为空是签发，否则修改它的范围（名字只读） */
  function openTokenModal(tok = null) {
    const isEdit = Boolean(tok);
    const before = {
      connections: isEdit && Array.isArray(tok.connections) ? tok.connections : null,
      commandWhitelist: isEdit && Array.isArray(tok.commandWhitelist) ? tok.commandWhitelist : [],
      commandBlacklist: isEdit && Array.isArray(tok.commandBlacklist) ? tok.commandBlacklist : [],
    };
    let mode = before.connections === null ? 'all' : 'some';
    const known = new Set(machines.map((m) => m.name));
    const selected = new Set((before.connections || []).filter((n) => known.has(n)));
    // 本页机器列表里没有的名字（页面打开后别人新加的机器）原样保留，免得保存时被悄悄移出范围
    const unlisted = (before.connections || []).filter((n) => !known.has(n));
    // 没动过机器选择就不提交 connections
    let connsTouched = false;

    // 报错都用 alertSlot：展开、收起有过渡，不会一下把下面的内容顶下去
    const errBox = alertSlot();
    const fieldErrors = {};
    const errorSlot = (key) => (fieldErrors[key] = alertSlot({ field: true }));

    // 顶部的报错不在这里收：上一次保存失败的报错留到这一次有结果才换
    function clearErrors() {
      for (const el of Object.values(fieldErrors)) el.hide();
      for (const el of form.querySelectorAll('.is-invalid')) el.classList.remove('is-invalid');
    }

    function setFieldError(key, msg, inputEl) {
      fieldErrors[key].show(msg);
      inputEl.classList.add('is-invalid');
    }

    const nameInput = h('input', {
      id: 'token-name',
      type: 'text',
      class: 'input mono',
      value: isEdit ? tok.name : '',
      // 名字签发后不能改；禁用后打开对话框时焦点直接落到下面的选项上
      disabled: isEdit,
      placeholder: t('例如 laptop、claude-mcp'),
      maxlength: '64',
      autocomplete: 'off',
      required: !isEdit,
    });

    // ---- 机器：全部 / 指定 ----
    const pickCount = h('span', { class: 'field-hint' });
    const pickList = h('div', { class: 'conn-picker-list', role: 'group', 'aria-label': t('可访问的机器') });
    const filterInput = h('input', {
      type: 'search',
      class: 'input',
      placeholder: t('筛选'),
      'aria-label': t('筛选机器'),
      onInput: () => paintPicker(),
    });

    function shownMachines() {
      const q = filterInput.value.trim().toLowerCase();
      if (!q) return machines;
      return machines.filter((m) =>
        [m.name, m.host, m.group || '', ...(Array.isArray(m.tags) ? m.tags : [])].some((x) => String(x).toLowerCase().includes(q)),
      );
    }

    function paintCount() {
      const n = selected.size + unlisted.length;
      if (n === 0) {
        pickCount.textContent = t('没选机器，令牌一台都访问不了');
      } else if (unlisted.length > 0) {
        pickCount.textContent = t('已选 {n} 台（含 {unlisted} 台本页未列出，刷新后可见）', { n, unlisted: unlisted.length });
      } else {
        pickCount.textContent = t('已选 {n} 台', { n });
      }
      pickCount.classList.toggle('is-warn', n === 0);
    }

    function paintPicker() {
      const shown = shownMachines();
      // 筛选时列表不缩短，对话框不会跟着输入上下跳
      pickList.style.minHeight = filterInput.value ? `${pickList.offsetHeight}px` : '';
      clear(pickList);
      if (shown.length === 0) {
        pickList.appendChild(h('div', { class: 'conn-picker-empty' }, machines.length ? t('没有匹配的机器') : t('还没有机器')));
      }
      for (const m of shown) {
        pickList.appendChild(
          h(
            'label',
            { class: 'checkbox-row conn-picker-row' },
            h('input', {
              type: 'checkbox',
              checked: selected.has(m.name),
              onChange: (e) => {
                if (e.target.checked) selected.add(m.name);
                else selected.delete(m.name);
                connsTouched = true;
                paintCount();
              },
            }),
            h('span', { class: 'mono' }, m.name),
            h('span', { class: 'conn-picker-host small text-subtle' }, m.group ? `${m.group} · ${m.host}` : m.host),
          ),
        );
      }
      paintCount();
    }

    // 全选 / 清空只作用于当前筛选出来的机器
    function setShown(on) {
      connsTouched = true;
      for (const m of shownMachines()) {
        if (on) selected.add(m.name);
        else selected.delete(m.name);
      }
      paintPicker();
    }

    const picker = h(
      'div',
      { class: ['conn-picker', 'stack-sm'] },
      h(
        'div',
        { class: 'conn-picker-head' },
        h('div', { class: 'toolbar-search' }, svgIcon('search', 15), filterInput),
        h('button', { type: 'button', class: 'btn btn-ghost btn-sm', onClick: () => setShown(true) }, t('全选')),
        h('button', { type: 'button', class: 'btn btn-ghost btn-sm', onClick: () => setShown(false) }, t('清空')),
      ),
      pickList,
      pickCount,
    );

    const pickerBox = collapsible(picker, { open: mode === 'some', flushTop: true });

    function modeRadio(value, label) {
      return h(
        'label',
        { class: 'radio-pill' },
        h('input', {
          type: 'radio',
          name: 'tokenConnMode',
          value,
          checked: mode === value,
          onChange: () => {
            mode = value;
            connsTouched = true;
            pickerBox.setOpen(mode === 'some');
          },
        }),
        label,
      );
    }

    // ---- 命令名单 ----
    const wlInitial = before.commandWhitelist.join('\n');
    const blInitial = before.commandBlacklist.join('\n');
    const wlInput = h('textarea', {
      id: 'token-wl',
      class: 'textarea mono',
      rows: '3',
      value: wlInitial,
      placeholder: '^uptime$',
    });
    const blInput = h('textarea', {
      id: 'token-bl',
      class: 'textarea mono',
      rows: '3',
      value: blInitial,
      placeholder: '^rm\\s',
    });

    const wlField = regexListField({
      id: 'token-wl',
      label: t('白名单'),
      textarea: wlInput,
      hint: regexListHint(t('和机器的名单同时生效，两边都通过才执行；有白名单时文件接口也关闭。')),
      errorEl: errorSlot('wl'),
    });
    const blPresetBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-secondary btn-xs',
        onClick: () => {
          appendCommonBlacklist(blInput);
          blField.setOpen(true);
        },
      },
      t('填入常用规则'),
    );
    const blField = regexListField({
      id: 'token-bl',
      label: t('黑名单'),
      textarea: blInput,
      hint: regexListHint(t('和机器的名单同时生效，两边都通过才执行。')),
      errorEl: errorSlot('bl'),
      action: blPresetBtn,
    });

    // ---- 有效期：永不过期 / 1、7、30、90 天 / 自定义 ----
    // 编辑时有到期时间就显示成自定义，不动就不提交
    const beforeExpiry = isEdit && typeof tok.expiresAt === 'number' ? tok.expiresAt : null;
    const beforeMaxUses = isEdit && typeof tok.maxUses === 'number' ? tok.maxUses : null;
    let expiryTouched = false;
    const expiryInput = h('input', {
      id: 'token-expiry-at',
      type: 'datetime-local',
      class: 'input',
      value: beforeExpiry === null ? '' : toLocalInput(beforeExpiry),
      'aria-label': t('到期时间'),
      onInput: () => (expiryTouched = true),
    });
    const expirySelect = h(
      'select',
      {
        id: 'token-expiry',
        class: 'select',
        onChange: () => {
          expiryTouched = true;
          expiryBox.setOpen(expirySelect.value === 'custom');
          paintExpiryHint();
        },
      },
      [
        ['never', t('永不过期')],
        ['1d', t('1 天')],
        ['7d', t('7 天')],
        ['30d', t('30 天')],
        ['90d', t('90 天')],
        ['custom', t('自定义')],
      ].map(([v, label]) => h('option', { value: v }, label)),
    );
    expirySelect.value = beforeExpiry === null ? 'never' : 'custom';
    /** 跟在控件同一行后面的输入：选到对应项才出现，出现时淡入 */
    const inlineReveal = (node, open) => {
      const box = h('span', { class: 'token-limit-inline' }, node);
      box.hidden = !open;
      box.setOpen = (on) => {
        if (Boolean(on) === !box.hidden) return;
        box.hidden = !on;
        if (!on) return;
        box.classList.remove('swap-in');
        void box.offsetWidth;
        box.classList.add('swap-in');
      };
      return box;
    };
    const expiryBox = inlineReveal(expiryInput, expirySelect.value === 'custom');
    const expiryHint = h('span', { class: 'field-hint' });
    function paintExpiryHint() {
      const v = expirySelect.value;
      if (EXPIRY_PRESETS[v]) {
        expiryHint.textContent = t('到 {time} 为止', { time: formatTime(Date.now() + EXPIRY_PRESETS[v]) });
      } else if (v === 'never') expiryHint.textContent = '';
      else if (beforeExpiry !== null && beforeExpiry <= Date.now() && !expiryTouched) expiryHint.textContent = t('已过期，改到以后的时间就能接着用。');
      else expiryHint.textContent = t('按本机时区填写');
    }
    paintExpiryHint();

    /** 选中的到期时间：null 是永不过期；不合法返回字符串（错误说明） */
    function pickedExpiry() {
      const v = expirySelect.value;
      if (v === 'never') return null;
      if (EXPIRY_PRESETS[v]) return Date.now() + EXPIRY_PRESETS[v];
      const ms = expiryInput.value ? new Date(expiryInput.value).getTime() : NaN;
      if (!Number.isFinite(ms)) return t('请选择到期时间');
      if (ms <= Date.now()) return t('到期时间要晚于现在');
      if (ms > Date.now() + MAX_TTL_DAYS * DAY) return t('有效期最长 {n} 天', { n: MAX_TTL_DAYS });
      return ms;
    }

    // ---- 次数上限：不限 / 限制 ----
    let usesMode = beforeMaxUses === null ? 'unlimited' : 'limit';
    const usesInput = h('input', {
      id: 'token-max-uses',
      type: 'number',
      class: 'input mono',
      min: '1',
      max: String(MAX_USES),
      step: '1',
      inputmode: 'numeric',
      value: beforeMaxUses === null ? '100' : String(beforeMaxUses),
      'aria-label': t('次数上限'),
    });
    const usesBox = inlineReveal([usesInput, h('span', { class: 'token-limit-unit' }, t('次'))], usesMode === 'limit');
    const usesRadio = (value, label) =>
      h(
        'label',
        { class: 'radio-pill' },
        h('input', {
          type: 'radio',
          name: 'tokenUsesMode',
          value,
          checked: usesMode === value,
          onChange: () => {
            usesMode = value;
            usesBox.setOpen(value === 'limit');
          },
        }),
        label,
      );

    /** 选中的次数上限：null 是不限；不合法返回字符串（错误说明） */
    function pickedMaxUses() {
      if (usesMode === 'unlimited') return null;
      const n = Number(usesInput.value);
      if (!Number.isInteger(n) || n < 1 || n > MAX_USES) return t('次数上限要是 1–{max} 的整数', { max: MAX_USES });
      return n;
    }

    const limitFields = h(
      'div',
      { class: 'token-limits' },
      h(
        'div',
        { class: 'field' },
        h(
          'span',
          { class: 'label-with-tip' },
          h('label', { class: 'field-label', for: 'token-expiry' }, t('有效期')),
          infoTip(t('到期后自动失效，可随时回来延长或补设。')),
        ),
        h('div', { class: 'token-limit-row' }, expirySelect, expiryBox),
        expiryHint,
        errorSlot('expiry'),
      ),
      h(
        'div',
        { class: 'field' },
        h(
          'span',
          { class: 'field-label label-with-tip' },
          t('次数上限'),
          infoTip(t('执行命令（含后台命令）、文件操作、登记指纹各计一次，列机器不计；用完后列目录也会被拒。')),
        ),
        h(
          'div',
          { class: 'token-limit-row' },
          h('div', { class: 'radio-group' }, usesRadio('unlimited', t('不限')), usesRadio('limit', t('限制次数'))),
          usesBox,
        ),
        isEdit ? h('span', { class: 'field-hint' }, t('已用 {n} 次', { n: Number(tok.useCount) || 0 })) : null,
        errorSlot('uses'),
      ),
    );

    const submitBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, isEdit ? t('保存') : t('签发'));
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
          clearErrors();
          const name = isEdit ? tok.name : nameInput.value.trim();
          let hasErr = false;
          if (!isEdit) {
            if (!name || name.length > 64) {
              setFieldError('name', t('名字长度须为 1–64 个字符'), nameInput);
              hasErr = true;
            } else if (INVALID_TOKEN_NAME_RE.test(name)) {
              setFieldError('name', t('名字不能包含空白、括号、/、@ 或控制字符'), nameInput);
              hasErr = true;
            }
          }
          const wl = parseRegexLines(wlInput.value);
          const bl = parseRegexLines(blInput.value);
          const wlErr = validateRegexLines(wl);
          if (wlErr) {
            wlField.setOpen(true);
            setFieldError('wl', wlErr, wlInput);
            hasErr = true;
          }
          const blErr = validateRegexLines(bl);
          if (blErr) {
            blField.setOpen(true);
            setFieldError('bl', blErr, blInput);
            hasErr = true;
          }
          const expiresAt = !isEdit || expiryTouched ? pickedExpiry() : beforeExpiry;
          if (typeof expiresAt === 'string') {
            expiryBox.setOpen(expirySelect.value === 'custom');
            setFieldError('expiry', expiresAt, expirySelect.value === 'custom' ? expiryInput : expirySelect);
            hasErr = true;
          }
          const maxUses = pickedMaxUses();
          if (typeof maxUses === 'string') {
            setFieldError('uses', maxUses, usesInput);
            hasErr = true;
          }
          if (hasErr) {
            errBox.hide();
            const firstInvalid = form.querySelector('.is-invalid');
            if (firstInvalid) firstInvalid.focus();
            return;
          }
          // 全部机器是 null；指定机器是数组，一台没选就是空数组（一台都不能访问）
          const connections =
            mode === 'all' ? null : [...machines.map((m) => m.name).filter((n) => selected.has(n)), ...unlisted];

          let patch = null;
          if (isEdit) {
            // 只提交用户动过的字段：文本框原样没改的名单不发，免得按行拆分、去空白后改写了原值
            patch = {};
            if (connsTouched && !sameConns(before.connections, connections)) patch.connections = connections;
            if (wlInput.value !== wlInitial && !sameList(before.commandWhitelist, wl)) patch.commandWhitelist = wl;
            if (blInput.value !== blInitial && !sameList(before.commandBlacklist, bl)) patch.commandBlacklist = bl;
            if (expiryTouched && expiresAt !== beforeExpiry) patch.expiresAt = expiresAt;
            if (maxUses !== beforeMaxUses) patch.maxUses = maxUses;
            if (Object.keys(patch).length === 0) {
              modal.close();
              return;
            }
          }

          modal.setBusy(true);
          // 请求很快时按钮不闪忙碌态；等按钮恢复了再关对话框或者报错
          const done = busyAfter(submitBtn, isEdit ? t('保存中…') : t('签发中…'));
          cancelBtn.disabled = true;
          try {
            if (isEdit) {
              await updateToken(tok.id, patch);
              await done();
              modal.close();
              toast(t('已修改 {name}', { name: tok.name }), 'success');
              await loadTokens();
            } else {
              const payload = { name, connections, commandWhitelist: wl, commandBlacklist: bl };
              if (expiresAt !== null) payload.expiresAt = expiresAt;
              if (maxUses !== null) payload.maxUses = maxUses;
              const res = await createToken(payload);
              await done();
              modal.close();
              await loadTokens();
              openTokenCreatedModal(res);
            }
          } catch (err) {
            await done();
            errBox.show(err?.message || (isEdit ? t('保存失败') : t('签发失败')));
            errBox.scrollIntoView({ block: 'nearest' });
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
        h(
          'label',
          { class: 'field-label', for: 'token-name' },
          t('名字'),
          isEdit ? null : h('span', { class: 'field-required' }, '*'),
        ),
        nameInput,
        isEdit ? null : h('span', { class: 'field-hint' }, t('会记进审计')),
        errorSlot('name'),
      ),
      limitFields,
      h(
        'div',
        { class: 'stack-sm' },
        h('div', { class: 'field-label' }, t('机器')),
        h('div', { class: 'radio-group' }, modeRadio('all', t('全部')), modeRadio('some', t('指定'))),
        pickerBox,
      ),
      h('div', { class: 'list-fields' }, wlField, blField),
      h('div', { class: 'row-actions', style: { justifyContent: 'flex-end' } }, cancelBtn, submitBtn),
    );

    paintPicker();
    const modal = openModal({
      title: isEdit ? t('编辑 {name}', { name: tok.name }) : t('签发令牌'),
      body: form,
    });
  }

  async function handleRevoke(tok) {
    await confirmModal({
      title: t('吊销 {name}', { name: tok.name }),
      message: t('立即生效，用它的命令行和 MCP 会被拒绝，它开的后台命令会被停掉。'),
      confirmText: t('确认吊销'),
      danger: true,
      onConfirm: async () => {
        await revokeToken(tok.id);
        toast(t('已吊销 {name}', { name: tok.name }), 'success');
        await loadTokens();
      },
    });
  }

  async function handleDelete(tok) {
    await confirmModal({
      title: t('删除令牌 {name}', { name: tok.name }),
      message: t('从列表里去掉这条已吊销的令牌，审计记录不受影响。删除后无法恢复。'),
      confirmText: t('确认删除'),
      danger: true,
      onConfirm: async () => {
        await deleteToken(tok.id);
        toast(t('已删除令牌 {name}', { name: tok.name }), 'success');
        await loadTokens();
      },
    });
  }

  function renderTable() {
    clear(listWrap);
    if (tokens.length === 0) {
      listWrap.appendChild(
        h(
          'div',
          { class: 'card' },
          renderEmpty(
            t('还没有令牌'),
            null,
            h('button', { type: 'button', class: 'btn btn-primary', onClick: () => openTokenModal() }, svgIcon('plus', 14), t('签发')),
            'token',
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
            { class: 'data-table' },
            h(
              'thead',
              null,
              h(
                'tr',
                null,
                h('th', null, t('名字')),
                h('th', null, t('范围')),
                h('th', null, t('来源')),
                h('th', null, t('创建时间')),
                h('th', null, t('最近使用')),
                h('th', null, t('到期')),
                h('th', null, t('用量')),
                h('th', null, t('状态')),
                h('th', { class: 'cell-actions' }, h('span', { class: 'sr-only' }, t('操作'))),
              ),
            ),
            h(
              'tbody',
              null,
              paging.slice(tokens).map((tok) => {
                const isSecret = tok.source === 'secret';
                const isRevoked = Boolean(tok.revokedAt);

                let actionNode;
                if (isSecret) {
                  const secretTip = t('用 wrangler secret put API_TOKENS 修改');
                  actionNode = h(
                    'span',
                    { class: 'btn-icon is-static', tabindex: '0', 'aria-label': secretTip, dataset: { tip: secretTip } },
                    svgIcon('lock', 16),
                  );
                } else if (isRevoked) {
                  actionNode = iconButton('trash', t('删除'), () => handleDelete(tok), { tone: 'danger' });
                } else {
                  actionNode = [
                    iconButton('edit', t('编辑'), () => openTokenModal(tok)),
                    iconButton('close', t('吊销'), () => handleRevoke(tok), { tone: 'danger' }),
                  ];
                }

                return h(
                  'tr',
                  // data-row-key：刷新后 loadInto 靠它认出新增、变了的行，让底色亮一下
                  { dataset: { rowKey: tok.id || `secret:${tok.name}` } },
                  h(
                    'td',
                    { dataset: { label: t('名字') } },
                    h('div', null, h('strong', null, tok.name)),
                    tok.prefix ? h('code', { class: 'mono-inline small' }, `${tok.prefix}…`) : null,
                  ),
                  h('td', { dataset: { label: t('范围') } }, renderScope(tok)),
                  h(
                    'td',
                    { dataset: { label: t('来源') } },
                    isSecret
                      ? h('span', { class: 'badge badge-neutral' }, 'Secret')
                      : h('span', { class: 'badge badge-neutral' }, t('面板')),
                  ),
                  h(
                    'td',
                    { dataset: { label: t('创建时间') } },
                    isSecret
                      ? h('span', { class: 'text-subtle' }, '—')
                      : [
                          h('div', { class: 'mono nowrap small' }, formatTime(tok.createdAt)),
                          tok.createdBy ? h('div', { class: 'text-subtle small' }, actorLabel(tok.createdBy)) : null,
                        ],
                  ),
                  h(
                    'td',
                    { dataset: { label: t('最近使用') }, class: 'mono', style: { whiteSpace: 'nowrap' } },
                    isSecret ? '—' : tok.lastUsedAt ? formatTime(tok.lastUsedAt) : t('未用过'),
                  ),
                  h('td', { dataset: { label: t('到期') }, class: 'nowrap' }, renderExpiry(tok)),
                  h('td', { dataset: { label: t('用量') }, class: 'nowrap' }, renderUsage(tok)),
                  h('td', { dataset: { label: t('状态') } }, renderStatus(tok)),
                  h('td', { class: 'cell-actions' }, h('div', { class: 'row-actions' }, actionNode)),
                );
              }),
            ),
          ),
        ),
      ),
    );
    const nav = pager({
      total: tokens.length,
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

  // ---- OAuth 授权：每批准一次有一条，可以吊销；吊销后的可以从列表删掉 ----
  let grants = [];
  const grantsWrap = h('div', null);
  container.appendChild(
    h(
      'section',
      { class: 'card oauth-card' },
      h(
        'div',
        { class: 'card-header' },
        withTip(
          h('h2', { class: 'card-title' }, t('OAuth 授权')),
          t('claude.ai 这类客户端点 Connect 时会打开网关的授权页，管理员批准一次就多一条。范围在批准时定，要改就吊销后重新连接。'),
        ),
      ),
      grantsWrap,
    ),
  );

  /** 授权现在的状态：已吊销 > 已过期 > 等待连接（批准了还没换到令牌）> 有效 */
  function grantStatus(g) {
    if (g.revokedAt) {
      const why = {
        'code-reuse': t('授权码被重复使用，自动吊销'),
        'code-failed': t('授权码校验没通过，自动作废'),
        'refresh-reuse': t('刷新令牌被重复使用，自动吊销'),
      }[g.revokedReason];
      const tip = why ? t('{reason}（{time}）', { reason: why, time: formatTime(g.revokedAt) }) : formatTime(g.revokedAt);
      return h('span', { class: 'badge badge-danger', tabindex: '0', dataset: { tip } }, t('已吊销'));
    }
    if (typeof g.expiresAt === 'number' && g.expiresAt <= Date.now()) {
      return h('span', { class: 'badge badge-warning', dataset: { tip: formatTime(g.expiresAt) } }, t('已过期'));
    }
    if (!g.activatedAt) return h('span', { class: 'badge badge-neutral' }, t('等待连接'));
    return h('span', { class: 'badge badge-success' }, t('有效'));
  }

  function renderGrants() {
    if (!grants.length) return renderEmpty(t('还没有 OAuth 授权'), null, null, 'grant');
    return h(
      'div',
      { class: 'table-wrap' },
      h(
        'table',
        { class: 'data-table' },
        h(
          'thead',
          null,
          h(
            'tr',
            null,
            h('th', null, t('名字')),
            h('th', null, t('客户端')),
            h('th', null, t('范围')),
            h('th', null, t('批准时间')),
            h('th', null, t('最近使用')),
            h('th', null, t('到期')),
            h('th', null, t('状态')),
            h('th', { class: 'cell-actions' }, h('span', { class: 'sr-only' }, t('操作'))),
          ),
        ),
        h(
          'tbody',
          null,
          grants.map((g) =>
            h(
              'tr',
              { dataset: { rowKey: g.id } },
              // 审计里的身份和批准人收进悬停提示，名字和批准时间底下画虚线
              h(
                'td',
                { dataset: { label: t('名字') } },
                h('strong', { class: 'tip-text', tabindex: '0', dataset: { tip: t('审计身份：{actor}', { actor: g.actor }) } }, g.name),
              ),
              h('td', { dataset: { label: t('客户端') }, class: 'mono nowrap' }, g.clientHost),
              h('td', { dataset: { label: t('范围') } }, renderScope(g)),
              h(
                'td',
                { dataset: { label: t('批准时间') } },
                h(
                  'span',
                  g.createdBy
                    ? {
                        class: 'mono nowrap small tip-text',
                        tabindex: '0',
                        dataset: { tip: t('批准人：{who}', { who: actorText(g.createdBy) }) },
                      }
                    : { class: 'mono nowrap small' },
                  formatTime(g.createdAt),
                ),
              ),
              h(
                'td',
                { dataset: { label: t('最近使用') }, class: 'mono', style: { whiteSpace: 'nowrap' } },
                g.lastUsedAt ? formatTime(g.lastUsedAt) : t('未用过'),
              ),
              h('td', { dataset: { label: t('到期') }, class: 'nowrap' }, renderExpiry(g)),
              h('td', { dataset: { label: t('状态') } }, grantStatus(g)),
              h(
                'td',
                { class: 'cell-actions' },
                h(
                  'div',
                  { class: 'row-actions' },
                  g.revokedAt
                    ? iconButton('trash', t('删除'), () => handleDeleteGrant(g), { tone: 'danger' })
                    : iconButton('close', t('吊销'), () => handleRevokeGrant(g), { tone: 'danger' }),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  const loadGrants = loadInto(grantsWrap, {
    load: () => listOAuthGrants(),
    render: (list) => {
      grants = Array.isArray(list) ? list : [];
      return renderGrants();
    },
    isCurrent: ctx.isCurrent,
  });

  async function handleRevokeGrant(g) {
    await confirmModal({
      title: t('吊销授权 {name}', { name: g.name }),
      message: t('立即生效：用这条授权的客户端下一次请求就会被拒绝，它开的后台命令会被停掉。要再用得重新连接并批准。'),
      confirmText: t('确认吊销'),
      danger: true,
      onConfirm: async () => {
        await revokeOAuthGrant(g.id);
        toast(t('已吊销授权 {name}', { name: g.name }), 'success');
        await loadGrants();
      },
    });
  }

  async function handleDeleteGrant(g) {
    await confirmModal({
      title: t('删除授权 {name}', { name: g.name }),
      message: t('从列表里去掉这条已吊销的授权，审计记录不受影响。删除后无法恢复。'),
      confirmText: t('确认删除'),
      danger: true,
      onConfirm: async () => {
        await deleteOAuthGrant(g.id);
        toast(t('已删除授权 {name}', { name: g.name }), 'success');
        await loadGrants();
      },
    });
  }

  // 刷新时旧列表留着，新数据回来直接换进去。机器列表给签发 / 编辑对话框的勾选列表用
  const loadTokens = loadInto(listWrap, {
    load: () => Promise.all([listTokens(), listConnections()]),
    render: ([data, conns]) => {
      tokens = Array.isArray(data) ? data : [];
      machines = Array.isArray(conns) ? conns : [];
      countEl.textContent = tokens.length ? String(tokens.length) : '';
      renderTable();
    },
    isCurrent: ctx.isCurrent,
    lock: refreshBtn,
    card: true,
  });

  loadTokens();
  loadGrants();
}
