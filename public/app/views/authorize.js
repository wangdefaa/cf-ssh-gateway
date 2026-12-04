// OAuth 授权页：claude.ai 这类客户端点 Connect 时打开，地址是 /oauth/authorize，参数在查询串里。
// 只有登录了的管理员能批准。批准时定这次授权的名字、有效期、机器范围和命令名单，
// 然后带着一次性授权码跳回客户端登记的回调地址。不带侧栏：这个窗口只做这一件事。

import { actorLabel } from '../actor.js';
import { approveOAuthRequest, checkOAuthRequest, denyOAuthRequest, listConnections } from '../api.js';
import {
  alertSlot,
  appendCommonBlacklist,
  busyAfter,
  clear,
  collapsible,
  formatTime,
  h,
  logoMark,
  regexListField,
  regexListHint,
  renderLoading,
  richText,
  svgIcon,
  swapContent,
} from '../dom.js';
import { t } from '../i18n.js';
import { cssMs } from '../motion.js';
import { DAY, EXPIRY_PRESETS, INVALID_TOKEN_NAME_RE, MAX_TTL_DAYS, parseRegexLines, toLocalInput, validateRegexLines } from './tokens.js';

/** 授权请求的参数：地址里的名字 → 交给网关时的名字 */
const PARAMS = {
  responseType: 'response_type',
  clientId: 'client_id',
  redirectUri: 'redirect_uri',
  codeChallenge: 'code_challenge',
  codeChallengeMethod: 'code_challenge_method',
  state: 'state',
  resource: 'resource',
  scope: 'scope',
};

/** 同一个参数出现两次的原样交成数组，网关会拒绝：不能由页面挑一个 */
function requestFromQuery(query) {
  const out = {};
  for (const [key, name] of Object.entries(PARAMS)) {
    const all = query.getAll(name);
    if (all.length === 1) out[key] = all[0];
    else if (all.length > 1) out[key] = all;
  }
  return out;
}

export function renderAuthorize(container, ctx) {
  clear(container);
  const request = requestFromQuery(ctx.query);
  let alive = true;

  // 防「双击劫持」：别的网页可以哄人连点两下，第一下把这一页换到眼前，第二下正好落在「批准」上。
  // 所以页面刚显示出来、窗口刚拿到焦点的那一小段时间（--arm-delay）里，批准不生效
  let rearm = null;
  let armTimer = 0;
  const onFocus = () => rearm?.();
  const onVisible = () => rearm?.();
  window.addEventListener('focus', onFocus);
  document.addEventListener('visibilitychange', onVisible);

  const body = h('div', { class: 'authz-body' }, renderLoading(t('核对授权请求')));
  container.appendChild(
    h(
      'div',
      { class: 'authz-page' },
      h(
        'main',
        { class: 'authz-card' },
        h(
          'div',
          { class: 'authz-brand' },
          logoMark(24),
          h('span', { class: 'brand-name' }, 'SSH Gateway'),
          h('span', { class: 'authz-user' }, richText(t('当前身份 {who}'), { who: actorLabel(ctx.user?.name || 'admin') })),
        ),
        body,
      ),
    ),
  );

  /** 离开这个页面去客户端的回调地址：先换成一句提示，免得跳转慢的时候还能再点一次 */
  function leaveTo(url, message) {
    swapContent(body, h('div', { class: 'authz-leaving' }, renderLoading(message)));
    window.location.assign(url);
  }

  function renderInvalid(message) {
    return h(
      'div',
      { class: 'stack-md' },
      h('h1', { class: 'authz-title' }, t('这个授权请求不能批准')),
      h('div', { class: 'alert alert-error' }, message),
      h('p', { class: 'authz-lead' }, t('回到客户端重新点一次 Connect。如果这个页面是别人发来的链接打开的，直接关掉它。')),
      h('p', null, h('a', { href: '/#/tokens' }, t('打开管理网页'))),
    );
  }

  function renderConsent(info, machines) {
    const errBox = alertSlot();
    const fieldErrors = {};
    const errorSlot = (key) => (fieldErrors[key] = alertSlot({ field: true }));

    function clearErrors() {
      for (const el of Object.values(fieldErrors)) el.hide();
      for (const el of form.querySelectorAll('.is-invalid')) el.classList.remove('is-invalid');
    }

    function setFieldError(key, msg, inputEl) {
      fieldErrors[key].show(msg);
      inputEl.classList.add('is-invalid');
    }

    // ---- 名字 ----
    const nameInput = h('input', {
      id: 'authz-name',
      type: 'text',
      class: 'input mono',
      value: info.suggestedName || '',
      maxlength: '64',
      autocomplete: 'off',
      required: true,
    });

    // ---- 有效期：永不过期 / 1、7、30、90 天 / 自定义 ----
    const expiryInput = h('input', {
      id: 'authz-expiry-at',
      type: 'datetime-local',
      class: 'input',
      value: toLocalInput(Date.now() + 30 * DAY),
      'aria-label': t('到期时间'),
      onInput: () => paintSummary(),
    });
    const expirySelect = h(
      'select',
      {
        id: 'authz-expiry',
        class: 'select',
        onChange: () => {
          expiryBox.setOpen(expirySelect.value === 'custom');
          paintSummary();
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
    // 默认 30 天：永不过期要自己选
    expirySelect.value = '30d';
    const expiryBox = h('span', { class: 'token-limit-inline', hidden: true }, expiryInput);
    // 选到「自定义」才出现，出现时淡入
    expiryBox.setOpen = (on) => {
      if (Boolean(on) === !expiryBox.hidden) return;
      expiryBox.hidden = !on;
      if (!on) return;
      expiryBox.classList.remove('swap-in');
      void expiryBox.offsetWidth;
      expiryBox.classList.add('swap-in');
    };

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

    // ---- 机器：全部 / 指定。不预选，必须自己点一个：随手一点「批准」给不出全部机器 ----
    let mode = null;
    const selected = new Set();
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
      const n = selected.size;
      pickCount.textContent = n === 0 ? t('没选机器，这次授权一台都访问不了') : t('已选 {n} 台', { n });
      pickCount.classList.toggle('is-warn', n === 0);
      paintSummary();
    }

    function paintPicker() {
      const shown = shownMachines();
      // 筛选时列表不缩短，页面不会跟着输入上下跳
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
      for (const m of shownMachines()) {
        if (on) selected.add(m.name);
        else selected.delete(m.name);
      }
      paintPicker();
    }

    const pickerBox = collapsible(
      h(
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
      ),
      { open: false, flushTop: true },
    );

    const modeRadio = (value, label) =>
      h(
        'label',
        { class: 'radio-pill' },
        h('input', {
          type: 'radio',
          name: 'authzConnMode',
          value,
          checked: mode === value,
          onChange: () => {
            mode = value;
            fieldErrors.conn?.hide();
            pickerBox.setOpen(mode === 'some');
            paintSummary();
          },
        }),
        label,
      );

    const modeGroup = h('div', { class: 'radio-group' }, modeRadio('all', t('全部')), modeRadio('some', t('指定')));

    // ---- 命令名单 ----
    const wlInput = h('textarea', { id: 'authz-wl', class: 'textarea mono', rows: '3', placeholder: '^uptime$', onInput: () => paintSummary() });
    const blInput = h('textarea', { id: 'authz-bl', class: 'textarea mono', rows: '3', placeholder: '^rm\\s', onInput: () => paintSummary() });
    const wlField = regexListField({
      id: 'authz-wl',
      label: t('白名单'),
      textarea: wlInput,
      hint: regexListHint(t('和机器的名单同时生效，两边都通过才执行；有白名单时文件接口也关闭。')),
      errorEl: errorSlot('wl'),
    });
    const blField = regexListField({
      id: 'authz-bl',
      label: t('黑名单'),
      textarea: blInput,
      hint: regexListHint(t('和机器的名单同时生效，两边都通过才执行。')),
      errorEl: errorSlot('bl'),
      action: h(
        'button',
        {
          type: 'button',
          class: 'btn btn-secondary btn-xs',
          onClick: () => {
            appendCommonBlacklist(blInput);
            blField.setOpen(true);
            paintSummary();
          },
        },
        t('填入常用规则'),
      ),
    });

    // ---- 这次要授予什么：跟着上面的选择变，批准前再看一眼 ----
    const summary = h('ul', { class: 'authz-summary', 'aria-live': 'polite' });
    function paintSummary() {
      const expiresAt = pickedExpiry();
      const wl = parseRegexLines(wlInput.value).length;
      const bl = parseRegexLines(blInput.value).length;
      const lines = [
        mode === null
          ? t('机器范围还没选')
          : mode === 'all'
            ? t('全部机器（现在 {n} 台，以后新加的也算）', { n: machines.length })
            : selected.size
              ? t('{n} 台指定的机器', { n: selected.size })
              : t('一台机器都不能访问'),
        wl && bl
          ? t('只能执行命中白名单且不在黑名单内的命令，不能读写文件')
          : wl
            ? t('只能执行命中白名单的命令，不能读写文件')
            : bl
              ? t('命中黑名单的命令会被拒绝，其余都能执行，可以读写文件')
              : t('任何命令都能执行，可以读写文件'),
        expiresAt === null
          ? t('永不过期，到你吊销为止')
          : typeof expiresAt === 'number'
            ? t('到 {time} 为止', { time: formatTime(expiresAt) })
            : t('有效期还没选好'),
      ];
      summary.replaceChildren(...lines.map((line) => h('li', null, line)));
    }

    const approveBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, t('批准'));
    const denyBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-secondary',
        onClick: async () => {
          if (busy) return;
          setBusy(true);
          const done = busyAfter(denyBtn, t('处理中…'));
          try {
            const res = await denyOAuthRequest(request);
            await done();
            leaveTo(res.redirectTo, t('已拒绝，正在返回 {host}', { host: info.redirect.host }));
          } catch (err) {
            await done();
            setBusy(false);
            errBox.show(err?.message || t('请求失败'));
          }
        },
      },
      t('拒绝'),
    );

    let busy = false;
    let armed = false;
    function syncButtons() {
      approveBtn.disabled = busy || !armed;
      // 还没到点的那一小会儿锁住但不变灰，免得按钮闪一下
      approveBtn.classList.toggle('is-arming', !busy && !armed);
      denyBtn.disabled = busy;
    }
    function setBusy(on) {
      busy = on;
      syncButtons();
    }
    rearm = () => {
      armed = false;
      syncButtons();
      clearTimeout(armTimer);
      if (document.visibilityState !== 'visible') return;
      armTimer = setTimeout(() => {
        armed = true;
        syncButtons();
      }, cssMs('--arm-delay', 1000));
    };

    const form = h(
      'form',
      {
        class: 'stack-md',
        onSubmit: async (e) => {
          e.preventDefault();
          if (busy || !armed) return;
          clearErrors();
          let hasErr = false;
          const name = nameInput.value.trim();
          if (!name || name.length > 64) {
            setFieldError('name', t('名字长度须为 1–64 个字符'), nameInput);
            hasErr = true;
          } else if (INVALID_TOKEN_NAME_RE.test(name)) {
            setFieldError('name', t('名字不能包含空白、括号、/、@ 或控制字符'), nameInput);
            hasErr = true;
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
          const expiresAt = pickedExpiry();
          if (typeof expiresAt === 'string') {
            setFieldError('expiry', expiresAt, expirySelect.value === 'custom' ? expiryInput : expirySelect);
            hasErr = true;
          }
          if (mode === null) {
            setFieldError('conn', t('先选机器范围：全部，或者指定几台'), modeGroup.querySelector('input'));
            hasErr = true;
          }
          if (hasErr) {
            errBox.hide();
            const firstInvalid = form.querySelector('.is-invalid');
            if (firstInvalid) firstInvalid.focus();
            return;
          }
          // 全部机器是 null；指定机器是数组，一台没选就是空数组（一台都不能访问）
          const connections = mode === 'all' ? null : machines.map((m) => m.name).filter((n) => selected.has(n));
          // 范围和有效期都写明，不限就是 null（网关不接受漏传）
          const grant = { name, connections, expiresAt, commandWhitelist: wl, commandBlacklist: bl };

          setBusy(true);
          const done = busyAfter(approveBtn, t('处理中…'));
          try {
            const res = await approveOAuthRequest(request, grant);
            await done();
            leaveTo(res.redirectTo, t('已批准，正在返回 {host}', { host: info.redirect.host }));
          } catch (err) {
            await done();
            setBusy(false);
            errBox.show(err?.message || t('请求失败'));
            errBox.scrollIntoView({ block: 'nearest' });
          }
        },
      },
      h(
        'div',
        { class: 'field' },
        h('label', { class: 'field-label', for: 'authz-name' }, t('名字'), h('span', { class: 'field-required' }, '*')),
        nameInput,
        h('span', { class: 'field-hint' }, richText(t('会记进审计，身份名是 {actor}'), { actor: h('code', { class: 'mono-inline' }, 'oauth:…') })),
        errorSlot('name'),
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { class: 'field-label', for: 'authz-expiry' }, t('有效期')),
        h('div', { class: 'token-limit-row' }, expirySelect, expiryBox),
        errorSlot('expiry'),
      ),
      h(
        'div',
        { class: 'stack-sm' },
        h('div', { class: 'field-label' }, t('机器')),
        modeGroup,
        errorSlot('conn'),
        pickerBox,
      ),
      h('div', { class: 'list-fields' }, wlField, blField),
      h('div', { class: 'authz-grant' }, h('div', { class: 'field-label' }, t('批准后这个客户端可以')), summary),
      errBox,
      h('div', { class: 'authz-actions' }, denyBtn, approveBtn),
    );

    paintPicker();
    rearm();
    return h(
      'div',
      { class: 'stack-lg' },
      h(
        'div',
        { class: 'stack-sm' },
        h('h1', { class: 'authz-title' }, t('授权连接')),
        h(
          'p',
          { class: 'authz-lead' },
          richText(t('{client} 请求通过 MCP 操作这个网关上的机器。'), { client: h('strong', { class: 'mono' }, info.client.host) }),
        ),
      ),
      // 防授权钓鱼的提醒：一直显示，不收进提示里
      h(
        'div',
        { class: 'alert alert-warning' },
        h('div', { class: 'alert-title' }, t('只批准你自己刚在 {client} 发起的连接', { client: info.client.host })),
        t('如果这个页面是别人发来的链接打开的，批准以后拿到权限的是对方。不确定就拒绝。'),
      ),
      h(
        'dl',
        { class: 'kv-grid authz-facts' },
        h('dt', null, t('客户端')),
        h(
          'dd',
          null,
          h('strong', { class: 'mono' }, info.client.host),
          info.client.name ? h('span', { class: 'text-subtle small' }, t('（自称 {name}）', { name: info.client.name })) : null,
        ),
        h('dt', null, t('批准后跳回')),
        h('dd', null, h('strong', { class: 'mono' }, info.redirect.host), h('div', { class: 'mono small text-subtle break-all' }, info.redirect.uri)),
        h('dt', null, t('连接地址')),
        h('dd', { class: 'mono break-all' }, info.resource),
      ),
      form,
    );
  }

  Promise.all([checkOAuthRequest(request), listConnections()]).then(
    ([info, conns]) => {
      if (!alive || !ctx.isCurrent()) return;
      swapContent(body, renderConsent(info, Array.isArray(conns) ? conns : []));
    },
    (err) => {
      // 401 由全局处理（回登录页，登录后再回到这里）
      if (!alive || !ctx.isCurrent() || err?.status === 401) return;
      swapContent(body, renderInvalid(err?.message || t('请求失败')));
    },
  );

  return () => {
    alive = false;
    rearm = null;
    clearTimeout(armTimer);
    window.removeEventListener('focus', onFocus);
    document.removeEventListener('visibilitychange', onVisible);
  };
}
