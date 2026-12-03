// 新增 / 编辑机器表单页

import { listConnections, listKeys, listNetworks, putConnection, testDraft, trustDraft } from '../api.js';
import {
  alertSlot,
  appendCommonBlacklist,
  busyAfter,
  clear,
  collapsible,
  copyButton,
  dimWhileBusy,
  formatDuration,
  h,
  iconButton,
  infoTip,
  loadInto,
  openModal,
  regexListField,
  regexListHint,
  renderError,
  renderLoading,
  richText,
  svgIcon,
  swapContent,
  toast,
  withTip,
} from '../dom.js';
import { kexInfo, sshKeygenCommand } from '../hostkey.js';
import { t } from '../i18n.js';
import { cssMs } from '../motion.js';

const CONTROL_RE = /[\u0000-\u001f\u007f]/;
const PEM_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const PRIV_USER_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/;
const MAX_JUMP_HOSTS = 3;

function parseRegexLines(text) {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

function validateRegexLines(lines) {
  for (let i = 0; i < lines.length; i++) {
    try {
      new RegExp(lines[i]);
    } catch (e) {
      return t('第 {index} 条正则「{pattern}」无效：{error}', { index: i + 1, pattern: lines[i], error: e.message });
    }
  }
  return null;
}

export function renderMachineForm(container, ctx, { mode }) {
  clear(container);
  const isEdit = mode === 'edit';
  const editName = isEdit ? ctx.params.name : '';

  const pageWrap = h('div', { class: 'stack-md' });
  // 从列表点进来的编辑（from=list）：返回、取消、保存后都回列表；从详情页进来的回详情页
  const fromList = isEdit && ctx.query?.get('from') === 'list';
  const backHref = isEdit && !fromList ? `#/machines/${encodeURIComponent(editName)}` : '#/machines';

  pageWrap.appendChild(
    h(
      'div',
      { class: 'page-header' },
      h(
        'div',
        { class: 'page-title-wrap' },
        h('a', { href: backHref, class: 'page-back' }, svgIcon('arrowLeft', 14), isEdit && !fromList ? editName : t('机器')),
        h('h1', { class: 'page-title' }, isEdit ? t('编辑') : t('新增机器')),
      ),
    ),
  );

  const bodyHolder = h('div', null);
  pageWrap.appendChild(bodyHolder);
  container.appendChild(pageWrap);

  // 密钥和机器列表很快回来时不闪「加载中」；「重新载入」时旧表单留着，新的直接换进去
  const init = loadInto(bodyHolder, {
    // 网络列表拿不到（旧版网关）就当没有配置 VPC 网络
    load: () =>
      isEdit
        ? Promise.all([listKeys(), listConnections(), listNetworks().catch(() => null)])
        : Promise.all([listKeys(), listConnections().catch(() => []), listNetworks().catch(() => null)]),
    render: ([keys, conns, nets]) => {
      const allConns = Array.isArray(conns) ? conns : [];
      let existing = null;
      if (isEdit) {
        existing = allConns.find((c) => c.name === editName) || null;
        if (!existing) {
          return h('div', { class: 'card' }, renderError(t('找不到名为「{name}」的机器', { name: editName })));
        }
      }
      const networks = nets && Array.isArray(nets.networks) ? nets.networks : [];
      renderForm(existing, Array.isArray(keys) ? keys : [], allConns, networks);
    },
    isCurrent: ctx.isCurrent,
    card: true,
  });

  function renderForm(existing, keys, allConns, networks) {
    clear(bodyHolder);

    // 后端的 PUT 是“新增或覆盖”，新增时在前端也拦住同名机器，避免误操作
    const takenNames = new Set(allConns.map((c) => c.name));
    const connByName = new Map(allConns.map((c) => [c.name, c]));

    const originalMode = existing
      ? existing.keyId
        ? 'keyId'
        : existing.authType === 'key'
          ? 'privateKey'
          : 'password'
      : 'password';

    let authMode = originalMode;
    // 密钥库的密钥怎么用：直接登录，或者当用户 CA 每次签一张短期证书登录
    let keyUse = existing && existing.keyCert ? 'cert' : 'direct';
    let expectedUpdatedAt = isEdit && existing ? (existing.updatedAt ?? null) : null;
    let saving = false;
    let testingDraft = false;

    // 报错都用 alertSlot：展开、收起有过渡，不会一下把下面的内容顶下去
    const topErr = alertSlot();
    const fieldErrors = {};

    function errorSlot(key) {
      const el = alertSlot({ field: true });
      fieldErrors[key] = el;
      return el;
    }

    // 顶部的报错不在这里收：上一次保存失败的报错留到这一次有结果才换（见 validateAndBuild、runTestDraft）
    function clearErrors() {
      for (const el of Object.values(fieldErrors)) el.hide();
      for (const inp of form.querySelectorAll('.is-invalid')) {
        inp.classList.remove('is-invalid');
      }
    }

    function setFieldError(key, msg, inputEl) {
      const el = fieldErrors[key];
      if (el) el.show(msg);
      if (inputEl) inputEl.classList.add('is-invalid');
    }

    function clearFieldError(key, inputEl) {
      const el = fieldErrors[key];
      if (el) el.hide();
      if (inputEl) inputEl.classList.remove('is-invalid');
    }

    const nameInput = h('input', {
      id: 'mf-name',
      type: 'text',
      class: 'input mono',
      value: existing ? existing.name : '',
      readOnly: isEdit,
      placeholder: 'web-1',
      autocomplete: 'off',
    });

    const hostInput = h('input', {
      id: 'mf-host',
      type: 'text',
      class: 'input mono',
      value: existing ? existing.host : '',
      placeholder: t('IP 地址或域名'),
      autocomplete: 'off',
      onInput: () => {
        updateTargetWarning();
        renderJumpRoute();
      },
    });

    const portInput = h('input', {
      id: 'mf-port',
      type: 'number',
      class: 'input mono',
      min: '1',
      max: '65535',
      value: existing ? String(existing.port) : '22',
      onInput: () => {
        updateTargetWarning();
        renderJumpRoute();
      },
    });

    const userInput = h('input', {
      id: 'mf-user',
      type: 'text',
      class: 'input mono',
      value: existing ? existing.username : '',
      placeholder: 'root',
      autocomplete: 'off',
      onInput: () => updateTargetWarning(),
    });

    const groupInput = h('input', {
      id: 'mf-group',
      type: 'text',
      class: 'input',
      value: existing && existing.group ? existing.group : '',
      placeholder: t('不填就不分组'),
    });

    const tagsInput = h('input', {
      id: 'mf-tags',
      type: 'text',
      class: 'input',
      value: existing && existing.tags ? existing.tags.join(', ') : '',
      placeholder: t('逗号分隔'),
    });

    const ptySelect = h(
      'select',
      { id: 'mf-pty', class: 'select' },
      h('option', { value: 'null', selected: !existing || existing.pty === null }, t('默认')),
      h('option', { value: 'true', selected: existing && existing.pty === true }, t('分配')),
      h('option', { value: 'false', selected: existing && existing.pty === false }, t('不分配')),
    );

    // ---- 连接方式（直连、经跳板、经 Workers VPC 网络） ----
    const selectedJumps = existing && Array.isArray(existing.jumpHosts) ? [...existing.jumpHosts] : [];
    const existingNetwork = existing && existing.network ? existing.network : '';
    let connMode = selectedJumps.length > 0 ? 'jump' : existingNetwork ? 'network' : 'direct';
    // 没配 VPC 网络时这个选项是灰的（悬停说明原因）；机器原来用的网络后来从配置里删了，也要能看到、能改掉
    const networkModeOff = networks.length === 0 && !existingNetwork;

    const networkSelect = h('select', {
      id: 'mf-network',
      class: 'select',
      onChange: () => {
        clearFieldError('network', networkSelect);
        updateTargetWarning();
      },
    });
    networkSelect.appendChild(h('option', { value: '', hidden: true }, t('选择网络')));
    for (const n of networks) networkSelect.appendChild(h('option', { value: n }, n));
    if (existingNetwork && !networks.includes(existingNetwork)) {
      networkSelect.appendChild(h('option', { value: existingNetwork }, t('{name}（未配置）', { name: existingNetwork })));
    }
    networkSelect.value = existingNetwork || (networks.length === 1 ? networks[0] : '');

    /** 当前选的网络：不是「经网络」时为 null */
    function currentNetwork() {
      return connMode === 'network' ? networkSelect.value || null : null;
    }

    const networkEditor = h(
      'div',
      { class: 'stack-sm' },
      h('label', { class: 'field-label', for: 'mf-network' }, t('网络')),
      networkSelect,
      errorSlot('network'),
    );
    const networkBox = collapsible(networkEditor, { open: connMode === 'network', flushTop: true });

    const jumpListEl = h('div', { class: 'jump-list' });
    const jumpRouteEl = h('div', { class: 'jump-route' });
    const jumpLimitHint = h('span', { class: 'field-hint is-hidden' }, t('最多添加 {n} 台跳板', { n: MAX_JUMP_HOSTS }));
    const jumpSelect = h('select', {
      id: 'mf-jump-add',
      class: 'select',
      'aria-label': t('添加跳板'),
      onChange: () => {
        const picked = jumpSelect.value;
        if (!picked) return;
        if (selectedJumps.length < MAX_JUMP_HOSTS && !selectedJumps.includes(picked)) {
          selectedJumps.push(picked);
          clearFieldError('jumpHosts', jumpSelect);
          renderJumpEditor();
        }
        jumpSelect.value = '';
      },
    });

    function renderJumpRoute() {
      clear(jumpRouteEl);
      const hVal = hostInput.value.trim();
      const pVal = portInput.value.trim() || '22';
      const targetText = hVal ? `${hVal}:${pVal}` : t('本机');

      jumpRouteEl.appendChild(h('span', { class: 'jump-route-node' }, t('网关')));
      for (const hop of selectedJumps) {
        jumpRouteEl.appendChild(h('span', { class: 'jump-arrow', 'aria-hidden': 'true' }, '→'));
        jumpRouteEl.appendChild(h('span', { class: 'jump-route-node mono' }, hop));
      }
      jumpRouteEl.appendChild(h('span', { class: 'jump-arrow', 'aria-hidden': 'true' }, '→'));
      jumpRouteEl.appendChild(h('span', { class: 'jump-route-node mono' }, targetText));
    }

    function moveJump(idx, delta) {
      const next = idx + delta;
      if (next < 0 || next >= selectedJumps.length) return;
      const tmp = selectedJumps[idx];
      selectedJumps[idx] = selectedJumps[next];
      selectedJumps[next] = tmp;
      renderJumpEditor();
    }

    function removeJump(idx) {
      selectedJumps.splice(idx, 1);
      renderJumpEditor();
    }

    function renderJumpEditor() {
      clear(jumpListEl);
      jumpListEl.classList.toggle('is-hidden', selectedJumps.length === 0);
      selectedJumps.forEach((hopName, idx) => {
        const info = connByName.get(hopName);
        const addrText = info ? `${info.host}:${info.port}` : '';
        jumpListEl.appendChild(
          h(
            'div',
            { class: 'jump-row' },
            h('span', { class: 'jump-index mono' }, String(idx + 1)),
            h(
              'div',
              { class: 'jump-row-info' },
              h('span', { class: 'jump-name mono' }, hopName),
              addrText ? h('span', { class: 'jump-addr mono small' }, addrText) : null,
            ),
            h(
              'div',
              { class: 'jump-row-actions' },
              iconButton('arrowUp', t('上移'), () => moveJump(idx, -1), { size: 14, attrs: { disabled: idx === 0 } }),
              iconButton('arrowDown', t('下移'), () => moveJump(idx, 1), {
                size: 14,
                attrs: { disabled: idx === selectedJumps.length - 1 },
              }),
              iconButton('close', t('移除'), () => removeJump(idx), { size: 14, tone: 'danger' }),
            ),
          ),
        );
      });

      const otherConns = allConns.filter((c) => !isEdit || c.name !== editName);
      const candidates = otherConns.filter((c) => !selectedJumps.includes(c.name));
      const isFull = selectedJumps.length >= MAX_JUMP_HOSTS;

      clear(jumpSelect);
      if (isFull) {
        jumpSelect.appendChild(h('option', { value: '' }, t('已达上限（最多 {n} 台）', { n: MAX_JUMP_HOSTS })));
        jumpSelect.disabled = true;
      } else if (otherConns.length === 0) {
        jumpSelect.appendChild(h('option', { value: '' }, t('没有其他机器')));
        jumpSelect.disabled = true;
      } else if (candidates.length === 0) {
        jumpSelect.appendChild(h('option', { value: '' }, t('没有可添加的机器')));
        jumpSelect.disabled = true;
      } else {
        jumpSelect.appendChild(h('option', { value: '', hidden: true }, t('添加跳板')));
        for (const c of candidates) {
          jumpSelect.appendChild(h('option', { value: c.name }, `${c.name} (${c.host}:${c.port})`));
        }
        jumpSelect.disabled = false;
      }
      jumpSelect.value = '';
      jumpLimitHint.classList.toggle('is-hidden', !isFull);
      renderJumpRoute();
      updateTargetWarning();
    }

    const jumpEditor = h(
      'div',
      { class: 'stack-sm' },
      jumpListEl,
      h('div', { class: 'jump-add-row stack-sm' }, jumpSelect, jumpLimitHint),
      jumpRouteEl,
      errorSlot('jumpHosts'),
    );

    const jumpBox = collapsible(jumpEditor, { open: connMode === 'jump', flushTop: true });

    /** 连接方式的说明：经跳板、经 VPC 各一段；没配 VPC 网络时再说怎么配 */
    const connModeTip = () => [
      h('p', null, t('经跳板：主机地址按最后一级跳板的网络填；各跳板用各自凭据和指纹，跳板自身的跳板不递归。')),
      h('p', null, t('经 VPC：经 Cloudflare Tunnel 连内网，地址按连接器一侧填（含连接器本机 127.0.0.1）。')),
      networks.length
        ? null
        : h(
            'p',
            null,
            richText(t('还没配置 VPC 网络：在 {config} 的 {key} 加绑定，或在设置页配置（需开启 Access）。'), {
              config: h('code', null, 'wrangler.jsonc'),
              key: h('code', null, 'vpc_networks'),
            }),
          ),
    ];

    function makeConnModeRadio(value, label, disabled = false) {
      return h(
        'label',
        { class: 'radio-pill', dataset: disabled ? { tip: t('还没配置 VPC 网络') } : undefined },
        h('input', {
          type: 'radio',
          name: 'connMode',
          value,
          disabled,
          checked: connMode === value,
          onChange: () => {
            connMode = value;
            if (connMode !== 'jump') clearFieldError('jumpHosts', jumpSelect);
            if (connMode !== 'network') clearFieldError('network', networkSelect);
            jumpBox.setOpen(connMode === 'jump');
            networkBox.setOpen(connMode === 'network');
            updateTargetWarning();
          },
        }),
        label,
      );
    }

    // ---- 认证 ----
    const passwordInput = h('input', {
      id: 'mf-password',
      type: 'password',
      class: 'input',
      autocomplete: 'new-password',
      placeholder: isEdit && originalMode === 'password' ? t('留空表示沿用原密码') : t('输入 SSH 登录密码'),
    });

    const keySelect = h('select', { id: 'mf-keyid', class: 'select' });
    keySelect.appendChild(h('option', { value: '', hidden: keys.length > 0 }, keys.length > 0 ? t('选择密钥') : t('还没有密钥')));
    let foundExistingKey = false;
    for (const k of keys) {
      const selected = existing && existing.keyId === k.id;
      if (selected) foundExistingKey = true;
      keySelect.appendChild(
        h(
          'option',
          { value: k.id, selected },
          k.encrypted ? t('{name} ({keyType}，带口令)', { name: k.name, keyType: k.keyType }) : `${k.name} (${k.keyType})`,
        ),
      );
    }
    if (existing && existing.keyId && !foundExistingKey) {
      keySelect.appendChild(
        h('option', { value: existing.keyId, selected: true }, t('{name}（当前使用）', { name: existing.keyName || existing.keyId })),
      );
    }

    const privKeyInput = h('textarea', {
      id: 'mf-privkey',
      class: 'textarea mono',
      rows: '6',
      placeholder:
        isEdit && originalMode === 'privateKey'
          ? t('留空沿用原私钥')
          : '-----BEGIN OPENSSH PRIVATE KEY-----\n...\n-----END OPENSSH PRIVATE KEY-----',
    });

    const passphraseInput = h('input', {
      id: 'mf-passphrase',
      type: 'password',
      class: 'input',
      autocomplete: 'new-password',
      placeholder: t('可选，若私钥加密保护则填写口令'),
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
          privKeyInput.value = String(reader.result || '');
          fileStatus.textContent = t('已读取 {name}（仅填入文本框）', { name: file.name });
        };
        reader.onerror = () => {
          toast(t('读取本地私钥文件失败'), 'error');
        };
        reader.readAsText(file);
        fileInput.value = '';
      },
    });

    const pickFileBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-secondary btn-sm',
        onClick: () => fileInput.click(),
      },
      svgIcon('upload', 14),
      t('从本地文件读取私钥'),
    );

    // ---- 提权（sudo / su） ----
    let privilegeEnabled = Boolean(existing && existing.privilegeEnabled);
    const hasSavedSudoPw = Boolean(isEdit && existing && existing.hasSudoPassword);
    const hasSavedSuPw = Boolean(isEdit && existing && existing.hasSuPassword);
    let clearSudoPw = false;
    let clearSuPw = false;

    const sudoUserInput = h('input', {
      id: 'mf-sudo-user',
      type: 'text',
      class: 'input mono',
      value: existing && existing.sudoUser ? existing.sudoUser : '',
      placeholder: 'root',
      autocomplete: 'off',
    });

    const sudoPwPlaceholder = hasSavedSudoPw ? t('已保存，留空不改') : t('可不填');
    const sudoPwInput = h('input', {
      id: 'mf-sudo-pw',
      type: 'password',
      class: 'input',
      autocomplete: 'new-password',
      placeholder: sudoPwPlaceholder,
    });

    const sudoPwClearBtn = hasSavedSudoPw
      ? h(
          'button',
          {
            type: 'button',
            class: 'btn btn-secondary btn-sm',
            onClick: () => {
              clearSudoPw = !clearSudoPw;
              if (clearSudoPw) {
                sudoPwInput.value = '';
                sudoPwInput.disabled = true;
                sudoPwInput.placeholder = t('将清除');
                sudoPwClearBtn.textContent = t('撤销');
                clearFieldError('sudoPassword', sudoPwInput);
              } else {
                sudoPwInput.disabled = false;
                sudoPwInput.placeholder = sudoPwPlaceholder;
                sudoPwClearBtn.textContent = t('清除');
              }
            },
          },
          t('清除'),
        )
      : null;

    const suUserInput = h('input', {
      id: 'mf-su-user',
      type: 'text',
      class: 'input mono',
      value: existing && existing.suUser ? existing.suUser : '',
      placeholder: 'root',
      autocomplete: 'off',
    });

    const suPwPlaceholder = hasSavedSuPw ? t('已保存，留空不改') : t('可不填');
    const suPwInput = h('input', {
      id: 'mf-su-pw',
      type: 'password',
      class: 'input',
      autocomplete: 'new-password',
      placeholder: suPwPlaceholder,
    });

    const suPwClearBtn = hasSavedSuPw
      ? h(
          'button',
          {
            type: 'button',
            class: 'btn btn-secondary btn-sm',
            onClick: () => {
              clearSuPw = !clearSuPw;
              if (clearSuPw) {
                suPwInput.value = '';
                suPwInput.disabled = true;
                suPwInput.placeholder = t('将清除');
                suPwClearBtn.textContent = t('撤销');
                clearFieldError('suPassword', suPwInput);
              } else {
                suPwInput.disabled = false;
                suPwInput.placeholder = suPwPlaceholder;
                suPwClearBtn.textContent = t('清除');
              }
            },
          },
          t('清除'),
        )
      : null;

    const privTargetWarnBox = alertSlot({
      tone: 'warning',
      content: t('改了主机、端口、用户名、网络或跳板，已保存的提权密码需重新输入或点「清除」。'),
    });

    // 这台机器是别人的跳板：它的地址绑在那些机器的凭据里，改了地址那些机器要重新填凭据
    const usedAsJumpBy = existing && Array.isArray(existing.usedAsJumpBy) ? existing.usedAsJumpBy : [];
    const jumpTargetWarnBox = alertSlot({
      tone: 'warning',
      content: t('这台机器正被 {machines} 用作跳板；修改主机、端口、用户名或网络会使其中非密钥库凭据失效，需重填。', {
        machines: usedAsJumpBy.join(t('、')),
      }),
    });

    const privEditor = h(
      'div',
      { class: 'form-grid' },
      h(
        'div',
        { class: 'field' },
        h('label', { class: 'field-label', for: 'mf-sudo-user' }, t('sudo 目标用户')),
        sudoUserInput,
        errorSlot('sudoUser'),
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { class: 'field-label', for: 'mf-sudo-pw' }, t('sudo 密码')),
        sudoPwClearBtn ? h('div', { class: 'input-with-btn' }, sudoPwInput, sudoPwClearBtn) : sudoPwInput,
        h(
          'span',
          { class: 'field-hint' },
          hasSavedSudoPw
            ? t('已保存，留空不改；清除后只能用免密 sudo')
            : t('留空就只能用免密 sudo（不会拿登录密码顶替）'),
        ),
        errorSlot('sudoPassword'),
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { class: 'field-label', for: 'mf-su-user' }, t('su 目标用户')),
        suUserInput,
        errorSlot('suUser'),
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { class: 'field-label', for: 'mf-su-pw' }, t('su 密码')),
        suPwClearBtn ? h('div', { class: 'input-with-btn' }, suPwInput, suPwClearBtn) : suPwInput,
        h('span', { class: 'field-hint' }, t('目标用户的密码；SSH 用户本身是 root 时不用填')),
        errorSlot('suPassword'),
      ),
    );

    const privBox = collapsible(privEditor, { open: privilegeEnabled, flushTop: true });

    function makePrivRadio(value, label) {
      return h(
        'label',
        { class: 'radio-pill' },
        h('input', {
          type: 'radio',
          name: 'privilegeEnabled',
          value: value ? 'true' : 'false',
          checked: privilegeEnabled === value,
          onChange: () => {
            privilegeEnabled = value;
            privBox.setOpen(privilegeEnabled);
          },
        }),
        label,
      );
    }

    // ---- 命令名单 ----
    const wlInput = h('textarea', {
      id: 'mf-wl',
      class: 'textarea mono',
      rows: '4',
      value: existing && existing.commandWhitelist ? existing.commandWhitelist.join('\n') : '',
      placeholder: '^uptime$',
    });

    const blInput = h('textarea', {
      id: 'mf-bl',
      class: 'textarea mono',
      rows: '4',
      value: existing && existing.commandBlacklist ? existing.commandBlacklist.join('\n') : '',
      placeholder: '^rm\\s',
    });

    const wlField = regexListField({
      id: 'mf-wl',
      label: t('白名单'),
      textarea: wlInput,
      hint: regexListHint(t('只管命令面板、CLI 和 MCP，网页终端不受限；有白名单时文件接口也关闭。')),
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
      id: 'mf-bl',
      label: t('黑名单'),
      textarea: blInput,
      hint: regexListHint(t('只管命令面板、CLI 和 MCP，网页终端不受限。')),
      errorEl: errorSlot('bl'),
      action: blPresetBtn,
    });

    const targetWarnBox = alertSlot({
      tone: 'warning',
      content: t('改了主机、端口、用户名、网络或跳板，要重新输入凭据（或改用密钥库）。'),
    });

    const passwordSection = h(
      'div',
      { class: 'field' },
      h(
        'label',
        { class: 'field-label', for: 'mf-password' },
        t('密码'),
        !isEdit ? h('span', { class: 'field-required' }, '*') : null,
      ),
      passwordInput,
      errorSlot('password'),
    );

    const keyVaultSection = h(
      'div',
      { class: 'stack-sm' },
      h(
        'div',
        { class: 'field' },
        h(
          'label',
          { class: 'field-label', for: 'mf-keyid' },
          t('密钥库密钥'),
          h('span', { class: 'field-required' }, '*'),
        ),
        h(
          'div',
          { class: 'row-actions' },
          h('div', { style: { flex: '1', minWidth: '200px' } }, keySelect),
          h('a', { href: '#/keys', class: 'btn btn-ghost btn-sm' }, t('管理密钥')),
        ),
        errorSlot('keyId'),
      ),
      h(
        'div',
        { class: 'field' },
        withTip(
          h('div', { class: 'field-label' }, t('登录方式')),
          t('每次连接用该密钥签一张 5 分钟有效的用户证书（仅限当前用户名）。目标机在 sshd_config 配置 TrustedUserCAKeys 指向此公钥即可，无需 authorized_keys。'),
        ),
        h(
          'div',
          { class: 'radio-group' },
          makeKeyUseRadio('direct', t('直接用这把密钥')),
          makeKeyUseRadio('cert', t('签发短期证书')),
        ),
      ),
    );

    function makeKeyUseRadio(value, label) {
      return h(
        'label',
        { class: 'radio-pill' },
        h('input', {
          type: 'radio',
          name: 'keyUse',
          value,
          checked: keyUse === value,
          onChange: () => {
            keyUse = value;
          },
        }),
        label,
      );
    }

    const privKeySection = h(
      'div',
      { class: 'stack-sm' },
      h(
        'div',
        { class: 'field' },
        h(
          'label',
          { class: 'field-label', for: 'mf-privkey' },
          t('私钥'),
          !isEdit ? h('span', { class: 'field-required' }, '*') : null,
        ),
        h('div', { class: 'file-row' }, pickFileBtn, fileInput, fileStatus),
        privKeyInput,
        errorSlot('privateKey'),
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { class: 'field-label', for: 'mf-passphrase' }, t('私钥口令（可选）')),
        passphraseInput,
        errorSlot('passphrase'),
      ),
    );

    const credContainer = h('div', { class: 'stack-sm cred-fields' });

    /** 主机、端口、用户名或网络改了 */
    function isAddressChanged() {
      if (!isEdit || !existing) return false;
      const rawPort = portInput.value.trim();
      const p = rawPort === '' ? 22 : Number(rawPort);
      return (
        hostInput.value.trim() !== existing.host ||
        p !== existing.port ||
        userInput.value !== existing.username ||
        currentNetwork() !== (existing.network || null)
      );
    }

    /** 地址或跳板改了：凭据绑定在这些上面，密码和粘贴的私钥要重新填 */
    function isTargetChanged() {
      if (!isEdit || !existing) return false;
      const jumps = connMode === 'jump' ? selectedJumps : [];
      return isAddressChanged() || JSON.stringify(jumps) !== JSON.stringify(existing.jumpHosts || []);
    }

    function updateTargetWarning() {
      const changed = isTargetChanged();
      const needWarn = isEdit && existing && !existing.keyId && changed && authMode !== 'keyId';
      targetWarnBox.setOpen(Boolean(needWarn));
      const needPrivWarn = isEdit && existing && changed && (hasSavedSudoPw || hasSavedSuPw);
      privTargetWarnBox.setOpen(Boolean(needPrivWarn));
      // 别的机器经它连接时，绑定的是它的地址（不含它自己的跳板）
      jumpTargetWarnBox.setOpen(isAddressChanged() && usedAsJumpBy.length > 0);
    }

    function syncAuthSection() {
      swapContent(credContainer, authMode === 'password' ? passwordSection : authMode === 'keyId' ? keyVaultSection : privKeySection);
      updateTargetWarning();
    }

    function makeAuthRadio(value, label) {
      return h(
        'label',
        { class: 'radio-pill' },
        h('input', {
          type: 'radio',
          name: 'authMode',
          value,
          checked: authMode === value,
          onChange: () => {
            authMode = value;
            syncAuthSection();
          },
        }),
        label,
      );
    }

    // ---- 校验与构造请求体 ----
    function validateAndBuild() {
      clearErrors();
      let topErrShown = false;

      const name = isEdit ? editName : nameInput.value;
      const host = hostInput.value.trim();
      const portRaw = portInput.value.trim();
      const port = portRaw === '' ? 22 : Number(portRaw);
      const username = userInput.value;
      const group = groupInput.value.trim();
      const tags = Array.from(
        new Set(
          tagsInput.value
            .split(/[,，]/)
            .map((s) => s.trim())
            .filter(Boolean),
        ),
      );
      const ptyVal = ptySelect.value === 'true' ? true : ptySelect.value === 'false' ? false : null;
      const wl = parseRegexLines(wlInput.value);
      const bl = parseRegexLines(blInput.value);
      const sudoUserVal = sudoUserInput.value.trim();
      const suUserVal = suUserInput.value.trim();

      let hasErr = false;

      if (!isEdit) {
        if (!name.trim()) {
          setFieldError('name', t('机器名称不能为空'), nameInput);
          hasErr = true;
        } else if (name !== name.trim()) {
          setFieldError('name', t('机器名称首尾不能有空白'), nameInput);
          hasErr = true;
        } else if (name.length > 128) {
          setFieldError('name', t('机器名称最多 128 个字符'), nameInput);
          hasErr = true;
        } else if (CONTROL_RE.test(name) || name.includes('/')) {
          setFieldError('name', t('机器名称不能包含控制字符或 /'), nameInput);
          hasErr = true;
        } else if (takenNames.has(name)) {
          setFieldError('name', t('已存在同名机器；要修改它请到该机器的编辑页'), nameInput);
          hasErr = true;
        }
      }

      if (!host || /\s/.test(host) || host.length > 255) {
        setFieldError('host', t('请输入有效的主机名或 IP 地址（不能包含空白）'), hostInput);
        hasErr = true;
      }

      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        setFieldError('port', t('端口必须是 1–65535 之间的整数'), portInput);
        hasErr = true;
      }

      if (!username || CONTROL_RE.test(username)) {
        setFieldError('username', t('请输入有效的用户名'), userInput);
        hasErr = true;
      }

      if (connMode === 'jump' && selectedJumps.length === 0) {
        setFieldError('jumpHosts', t('选了经跳板，请至少添加一台跳板机器'), jumpSelect);
        hasErr = true;
      }

      if (connMode === 'network' && !networkSelect.value) {
        setFieldError('network', t('选了经 VPC，请选择一个网络'), networkSelect);
        hasErr = true;
      }

      const targetChanged = isTargetChanged();
      const modeChanged = isEdit && authMode !== originalMode;
      const payload = {
        host,
        port,
        username,
        group: group || null,
        tags,
        pty: ptyVal,
        commandWhitelist: wl,
        commandBlacklist: bl,
        jumpHosts: connMode === 'jump' ? [...selectedJumps] : [],
        network: currentNetwork(),
        privilegeEnabled,
        sudoUser: sudoUserVal || null,
        suUser: suUserVal || null,
        expectedUpdatedAt,
      };

      if (authMode === 'password') {
        const pw = passwordInput.value;
        if (!pw) {
          if (!isEdit) {
            setFieldError('password', t('新增机器时请输入密码'), passwordInput);
            hasErr = true;
          } else if (modeChanged) {
            setFieldError('password', t('切换到密码认证时必须输入密码'), passwordInput);
            hasErr = true;
          } else if (targetChanged && !existing.keyId) {
            setFieldError('password', t('修改主机、端口、用户名、网络或跳板时必须重新输入密码'), passwordInput);
            hasErr = true;
          }
        } else {
          payload.password = pw;
        }
      } else if (authMode === 'keyId') {
        const kid = keySelect.value;
        if (!kid) {
          setFieldError('keyId', t('请选择密钥库中的一把密钥'), keySelect);
          hasErr = true;
        } else if (!isEdit || kid !== existing.keyId || modeChanged) {
          payload.keyId = kid;
        }
        payload.keyCert = keyUse === 'cert';
      } else if (authMode === 'privateKey') {
        const pk = privKeyInput.value.trim();
        const pp = passphraseInput.value;
        if (!pk) {
          if (pp) {
            setFieldError('passphrase', t('填写口令时必须同时提供私钥内容'), passphraseInput);
            hasErr = true;
          }
          if (!isEdit) {
            setFieldError('privateKey', t('新增机器时请粘贴或读取私钥内容'), privKeyInput);
            hasErr = true;
          } else if (modeChanged) {
            setFieldError('privateKey', t('切换到粘贴私钥时必须提供私钥内容'), privKeyInput);
            hasErr = true;
          } else if (targetChanged && !existing.keyId) {
            setFieldError('privateKey', t('修改主机、端口、用户名、网络或跳板时必须重新提供私钥'), privKeyInput);
            hasErr = true;
          }
        } else if (!PEM_RE.test(pk)) {
          setFieldError('privateKey', t('私钥格式无效，必须以 -----BEGIN ... PRIVATE KEY----- 开头'), privKeyInput);
          hasErr = true;
        } else {
          payload.privateKey = pk;
          if (pp) payload.passphrase = pp;
        }
      }

      if (sudoUserVal && !PRIV_USER_RE.test(sudoUserVal)) {
        if (privilegeEnabled) {
          setFieldError('sudoUser', t('用户名须以字母或 _ 开头，仅含字母、数字、_、.、-，最多 32 个字符'), sudoUserInput);
        } else {
          topErr.show(t('sudo 目标用户名须以字母或 _ 开头，仅含字母、数字、_、.、-，最多 32 个字符'));
          topErrShown = true;
        }
        hasErr = true;
      }

      if (suUserVal && !PRIV_USER_RE.test(suUserVal)) {
        if (privilegeEnabled) {
          setFieldError('suUser', t('用户名须以字母或 _ 开头，仅含字母、数字、_、.、-，最多 32 个字符'), suUserInput);
        } else {
          topErr.show(t('su 目标用户名须以字母或 _ 开头，仅含字母、数字、_、.、-，最多 32 个字符'));
          topErrShown = true;
        }
        hasErr = true;
      }

      if (privilegeEnabled) {
        if (clearSudoPw) {
          payload.sudoPassword = null;
        } else if (sudoPwInput.value) {
          if (/[\r\n]/.test(sudoPwInput.value)) {
            setFieldError('sudoPassword', t('密码不能包含换行'), sudoPwInput);
            hasErr = true;
          } else if (sudoPwInput.value.length > 1024) {
            setFieldError('sudoPassword', t('密码最多 1024 个字符'), sudoPwInput);
            hasErr = true;
          } else {
            payload.sudoPassword = sudoPwInput.value;
          }
        }

        if (clearSuPw) {
          payload.suPassword = null;
        } else if (suPwInput.value) {
          if (/[\r\n]/.test(suPwInput.value)) {
            setFieldError('suPassword', t('密码不能包含换行'), suPwInput);
            hasErr = true;
          } else if (suPwInput.value.length > 1024) {
            setFieldError('suPassword', t('密码最多 1024 个字符'), suPwInput);
            hasErr = true;
          } else {
            payload.suPassword = suPwInput.value;
          }
        }
      }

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

      if (hasErr) {
        // 这次没通过校验：上一次保存失败留下的报错不再相关
        if (!topErrShown) topErr.hide();
        const firstInvalid = form.querySelector('.is-invalid');
        if (firstInvalid && typeof firstInvalid.focus === 'function') firstInvalid.focus();
        else if (topErrShown) topErr.scrollIntoView({ block: 'nearest' });
        return null;
      }

      return { name, payload };
    }

    // ---- 保存前测试与核对指纹 ----
    const testResultBox = h('div', { class: 'test-draft-result' });

    function showTestResult(node) {
      const wasEmpty = !testResultBox.offsetHeight;
      swapContent(testResultBox, node);
      if (wasEmpty && node instanceof Element) {
        node.classList.add('swap-in');
      }
    }

    function openDraftTrustModal(draftBody, errData) {
      const hop = errData.hop || null;
      const trustHostVal = errData.host || draftBody.host;
      const trustPortVal = errData.port ?? draftBody.port;
      const fingerprint = errData.fingerprint;
      const keyType = errData.keyType || '';
      const verifyCmd = sshKeygenCommand(keyType);
      const errBox = alertSlot();

      const cancelBtn = h(
        'button',
        { type: 'button', class: 'btn btn-secondary', onClick: () => modal.close() },
        t('取消'),
      );

      const trustBtn = h(
        'button',
        {
          type: 'button',
          class: 'btn btn-primary',
          onClick: async () => {
            modal.setBusy(true);
            const done = busyAfter(trustBtn, t('登记中…'));
            cancelBtn.disabled = true;
            try {
              // 要登记的那一跳放在 trust 里，表单自己的 host / port 是目标机的
              const trust = { host: trustHostVal, port: trustPortVal, fingerprint };
              if (keyType) trust.keyType = keyType;
              await trustDraft({ ...draftBody, trust });
              await done();
              toast(t('已登记指纹'), 'success');
              modal.close();
              if (ctx.isCurrent()) {
                runTestDraft(draftBody);
              }
            } catch (err) {
              await done();
              errBox.show(err?.message || t('登记指纹失败'));
              modal.setBusy(false);
              cancelBtn.disabled = false;
            }
          },
        },
        t('信任并重试'),
      );

      const modal = openModal({
        title: t('核对指纹'),
        body: h(
          'div',
          { class: 'stack-md probe-panel' },
          h(
            'div',
            { class: 'alert alert-warning' },
            h('div', { class: 'alert-title' }, t('指纹未登记')),
            h('div', { class: 'alert-body' }, t('首次连接请在服务器控制台核对指纹')),
          ),
          h(
            'dl',
            { class: 'kv-grid' },
            h('dt', null, t('节点')),
            h('dd', null, hop ? t('跳板 {hop}', { hop }) : t('这台机器')),
            h('dt', null, t('地址')),
            h('dd', { class: 'mono' }, `${trustHostVal}:${trustPortVal}`),
            h('dt', null, t('类型')),
            h('dd', { class: 'mono' }, keyType || '—'),
            h('dt', null, t('公钥指纹')),
            h(
              'dd',
              { class: 'mono-copy-row' },
              h('code', { class: 'mono break-all' }, fingerprint),
              copyButton(fingerprint, t('复制指纹'), t('已复制指纹')),
            ),
          ),
          h(
            'div',
            { class: 'callout' },
            h('div', { class: 'callout-label' }, t('在服务器上核对')),
            h(
              'div',
              { class: 'code-copy-box' },
              h('code', { class: 'mono' }, verifyCmd),
              copyButton(verifyCmd, t('复制命令'), t('已复制')),
            ),
          ),
          errBox,
        ),
        footer: [cancelBtn, trustBtn],
        size: 'md',
      });
    }

    async function runTestDraft(draftBody) {
      if (testingDraft || saving) return;
      testingDraft = true;
      topErr.hide();
      const done = busyAfter(testDraftBtn, t('测试中…'));
      submitBtn.disabled = true;
      // 上一次的测试结果留着变淡，新结果回来再换；还没有结果时，慢了才显示「测试连接中」
      const undim = dimWhileBusy(testResultBox);
      const loadingTimer = testResultBox.offsetHeight
        ? 0
        : setTimeout(() => showTestResult(renderLoading(t('测试连接中'))), cssMs('--busy-delay', 200));
      const settle = async () => {
        clearTimeout(loadingTimer);
        await done();
        undim();
      };

      let pendingTrust = null;
      try {
        const res = await testDraft(draftBody);
        await settle();
        if (!ctx.isCurrent()) return;
        const routeText =
          Array.isArray(res.route) && res.route.length > 0
            ? res.route.map((r) => r.name || `${r.host}:${r.port}`).join(' → ')
            : null;
        showTestResult(
          h(
            'div',
            { class: 'alert alert-success' },
            h('div', { class: 'alert-title' }, t('登录成功')),
            h(
              'div',
              { class: 'alert-body test-draft-summary' },
              h('span', null, t('耗时 {duration}', { duration: formatDuration(res.latencyMs) })),
              routeText
                ? h('span', null, ...richText(t('路线：{route}'), { route: h('span', { class: 'mono' }, routeText) }))
                : null,
              res.fingerprint
                ? h(
                    'span',
                    null,
                    ...richText(t('指纹：{fingerprint}'), {
                      fingerprint: h('code', { class: 'mono-inline break-all' }, res.fingerprint),
                    }),
                  )
                : null,
              res.kex ? h('span', null, ...richText(t('密钥交换：{kex}'), { kex: kexInfo(res.kex) })) : null,
            ),
          ),
        );
      } catch (err) {
        await settle();
        if (!ctx.isCurrent()) return;
        if (err && err.status === 412 && err.data && err.data.fingerprint) {
          pendingTrust = err.data;
          showTestResult(
            h(
              'div',
              { class: 'alert alert-warning' },
              h('div', { class: 'alert-title' }, t('指纹未登记')),
              h('div', { class: 'alert-body' }, err.message || t('请在弹窗中核对指纹后重试')),
            ),
          );
        } else if (err && err.status === 409 && err.data && err.data.keyType) {
          showTestResult(
            h(
              'div',
              { class: 'alert alert-error' },
              h('div', { class: 'alert-title' }, t('指纹不一致')),
              h('div', { class: 'alert-body' }, err.message || t('主机公钥与已登记记录不一致')),
            ),
          );
        } else {
          showTestResult(
            h(
              'div',
              { class: 'alert alert-error' },
              h('div', { class: 'alert-title' }, t('连接测试失败')),
              h('div', { class: 'alert-body' }, err?.message || t('无法登录目标机器')),
            ),
          );
        }
      } finally {
        testingDraft = false;
        submitBtn.disabled = false;
      }

      if (pendingTrust && ctx.isCurrent()) {
        openDraftTrustModal(draftBody, pendingTrust);
      }
    }

    // ---- 保存与冲突处理 ----
    function openConflictModal(name, payload, latestUpdatedAt) {
      const cancelBtn = h(
        'button',
        { type: 'button', class: 'btn btn-secondary', onClick: () => modal.close() },
        t('取消'),
      );
      const overwriteBtn = h(
        'button',
        {
          type: 'button',
          class: 'btn btn-danger',
          onClick: () => {
            modal.close();
            const nextExpected = latestUpdatedAt ?? null;
            expectedUpdatedAt = nextExpected;
            doSave(name, { ...payload, expectedUpdatedAt: nextExpected });
          },
        },
        t('仍然覆盖'),
      );
      const reloadBtn = h(
        'button',
        {
          type: 'button',
          class: 'btn btn-primary',
          onClick: () => {
            modal.close();
            init();
          },
        },
        t('重新载入'),
      );

      const modal = openModal({
        title: t('这台机器在你编辑时被改过'),
        body: h(
          'p',
          { class: 'confirm-message' },
          t('重新载入会丢掉你这次的修改；覆盖会用你填的内容替换别人的修改。'),
        ),
        footer: [cancelBtn, overwriteBtn, reloadBtn],
        size: 'sm',
      });
    }

    async function doSave(name, payload) {
      if (saving || testingDraft) return;
      saving = true;
      const done = busyAfter(submitBtn, t('保存中…'));
      testDraftBtn.disabled = true;
      try {
        const res = await putConnection(name, payload);
        await done();
        if (!ctx.isCurrent()) return;
        if (res && res.updatedAt !== undefined) {
          expectedUpdatedAt = res.updatedAt;
        }
        const created = !isEdit || Boolean(res && res.created);
        toast(created ? t('已创建机器 {name}', { name }) : t('已更新机器 {name}', { name }), 'success');
        if (res && Array.isArray(res.credentialsInvalidated) && res.credentialsInvalidated.length) {
          toast(
            t('{machines} 经这台机器连接，凭据要重新填写', { machines: res.credentialsInvalidated.join(t('、')) }),
            'error',
          );
        }
        if (created) ctx.markJustCreated(name);
        ctx.navigate(fromList ? '#/machines' : `#/machines/${encodeURIComponent(name)}`);
      } catch (err) {
        await done();
        if (!ctx.isCurrent()) return;
        if (err && err.status === 409 && err.data && err.data.code === 'conflict') {
          topErr.hide();
          if (!isEdit) {
            setFieldError('name', t('已有同名机器'), nameInput);
            nameInput.focus();
          } else {
            openConflictModal(name, payload, err.data.updatedAt);
          }
          return;
        }
        topErr.show(err?.message || t('保存失败'));
        topErr.scrollIntoView({ block: 'nearest' });
      } finally {
        saving = false;
        testDraftBtn.disabled = false;
      }
    }

    const testDraftBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-secondary',
        onClick: () => {
          if (testingDraft || saving) return;
          const built = validateAndBuild();
          if (!built) return;
          const draftBody = { ...built.payload, name: built.name };
          if (isEdit) draftBody.existing = editName;
          runTestDraft(draftBody);
        },
      },
      svgIcon('plug', 14),
      t('测试连接'),
    );

    const submitBtn = h('button', { type: 'submit', class: 'btn btn-primary' }, isEdit ? t('保存') : t('创建'));

    const form = h(
      'form',
      {
        class: 'card',
        onSubmit: async (e) => {
          e.preventDefault();
          if (saving || testingDraft) return;
          const built = validateAndBuild();
          if (!built) return;
          await doSave(built.name, built.payload);
        },
      },
      h(
        'div',
        { class: 'card-body stack-lg' },
        topErr,
        h(
          'div',
          { class: 'form-grid' },
          h(
            'div',
            { class: 'field' },
            h(
              'label',
              { class: 'field-label', for: 'mf-name' },
              t('名称'),
              !isEdit ? h('span', { class: 'field-required' }, '*') : null,
            ),
            nameInput,
            errorSlot('name'),
          ),
          h(
            'div',
            { class: 'field' },
            h('label', { class: 'field-label', for: 'mf-group' }, t('分组')),
            groupInput,
          ),
          h(
            'div',
            { class: 'field' },
            h(
              'label',
              { class: 'field-label', for: 'mf-host' },
              t('主机'),
              h('span', { class: 'field-required' }, '*'),
            ),
            hostInput,
            errorSlot('host'),
          ),
          h(
            'div',
            { class: 'field' },
            h(
              'label',
              { class: 'field-label', for: 'mf-port' },
              t('端口'),
              h('span', { class: 'field-required' }, '*'),
            ),
            portInput,
            errorSlot('port'),
          ),
          h(
            'div',
            { class: 'field' },
            h(
              'label',
              { class: 'field-label', for: 'mf-user' },
              t('用户名'),
              h('span', { class: 'field-required' }, '*'),
            ),
            userInput,
            errorSlot('username'),
          ),
          h(
            'div',
            { class: 'field' },
            h('label', { class: 'field-label', for: 'mf-pty' }, 'PTY'),
            ptySelect,
          ),
          h(
            'div',
            { class: 'field span-2' },
            h('label', { class: 'field-label', for: 'mf-tags' }, t('标签')),
            tagsInput,
          ),
        ),
        h(
          'div',
          { class: 'stack-sm' },
          h('div', { class: 'field-label label-with-tip' }, t('连接方式'), infoTip(connModeTip)),
          h(
            'div',
            { class: 'radio-group' },
            makeConnModeRadio('direct', t('直连')),
            makeConnModeRadio('jump', t('经跳板')),
            makeConnModeRadio('network', t('经 VPC'), networkModeOff),
          ),
          jumpBox,
          networkBox,
        ),
        h(
          'div',
          { class: 'stack-sm' },
          h('div', { class: 'field-label' }, t('认证')),
          h(
            'div',
            { class: 'radio-group' },
            makeAuthRadio('password', t('密码')),
            makeAuthRadio('keyId', t('密钥库')),
            makeAuthRadio('privateKey', t('粘贴私钥')),
          ),
          isEdit ? h('div', { class: 'field-hint' }, t('留空沿用原凭据')) : null,
          targetWarnBox,
          jumpTargetWarnBox,
          credContainer,
        ),
        h(
          'div',
          { class: 'stack-sm' },
          h('div', { class: 'field-label' }, t('提权')),
          h(
            'div',
            { class: 'radio-group' },
            makePrivRadio(false, t('不允许')),
            makePrivRadio(true, t('允许 sudo 和 su')),
          ),
          h('p', { class: 'field-hint is-warn' }, t('能在这台机器跑命令的人（含令牌）都可能截获保存的提权密码，优先配免密 sudo。')),
          privTargetWarnBox,
          privBox,
        ),
        h(
          'div',
          { class: 'list-fields' },
          wlField,
          blField,
        ),
        testResultBox,
        h(
          'div',
          { class: 'form-actions' },
          testDraftBtn,
          submitBtn,
          h('a', { href: backHref, class: 'btn btn-secondary' }, t('取消')),
        ),
      ),
    );

    renderJumpEditor();
    syncAuthSection();
    bodyHolder.appendChild(form);
  }

  init();
}
