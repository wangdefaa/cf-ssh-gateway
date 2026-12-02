// 登录页：校验管理 token 并写入 sessionStorage

import { setToken, whoami } from '../api.js';
import { alertSlot, busyAfter, clear, h, logoMark, svgIcon } from '../dom.js';
import { langButtons } from '../lang-switch.js';
import { t } from '../i18n.js';

export function renderLogin(container, { notice, onLoggedIn, lamp = true }) {
  clear(container);

  // 报错展开、收起有过渡，不会一下把按钮顶下去
  const errWrap = alertSlot({ tone: notice ? 'warning' : 'error', content: notice || null, open: Boolean(notice) });
  errWrap.classList.add('login-alert');
  let pending = false;

  const tokenInput = h('input', {
    id: 'admin-token-input',
    type: 'password',
    class: 'input mono',
    placeholder: t('管理 token'),
    'aria-label': t('管理 token'),
    autocomplete: 'off',
    required: true,
  });

  const submitBtn = h(
    'button',
    { type: 'submit', class: 'btn btn-primary', style: { width: '100%' } },
    t('进入'),
  );

  const fieldEl = h('div', { class: 'login-field' }, svgIcon('lock', 16), tokenInput);

  const form = h(
    'form',
    {
      class: 'stack-md',
      onSubmit: async (e) => {
        e.preventDefault();
        if (pending) return;
        const raw = tokenInput.value.trim();
        if (!raw) {
          showError(t('请输入管理 token'));
          return;
        }
        pending = true;
        // 输入框只读而不是禁用：样式不跳，焦点也不丢。校验很快时按钮不闪忙碌态（busyAfter）
        tokenInput.readOnly = true;
        const done = busyAfter(submitBtn, t('校验中'));
        let info = null;
        let error = '';
        try {
          info = await whoami(raw);
          if (!info || info.admin !== true) error = t('需要管理 token，API token 不能登录管理界面');
        } catch (err) {
          error = err?.message || t('登录失败');
        }
        await done();
        if (error) {
          tokenInput.readOnly = false;
          pending = false;
          showError(error);
          return;
        }
        // 成功后保持锁定：登录页在视图过渡里才被换走，这段时间再回车不能再提交一次
        setToken(raw);
        tokenInput.value = '';
        onLoggedIn(info);
      },
    },
    fieldEl,
    errWrap,
    submitBtn,
  );

  // 已经显示着报错时再失败：文字重新浮现一次，输入框轻摇一下，让人看出这是新的一次结果
  function showError(msg) {
    const failedBefore = errWrap.isOpen() && errWrap.box.classList.contains('alert-error');
    errWrap.show(msg, 'error');
    if (failedBefore) {
      fieldEl.classList.remove('is-shaking');
      void fieldEl.offsetWidth;
      fieldEl.classList.add('is-shaking');
    }
    tokenInput.focus();
    tokenInput.select();
  }

  const card = h(
    'div',
    { class: 'login-card' },
    h('div', { class: 'login-header' }, logoMark(44, { lamp }), h('h1', { class: 'login-title' }, 'SSH Gateway')),
    form,
    h('p', { class: 'login-note' }, t('只保存在当前标签页，关闭即失效')),
    h('div', { class: 'login-lang' }, h('div', { class: 'seg', role: 'group', 'aria-label': t('语言') }, langButtons())),
  );

  container.appendChild(h('div', { class: 'login-page' }, card));
  requestAnimationFrame(() => tokenInput.focus());
}
