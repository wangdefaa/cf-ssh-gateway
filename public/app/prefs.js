// 界面偏好：主题（跟随系统 / 浅色 / 深色）、侧栏收起状态和界面语言。
// 只存在本机浏览器的 localStorage 里，不涉及任何凭据。

import { withViewTransition } from './motion.js';

const root = document.documentElement;
const darkQuery = window.matchMedia('(prefers-color-scheme: dark)');
const listeners = new Set();

export function getThemePref() {
  try {
    const v = localStorage.getItem('cfssh.theme');
    return v === 'light' || v === 'dark' ? v : 'system';
  } catch {
    return 'system';
  }
}

/** 实际生效的主题：light 或 dark */
export function effectiveTheme() {
  const p = getThemePref();
  if (p !== 'system') return p;
  return darkQuery.matches ? 'dark' : 'light';
}

export function setThemePref(pref) {
  try {
    if (pref === 'light' || pref === 'dark') localStorage.setItem('cfssh.theme', pref);
    else localStorage.removeItem('cfssh.theme');
  } catch {
    // 存不下就只对当前页面生效
  }
  // 整页一起换：新旧两张画面交叉淡化，终端的配色（notify 里同步换）也在新画面里，不会各变各的
  withViewTransition(() => {
    if (pref === 'light' || pref === 'dark') root.setAttribute('data-theme', pref);
    else root.removeAttribute('data-theme');
    notify();
  }, 'theme');
}

export function onThemeChange(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function notify() {
  const t = effectiveTheme();
  for (const fn of listeners) {
    try {
      fn(t);
    } catch {
      // 单个订阅者出错不影响其他
    }
  }
}

darkQuery.addEventListener('change', () => {
  if (getThemePref() === 'system') notify();
});

/** 用户选过的界面语言：zh、en；没选过返回 null（跟随浏览器） */
export function getLangPref() {
  try {
    const v = localStorage.getItem('cfssh.lang');
    return v === 'zh' || v === 'en' ? v : null;
  } catch {
    return null;
  }
}

export function setLangPref(lang) {
  try {
    if (lang === 'zh' || lang === 'en') localStorage.setItem('cfssh.lang', lang);
    else localStorage.removeItem('cfssh.lang');
  } catch {
    // 存不下就只对当前页面生效
  }
}

export function isSidebarCollapsed() {
  return root.getAttribute('data-sidebar') === 'collapsed';
}

export function setSidebarCollapsed(collapsed) {
  if (collapsed) root.setAttribute('data-sidebar', 'collapsed');
  else root.removeAttribute('data-sidebar');
  try {
    if (collapsed) localStorage.setItem('cfssh.sidebar', 'collapsed');
    else localStorage.removeItem('cfssh.sidebar');
  } catch {
    // 存不下就只对当前页面生效
  }
}
