// 界面文字的多语言。代码里直接写中文原文：t('添加机器')、t('已删除 {n} 条', { n })。
// 英文在 locales/en.js 里按原文查；值可以是字符串，也可以是 { one, other }（按 params.n 选单复数）。
// 没有对应英文时显示中文原文。ui-lint 会检查代码里的中文都包在 t() 里、都有英文。

import en from './locales/en.js';
import { withViewTransition } from './motion.js';
import { getLangPref, setLangPref } from './prefs.js';

function detect() {
  const pref = getLangPref();
  if (pref) return pref;
  const list = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || ''];
  return String(list[0] || '').toLowerCase().startsWith('zh') ? 'zh' : 'en';
}

/** 当前语言：zh 或 en。切换语言时原地改，界面跟着重画 */
export let lang = detect();

/** 给 localeCompare、Intl 用的区域代码 */
export let locale = lang === 'en' ? 'en' : 'zh-CN';

const listeners = new Set();

/** 语言变了以后重画界面。回调可以返回 Promise，切换动画会等它完成 */
export function onLangChange(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function t(src, params) {
  let s = src;
  if (lang === 'en') {
    const v = en[src];
    if (typeof v === 'string') s = v;
    else if (v && typeof v === 'object') s = params && Number(params.n) === 1 ? v.one : v.other;
  }
  if (!params) return s;
  return s.replace(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g, (m, k) => (k in params ? String(params[k]) : m));
}

/** 切换语言：记住选择，原地重画界面，不刷新页面（打开的终端不断开）。支持的浏览器用视图过渡淡入淡出 */
export function switchLang(next) {
  if (next === lang || (next !== 'zh' && next !== 'en')) return;
  setLangPref(next);
  const apply = async () => {
    lang = next;
    locale = lang === 'en' ? 'en' : 'zh-CN';
    document.documentElement.setAttribute('lang', locale);
    for (const fn of listeners) await fn();
  };
  // 减少动效、页面不可见、浏览器不支持时直接换
  withViewTransition(apply, 'lang');
}
