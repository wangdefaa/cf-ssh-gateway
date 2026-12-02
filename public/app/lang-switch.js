// 语言切换按钮（用户菜单和登录页共用）

import { h } from './dom.js';
import { lang, switchLang } from './i18n.js';

/** 语言切换按钮：每种语言用它自己的写法显示 */
export function langButtons() {
  return [
    ['zh', '中文'], // i18n-skip
    ['en', 'English'],
  ].map(([code, label]) =>
    h(
      'button',
      {
        type: 'button',
        class: 'seg-btn seg-btn-text',
        lang: code === 'en' ? 'en' : 'zh-CN',
        'aria-pressed': String(lang === code),
        onClick: () => {
          if (lang !== code) switchLang(code);
        },
      },
      label,
    ),
  );
}
