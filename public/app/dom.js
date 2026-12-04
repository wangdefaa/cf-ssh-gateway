// DOM 构造、SVG 图标、模态框、确认框、toast、剪贴板与格式化工具

import { lang, t } from './i18n.js';
import { afterAnimations, animateHeight, cssMs } from './motion.js';

const SVG_NS = 'http://www.w3.org/2000/svg';

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !(v instanceof Node) && !Array.isArray(v);
}

/** 安全构造 DOM 节点：字符串子节点一律作为文本节点插入 */
export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  let startChildren = children;
  if (isPlainObject(attrs)) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class' || k === 'className') {
        el.className = Array.isArray(v) ? v.filter(Boolean).join(' ') : String(v);
      } else if (k === 'style' && typeof v === 'object') {
        Object.assign(el.style, v);
      } else if (k === 'dataset' && typeof v === 'object') {
        for (const [dk, dv] of Object.entries(v)) {
          if (dv !== undefined && dv !== null) el.dataset[dk] = String(dv);
        }
      } else if (k === 'ref' && typeof v === 'function') {
        v(el);
      } else if (k.startsWith('on') && typeof v === 'function') {
        el.addEventListener(k.slice(2).toLowerCase(), v);
      } else if (k === 'value') {
        el.value = String(v);
      } else if (
        k === 'disabled' ||
        k === 'checked' ||
        k === 'selected' ||
        k === 'readOnly' ||
        k === 'required' ||
        k === 'multiple' ||
        k === 'hidden'
      ) {
        el[k] = Boolean(v);
        if (k === 'selected' && v) el.defaultSelected = true;
        if (k === 'checked' && v) el.defaultChecked = true;
      } else if (v === true) {
        el.setAttribute(k, '');
      } else {
        el.setAttribute(k, String(v));
      }
    }
  } else if (attrs !== undefined) {
    startChildren = [attrs, ...children];
  }
  appendChildren(el, startChildren);
  return el;
}

function appendChildren(parent, items) {
  for (const item of items) {
    if (item === null || item === undefined || item === false || item === true) continue;
    if (Array.isArray(item)) {
      appendChildren(parent, item);
    } else if (item instanceof Node) {
      parent.appendChild(item);
    } else {
      parent.appendChild(document.createTextNode(String(item)));
    }
  }
}

export function clear(el) {
  el.replaceChildren();
}

/** 安全构造 SVG 节点（带 SVG 命名空间）：字符串子节点一律作为文本节点插入 */
export function svgEl(tag, attrs, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  let startChildren = children;
  if (isPlainObject(attrs)) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class' || k === 'className') {
        el.setAttribute('class', Array.isArray(v) ? v.filter(Boolean).join(' ') : String(v));
      } else if (k === 'style' && typeof v === 'object') {
        Object.assign(el.style, v);
      } else if (k === 'dataset' && typeof v === 'object') {
        for (const [dk, dv] of Object.entries(v)) {
          if (dv !== undefined && dv !== null) el.dataset[dk] = String(dv);
        }
      } else if (k.startsWith('on') && typeof v === 'function') {
        el.addEventListener(k.slice(2).toLowerCase(), v);
      } else {
        el.setAttribute(k, v === true ? '' : String(v));
      }
    }
  } else if (attrs !== undefined) {
    startChildren = [attrs, ...children];
  }
  appendChildren(el, startChildren);
  return el;
}

/** 把带 {name} 占位符的文案拆成节点数组，按占位符把 DOM 节点插回去（不用 innerHTML） */
export function richText(template, slots) {
  const out = [];
  const re = /\{([A-Za-z_][A-Za-z0-9_]*)\}/g;
  let last = 0;
  for (const m of template.matchAll(re)) {
    if (m.index > last) out.push(template.slice(last, m.index));
    out.push(m[1] in slots ? slots[m[1]] : m[0]);
    last = m.index + m[0].length;
  }
  if (last < template.length) out.push(template.slice(last));
  return out;
}

// 图标：24 网格、1.5 线宽、方头尖角，和纸面风格一致
const ICONS = {
  server: [
    ['rect', { x: '3.75', y: '4.75', width: '16.5', height: '6' }],
    ['rect', { x: '3.75', y: '13.25', width: '16.5', height: '6' }],
    ['path', { d: 'M7 7.75h2M7 16.25h2' }],
  ],
  terminal: [
    ['rect', { x: '3.75', y: '4.75', width: '16.5', height: '14.5' }],
    ['path', { d: 'M7.5 9.5 10.5 12l-3 2.5M12.5 15h4' }],
  ],
  key: [
    ['circle', { cx: '8', cy: '12', r: '3.75' }],
    ['path', { d: 'M11.75 12h8.5M17.25 12v3M20.25 12v2.25' }],
  ],
  fingerprint: [
    ['path', { d: 'M5.75 16.5V11a6.25 6.25 0 0 1 11-4' }],
    ['path', { d: 'M18 9.75c.15.4.25.8.25 1.25v2.5' }],
    ['path', { d: 'M8.75 19.25V11a3.25 3.25 0 0 1 6.5 0v2' }],
    ['path', { d: 'M15.25 16v3.25M12 11v8.25M18.25 16.5v1' }],
  ],
  token: [
    ['path', { d: 'M3.75 6.75h16.5v3.5a1.75 1.75 0 0 0 0 3.5v3.5H3.75v-3.5a1.75 1.75 0 0 0 0-3.5z' }],
    ['path', { d: 'M14.5 7.75v1.5M14.5 11.25v1.5M14.5 14.75v1.5' }],
  ],
  settings: [
    ['path', { d: 'M4.75 7.5h8.5M17 7.5h2.25M4.75 16.5h2.5M11 16.5h8.25' }],
    ['rect', { x: '13.25', y: '5.5', width: '3.75', height: '4' }],
    ['rect', { x: '7.25', y: '14.5', width: '3.75', height: '4' }],
  ],
  audit: [
    ['path', { d: 'M5.75 3.75h9.5l3 3v13.5H5.75z' }],
    ['path', { d: 'M15.25 3.75v3h3M8.75 11h6.5M8.75 14h6.5M8.75 17h3.5' }],
  ],
  play: [
    ['path', { d: 'M4.75 5.75h14.5v12.5H4.75z' }],
    ['path', { d: 'm10 9.25 4.5 2.75-4.5 2.75z' }],
  ],
  // 播放器的播放、暂停（实心三角、两道竖线）
  playOn: [['path', { d: 'm7.75 5.5 10.5 6.5-10.5 6.5z', fill: 'currentColor' }]],
  pause: [['path', { d: 'M8.5 5.75v12.5M15.5 5.75v12.5', 'stroke-width': '2.5' }]],
  shield: [['path', { d: 'M4.75 9V4.75H9M15 4.75h4.25V9M19.25 15v4.25H15M9 19.25H4.75V15M8 12h8' }]],
  // 授权：盾牌里一个对勾（OAuth 授权）
  grant: [
    ['path', { d: 'M12 3.75 19.25 6.5V12c0 3.6-2.6 6.4-7.25 8.25C7.35 18.4 4.75 15.6 4.75 12V6.5z' }],
    ['path', { d: 'm8.75 11.75 2.25 2.25 4.25-4.5' }],
  ],
  // 证书：一张纸，右下角盖着带飘带的印（主机 CA）
  certificate: [
    ['path', { d: 'M12 16.25H3.75V4.75h16.5v6' }],
    ['path', { d: 'M7 8.5h7M7 12h3.5' }],
    ['circle', { cx: '16.75', cy: '14.5', r: '2.5' }],
    ['path', { d: 'M15 17v3.5l1.75-1.25 1.75 1.25V17' }],
  ],
  // 名片：左边人像，右边两行名字（身份别名）
  idcard: [
    ['rect', { x: '3.75', y: '5.75', width: '16.5', height: '12.5' }],
    ['circle', { cx: '8.75', cy: '10.25', r: '1.5' }],
    ['path', { d: 'M6.25 15.25c0-1.5 1.1-2.5 2.5-2.5s2.5 1 2.5 2.5' }],
    ['path', { d: 'M14 10.25h3.5M14 13.75h2.25' }],
  ],
  plus: [['path', { d: 'M12 5v14M5 12h14' }]],
  chevron: [['path', { d: 'm7.5 10 4.5 4.5 4.5-4.5' }]],
  book: [['path', { d: 'M12 6.75c-1.9-1.3-4.4-2-7.25-2v13c2.85 0 5.35.7 7.25 2 1.9-1.3 4.4-2 7.25-2v-13c-2.85 0-5.35.7-7.25 2zM12 6.75v13' }]],
  refresh: [
    ['path', { d: 'M19.25 12A7.25 7.25 0 1 1 17 6.75' }],
    ['path', { d: 'M19.25 4.25v4.5h-4.5' }],
  ],
  search: [
    ['circle', { cx: '10.5', cy: '10.5', r: '5.75' }],
    ['path', { d: 'm15 15 4.75 4.75' }],
  ],
  filter: [['path', { d: 'M4.75 5.75h14.5l-5.5 6.5v6l-3.5 1.5v-7.5z' }]],
  copy: [
    ['rect', { x: '8.75', y: '8.75', width: '11.5', height: '11.5' }],
    ['path', { d: 'M15.25 8.75v-5H3.75v11.5h5' }],
  ],
  check: [['path', { d: 'm5 12.5 4.5 4.5L19 7.5' }]],
  close: [['path', { d: 'm6.5 6.5 11 11M17.5 6.5l-11 11' }]],
  edit: [
    ['path', { d: 'm4.75 19.25 1-4.25 9.75-9.75 3.25 3.25L9 18.25z' }],
    ['path', { d: 'm13.25 7.5 3.25 3.25' }],
  ],
  trash: [['path', { d: 'M4.75 6.75h14.5M9.75 6.75v-3h4.5v3M6.75 6.75l.9 13.5h8.7l.9-13.5M10.25 10.5v6M13.75 10.5v6' }]],
  lock: [
    ['rect', { x: '5.75', y: '10.75', width: '12.5', height: '9.5' }],
    ['path', { d: 'M8.75 10.75V8a3.25 3.25 0 0 1 6.5 0v2.75' }],
  ],
  more: [['path', { d: 'M5 11h2v2H5zM11 11h2v2h-2zM17 11h2v2h-2z', fill: 'currentColor', stroke: 'none' }]],
  fold: [
    ['rect', { x: '3.75', y: '4.75', width: '16.5', height: '14.5' }],
    ['path', { d: 'M9.25 4.75v14.5M15.5 9.5 13 12l2.5 2.5' }],
  ],
  sun: [
    ['circle', { cx: '12', cy: '12', r: '3.75' }],
    ['path', { d: 'M12 2.75v2.5M12 18.75v2.5M2.75 12h2.5M18.75 12h2.5M5.45 5.45l1.77 1.77M16.78 16.78l1.77 1.77M5.45 18.55l1.77-1.77M16.78 7.22l1.77-1.77' }],
  ],
  moon: [['path', { d: 'M19.25 14.5A7.75 7.75 0 1 1 9.5 4.75a6.25 6.25 0 0 0 9.75 9.75z' }]],
  monitor: [
    ['rect', { x: '3.75', y: '4.75', width: '16.5', height: '11.5' }],
    ['path', { d: 'M9 20.25h6M12 16.25v4' }],
  ],
  logout: [
    ['path', { d: 'M10.25 4.75h-5.5v14.5h5.5' }],
    ['path', { d: 'm14.5 8 4 4-4 4M18.5 12H9.5' }],
  ],
  alert: [
    ['path', { d: 'M12 3.75 20.75 19.25H3.25z' }],
    ['path', { d: 'M12 10v4.5M12 16.75v.5' }],
  ],
  info: [
    ['rect', { x: '3.75', y: '3.75', width: '16.5', height: '16.5' }],
    ['path', { d: 'M12 10.75v5.5M12 7.5v.5' }],
  ],
  eye: [
    ['path', { d: 'M2.75 12S6 6.25 12 6.25 21.25 12 21.25 12 18 17.75 12 17.75 2.75 12 2.75 12z' }],
    ['circle', { cx: '12', cy: '12', r: '2.75' }],
  ],
  upload: [['path', { d: 'M4.75 15v4.25h14.5V15M12 15.5V4.75M7.75 9 12 4.75 16.25 9' }]],
  download: [['path', { d: 'M4.75 15v4.25h14.5V15M12 4.75V15.5M7.75 11.25 12 15.5l4.25-4.25' }]],
  arrowLeft: [['path', { d: 'M19.25 12H5.5M10.5 6.75 5.25 12l5.25 5.25' }]],
  arrowUp: [['path', { d: 'M12 19.25V5.5M6.75 10.5 12 5.25l5.25 5.25' }]],
  arrowDown: [['path', { d: 'M12 4.75v13.75M6.75 13.5 12 18.75l5.25-5.25' }]],
  plug: [['path', { d: 'M9 3.75v4.5M15 3.75v4.5M5.75 8.25h12.5v3.5a6.25 6.25 0 0 1-12.5 0zM12 18v2.25' }]],
  overview: [
    ['rect', { x: '3.75', y: '3.75', width: '7', height: '7' }],
    ['rect', { x: '13.25', y: '3.75', width: '7', height: '4.5' }],
    ['rect', { x: '3.75', y: '13.25', width: '7', height: '7' }],
    ['rect', { x: '13.25', y: '10.75', width: '7', height: '9.5' }],
  ],
};

export function svgIcon(name, size = 16) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.5');
  svg.setAttribute('stroke-linecap', 'square');
  svg.setAttribute('stroke-linejoin', 'miter');
  svg.setAttribute('aria-hidden', 'true');
  svg.classList.add('icon');
  const shapes = ICONS[name] || ICONS.info;
  for (const [tag, attrs] of shapes) {
    const node = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, v);
    }
    svg.appendChild(node);
  }
  return svg;
}

/** 标志：墨色方块里一道亮灯的拱门。lamp 为真时播放一次"点灯"动画 */
export function logoMark(size = 22, { lamp = false } = {}) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 32 32');
  svg.setAttribute('width', String(size));
  svg.setAttribute('height', String(size));
  svg.setAttribute('aria-hidden', 'true');
  svg.classList.add('logo');
  if (lamp) svg.classList.add('lamp');
  const blk = document.createElementNS(SVG_NS, 'rect');
  blk.setAttribute('width', '32');
  blk.setAttribute('height', '32');
  blk.setAttribute('class', 'logo-blk');
  const door = document.createElementNS(SVG_NS, 'path');
  door.setAttribute('d', 'M10 32V18.5a6 6 0 0 1 12 0V32z');
  door.setAttribute('class', 'logo-door');
  svg.append(blk, door);
  return svg;
}

/** 只有图标的按钮，文字放在悬停提示和读屏标签里 */
export function iconButton(icon, label, onClick, { tone = '', size = 16, bordered = false, attrs = {} } = {}) {
  return h(
    'button',
    {
      type: 'button',
      class: ['btn-icon', tone ? `btn-icon-${tone}` : '', bordered ? 'btn-icon-bordered' : ''],
      'aria-label': label,
      dataset: { tip: label },
      onClick,
      ...attrs,
    },
    svgIcon(icon, size),
  );
}

// 悬停提示：所有带 data-tip 的元素和说明图标（infoTip）共用一个提示框。
// 鼠标第一次停上去要等 --tip-delay 才出现，免得扫过一排按钮时连着闪；
// 提示刚消失（--tip-warm 以内）又移到旁边的按钮，就立刻出现、不播动画。键盘聚焦不用等。
// 说明图标和带虚线的说明文字（.tip-text）还能点一下打开、再点一下收起（手机上没有悬停），Esc 也能收起。
const TIP_ID = 'cfssh-tip';
const TIP_SELECTOR = '[data-tip], .info-tip';
let tipEl = null;
let tipTarget = null; // 正在显示或者正在等着显示提示的元素
let tipTimer = 0;
let tipHiddenAt = -Infinity;

function releaseTipTarget() {
  if (tipTarget && tipTarget.getAttribute('aria-describedby') === TIP_ID) tipTarget.removeAttribute('aria-describedby');
}

function hideTip() {
  clearTimeout(tipTimer);
  releaseTipTarget();
  tipTarget = null;
  if (tipEl && !tipEl.hidden) {
    tipEl.hidden = true;
    tipHiddenAt = performance.now();
  }
}

/** 鼠标悬停：按上面的规则决定等不等 */
function hoverTip(target) {
  clearTimeout(tipTimer);
  const shown = tipEl && !tipEl.hidden;
  if (shown || performance.now() - tipHiddenAt < cssMs('--tip-warm', 300)) {
    showTip(target, false);
    return;
  }
  tipTarget = target;
  tipTimer = setTimeout(() => {
    if (tipTarget === target && target.isConnected) showTip(target);
  }, cssMs('--tip-delay', 400));
}

function showTip(target, animate = true) {
  clearTimeout(tipTimer);
  const rich = typeof target.tipContent === 'function' ? target.tipContent : null;
  const text = target.dataset.tip;
  if (!rich && !text) return hideTip();
  // 侧栏展开时菜单本身有文字，不用再提示
  if (target.closest('.sidebar') && !document.documentElement.hasAttribute('data-sidebar')) return hideTip();
  if (!tipEl || !tipEl.isConnected) {
    tipEl = h('div', { class: 'tip', id: TIP_ID, role: 'tooltip', hidden: true });
    document.body.appendChild(tipEl);
  }
  if (tipTarget !== target) releaseTipTarget();
  tipTarget = target;
  if (rich) {
    clear(tipEl);
    tipEl.append(...[rich()].flat().filter((x) => x !== null && x !== undefined && x !== false));
    target.setAttribute('aria-describedby', TIP_ID);
  } else {
    tipEl.textContent = text;
  }
  tipEl.classList.toggle('is-wide', Boolean(rich));
  tipEl.classList.toggle('no-anim', !animate);
  tipEl.hidden = false;
  const r = target.getBoundingClientRect();
  const side = target.closest('.sidebar') ? 'right' : 'top';
  tipEl.dataset.side = side;
  const tw = tipEl.offsetWidth;
  const th = tipEl.offsetHeight;
  let left;
  let top;
  if (side === 'right') {
    left = target.closest('.sidebar').getBoundingClientRect().right + 8;
    top = r.top + r.height / 2 - th / 2;
  } else {
    left = Math.min(Math.max(8, r.left + r.width / 2 - tw / 2), window.innerWidth - tw - 8);
    top = r.top - th - 6;
    if (top < 8) top = r.bottom + 6;
  }
  tipEl.style.left = `${Math.round(left)}px`;
  tipEl.style.top = `${Math.round(top)}px`;
}

export function initTooltips() {
  if (initTooltips.done) return;
  initTooltips.done = true;
  const hoverable = window.matchMedia('(hover: hover)');
  const tipOf = (e) => (e.target instanceof Element ? e.target.closest(TIP_SELECTOR) : null);
  const infoOf = (e) => (e.target instanceof Element ? e.target.closest('.info-tip, .tip-text') : null);
  document.addEventListener('mouseover', (e) => {
    if (!hoverable.matches) return;
    const t = tipOf(e);
    if (t === tipTarget) return;
    if (t) hoverTip(t);
    else hideTip();
  });
  document.addEventListener('focusin', (e) => {
    const t = tipOf(e);
    if (t && t.matches(':focus-visible')) showTip(t);
    else if (t !== tipTarget) hideTip();
  });
  document.addEventListener('focusout', hideTip);
  document.addEventListener('mousedown', (e) => {
    const info = infoOf(e);
    if (info && info === tipTarget) return;
    hideTip();
  });
  document.addEventListener('click', (e) => {
    const info = infoOf(e);
    if (!info) return;
    if (info === tipTarget && tipEl && !tipEl.hidden) hideTip();
    else showTip(info);
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && tipEl && !tipEl.hidden) hideTip();
  });
  window.addEventListener('scroll', hideTip, true);
  window.addEventListener('resize', hideTip);
}

/**
 * 说明图标：悬停、键盘聚焦或者点一下就显示说明（手机上点一下）。较长的解释放这里，页面上只留标签。
 * content 是字符串，或者返回字符串、节点（可以是数组）的函数：显示的时候才调用，内容跟着当前状态和语言走。
 * 不要放进 <label> 里：点它会连带切换 label 对应的输入框
 */
export function infoTip(content, label = t('查看说明')) {
  const btn = h('button', { type: 'button', class: 'info-tip', 'aria-label': label }, svgIcon('info', 14));
  btn.tipContent = typeof content === 'function' ? content : () => content;
  return btn;
}

/** 标签加说明图标：标签文字照旧（可以是 <label for>），图标跟在后面 */
export function withTip(labelEl, content) {
  return h('span', { class: 'label-with-tip' }, labelEl, infoTip(content));
}

// ---------- 下拉列表 ----------
// 原生 <select> 留在页面里做数据源（value、change 事件、表单读取都不变），
// 旁边放一个按钮，点开是纸色的列表。页面里新加的 select 会被自动接管。

const nativeValue = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');
let ddMenu = null;
let ddOwner = null; // 当前打开的 { sel, trigger }
let ddActive = -1;
let ddTyped = '';
let ddTypedAt = 0;
let ddSeq = 0;
let ddCloseSeq = 0;

function ddOptions(sel) {
  return Array.from(sel.options).filter((o) => !o.hidden);
}

function ddLabelFor(sel) {
  if (sel.getAttribute('aria-label')) return sel.getAttribute('aria-label');
  if (sel.id) {
    const lab = document.querySelector(`label[for="${CSS.escape(sel.id)}"]`);
    if (lab) return lab.textContent.replace(/\*$/, '').trim();
  }
  return '';
}

function ddSync(sel, trigger) {
  const opt = sel.options[sel.selectedIndex];
  trigger.querySelector('.dd-label').textContent = opt ? opt.textContent : '';
  trigger.hidden = sel.hidden;
  trigger.disabled = sel.disabled;
  const cls = Array.from(sel.classList).filter((c) => c !== 'dd-native');
  trigger.className = ['dd-trigger', ...cls].join(' ');
  const name = ddLabelFor(sel);
  if (name) trigger.setAttribute('aria-label', t('{name}：{value}', { name, value: opt ? opt.textContent : '' }));
  if (ddOwner && ddOwner.sel === sel && (sel.hidden || sel.disabled || !sel.isConnected)) closeDropdown({ instant: true });
}

function ddSetActive(i, scroll = true) {
  if (!ddMenu) return;
  const items = ddMenu.children;
  if (!items.length) return;
  ddActive = Math.max(0, Math.min(items.length - 1, i));
  for (let k = 0; k < items.length; k++) items[k].classList.toggle('is-active', k === ddActive);
  const el = items[ddActive];
  ddMenu.setAttribute('aria-activedescendant', el.id);
  if (scroll) el.scrollIntoView({ block: 'nearest' });
}

function ddMove(step) {
  const items = Array.from(ddMenu.children);
  let i = ddActive;
  for (let n = 0; n < items.length; n++) {
    i = (i + step + items.length) % items.length;
    if (items[i].getAttribute('aria-disabled') !== 'true') break;
  }
  ddSetActive(i);
}

function ddChoose(i, viaKeyboard = false) {
  if (!ddOwner) return;
  const { sel, trigger } = ddOwner;
  const item = ddMenu.children[i];
  if (!item || item.getAttribute('aria-disabled') === 'true') return;
  const opt = ddOptions(sel)[i];
  closeDropdown({ instant: viaKeyboard });
  trigger.focus();
  if (!opt || opt.value === sel.value) return;
  nativeValue.set.call(sel, opt.value);
  ddSync(sel, trigger);
  sel.dispatchEvent(new Event('input', { bubbles: true }));
  sel.dispatchEvent(new Event('change', { bubbles: true }));
}

function ddPlace(trigger) {
  const r = trigger.getBoundingClientRect();
  const st = ddMenu.style;
  st.minWidth = `${Math.round(r.width)}px`;
  st.maxHeight = '';
  const mh = Math.min(ddMenu.scrollHeight, 320);
  const below = window.innerHeight - r.bottom - 8;
  const above = r.top - 8;
  const up = below < mh && above > below;
  const room = Math.max(120, up ? above : below);
  st.maxHeight = `${Math.min(320, room)}px`;
  st.top = up ? '' : `${Math.round(r.bottom + 4)}px`;
  st.bottom = up ? `${Math.round(window.innerHeight - r.top + 4)}px` : '';
  const w = ddMenu.offsetWidth;
  st.left = `${Math.round(Math.max(8, Math.min(r.left, window.innerWidth - w - 8)))}px`;
  ddMenu.dataset.side = up ? 'top' : 'bottom';
}

/** viaKeyboard：用键盘打开（方向键、回车、空格）时直接出现，不播动画 */
function openDropdown(sel, trigger, viaKeyboard = false) {
  if (ddOwner && ddOwner.sel === sel) return closeDropdown({ instant: viaKeyboard });
  closeDropdown({ instant: true });
  if (!ddMenu) {
    ddMenu = h('div', { class: 'dd-menu', role: 'listbox', tabindex: '-1', hidden: true });
    ddMenu.addEventListener('keydown', ddKeydown);
    ddMenu.addEventListener('mousemove', (e) => {
      const item = e.target instanceof Element ? e.target.closest('.dd-opt') : null;
      if (item) ddSetActive(Array.prototype.indexOf.call(ddMenu.children, item), false);
    });
    ddMenu.addEventListener('click', (e) => {
      const item = e.target instanceof Element ? e.target.closest('.dd-opt') : null;
      if (item) ddChoose(Array.prototype.indexOf.call(ddMenu.children, item));
    });
    document.body.appendChild(ddMenu);
  }
  const opts = ddOptions(sel);
  const base = `dd-${++ddSeq}`;
  ddMenu.replaceChildren(
    ...opts.map((o, i) =>
      h(
        'div',
        {
          id: `${base}-${i}`,
          class: 'dd-opt',
          role: 'option',
          'aria-selected': o.selected ? 'true' : 'false',
          'aria-disabled': o.disabled ? 'true' : undefined,
        },
        h('span', { class: 'dd-mark', 'aria-hidden': 'true' }),
        h('span', { class: 'dd-text' }, o.textContent),
      ),
    ),
  );
  const name = ddLabelFor(sel);
  if (name) ddMenu.setAttribute('aria-label', name);
  else ddMenu.removeAttribute('aria-label');
  ddOwner = { sel, trigger };
  // 上一次的退场还没播完就又打开：先收干净再重新进场
  ddCloseSeq++;
  ddMenu.hidden = true;
  ddMenu.classList.remove('is-closing');
  ddMenu.classList.toggle('no-anim', viaKeyboard);
  ddMenu.hidden = false;
  ddPlace(trigger);
  // 量完尺寸才知道往上还是往下弹：方向定了以后重新显示一次，进场才按这个方向播
  ddMenu.hidden = true;
  void ddMenu.offsetWidth;
  ddMenu.hidden = false;
  trigger.setAttribute('aria-expanded', 'true');
  const cur = opts.findIndex((o) => o.selected);
  ddSetActive(cur >= 0 ? cur : 0);
  ddMenu.focus({ preventScroll: true });
  hideTip();
}

/** 关掉下拉。默认淡出后再隐藏；instant（键盘操作、页面滚动、窗口变化）时直接隐藏 */
export function closeDropdown({ instant = false } = {}) {
  if (!ddOwner) return;
  ddOwner.trigger.setAttribute('aria-expanded', 'false');
  ddOwner = null;
  if (!ddMenu) return;
  const my = ++ddCloseSeq;
  if (instant || ddMenu.classList.contains('no-anim')) {
    ddMenu.hidden = true;
    return;
  }
  ddMenu.classList.add('is-closing');
  afterAnimations(ddMenu, { subtree: false }).then(() => {
    if (my !== ddCloseSeq) return;
    ddMenu.hidden = true;
    ddMenu.classList.remove('is-closing');
  });
}

function ddKeydown(e) {
  if (!ddOwner) return;
  const { trigger } = ddOwner;
  switch (e.key) {
    case 'ArrowDown':
      e.preventDefault();
      ddMove(1);
      return;
    case 'ArrowUp':
      e.preventDefault();
      ddMove(-1);
      return;
    case 'Home':
      e.preventDefault();
      ddSetActive(0);
      return;
    case 'End':
      e.preventDefault();
      ddSetActive(ddMenu.children.length - 1);
      return;
    case 'Enter':
    case ' ':
      e.preventDefault();
      ddChoose(ddActive, true);
      return;
    case 'Escape':
    case 'Tab':
      e.preventDefault();
      e.stopPropagation();
      closeDropdown({ instant: true });
      trigger.focus();
      return;
    default:
      if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
        // 输入首字母跳到对应项
        const now = Date.now();
        ddTyped = now - ddTypedAt > 700 ? e.key.toLowerCase() : ddTyped + e.key.toLowerCase();
        ddTypedAt = now;
        const items = Array.from(ddMenu.children);
        const hit = items.findIndex((it) => it.textContent.toLowerCase().startsWith(ddTyped));
        if (hit >= 0) ddSetActive(hit);
      }
  }
}

function enhanceSelect(sel) {
  if (sel.dataset.dd || sel.multiple || sel.size > 1) return;
  sel.dataset.dd = '1';
  const trigger = h(
    'button',
    {
      type: 'button',
      'aria-haspopup': 'listbox',
      'aria-expanded': 'false',
      // 回车、空格触发的点击 detail 是 0
      onClick: (e) => openDropdown(sel, trigger, e.detail === 0),
      onKeydown: (e) => {
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
          e.preventDefault();
          openDropdown(sel, trigger, true);
        }
      },
    },
    h('span', { class: 'dd-label' }),
    svgIcon('chevron', 14),
  );
  sel.classList.add('dd-native');
  sel.tabIndex = -1;
  sel.setAttribute('aria-hidden', 'true');
  sel.after(trigger);
  // 代码里直接给 value 赋值不会触发事件，在这里顺手刷新按钮上的文字
  Object.defineProperty(sel, 'value', {
    configurable: true,
    get: () => nativeValue.get.call(sel),
    set: (v) => {
      nativeValue.set.call(sel, v);
      ddSync(sel, trigger);
    },
  });
  sel.focus = (opts) => trigger.focus(opts);
  new MutationObserver(() => ddSync(sel, trigger)).observe(sel, {
    childList: true,
    subtree: true,
    characterData: true,
    attributes: true,
    attributeFilter: ['hidden', 'disabled', 'class', 'aria-label'],
  });
  ddSync(sel, trigger);
}

function enhanceWithin(node) {
  if (!(node instanceof Element)) return;
  if (node.tagName === 'SELECT') enhanceSelect(node);
  else for (const sel of node.querySelectorAll('select')) enhanceSelect(sel);
}

export function initSelects() {
  if (initSelects.done) return;
  initSelects.done = true;
  enhanceWithin(document.body);
  new MutationObserver((records) => {
    for (const r of records) for (const n of r.addedNodes) enhanceWithin(n);
    if (ddOwner && !ddOwner.trigger.isConnected) closeDropdown({ instant: true });
  }).observe(document.body, { childList: true, subtree: true });
  document.addEventListener(
    'mousedown',
    (e) => {
      if (!ddOwner) return;
      if (ddMenu.contains(e.target) || ddOwner.trigger.contains(e.target)) return;
      closeDropdown();
    },
    true,
  );
  window.addEventListener('resize', () => closeDropdown({ instant: true }));
  window.addEventListener(
    'scroll',
    (e) => {
      if (ddOwner && !(e.target instanceof Node && ddMenu.contains(e.target))) closeDropdown({ instant: true });
    },
    true,
  );
  // 点 <label for> 时把焦点交给按钮
  document.addEventListener('click', (e) => {
    const lab = e.target instanceof Element ? e.target.closest('label[for]') : null;
    if (!lab) return;
    const sel = document.getElementById(lab.htmlFor);
    if (sel && sel.tagName === 'SELECT' && sel.dataset.dd) sel.focus();
  });
}

// ---------- 分段切换：选中项背后的滑块 ----------
// 所有 .radio-group 自动加一个滑块，切换时滑到选中项下面

function placeThumb(group, animate) {
  const thumb = group.querySelector(':scope > .radio-thumb');
  if (!thumb) return;
  const pill = Array.from(group.querySelectorAll(':scope > .radio-pill')).find((p) => p.querySelector('input:checked'));
  if (!pill || !pill.offsetWidth) {
    thumb.classList.remove('is-shown');
    return;
  }
  if (!animate || !thumb.classList.contains('is-shown')) thumb.classList.add('no-anim');
  thumb.style.width = `${pill.offsetWidth}px`;
  thumb.style.height = `${pill.offsetHeight}px`;
  thumb.style.transform = `translate(${pill.offsetLeft}px, ${pill.offsetTop}px)`;
  thumb.classList.add('is-shown');
  if (thumb.classList.contains('no-anim')) {
    void thumb.offsetWidth;
    thumb.classList.remove('no-anim');
  }
}

function enhanceRadioGroup(group) {
  if (group.dataset.thumb) return;
  group.dataset.thumb = '1';
  group.prepend(h('span', { class: 'radio-thumb', 'aria-hidden': 'true' }));
  group.addEventListener('change', () => placeThumb(group, true));
  // 首次布局（对话框打开、字体加载）和宽度变化时直接放到位，不做动画
  new ResizeObserver(() => placeThumb(group, false)).observe(group);
  placeThumb(group, false);
}

function enhanceRadioGroupsWithin(node) {
  if (!(node instanceof Element)) return;
  if (node.classList.contains('radio-group')) enhanceRadioGroup(node);
  for (const g of node.querySelectorAll('.radio-group')) enhanceRadioGroup(g);
}

export function initRadioGroups() {
  if (initRadioGroups.done) return;
  initRadioGroups.done = true;
  enhanceRadioGroupsWithin(document.body);
  new MutationObserver((records) => {
    for (const r of records) for (const n of r.addedNodes) enhanceRadioGroupsWithin(n);
  }).observe(document.body, { childList: true, subtree: true });
}

// ---------- 展开收起 ----------

/**
 * 可展开的区域：高度过渡，透明度跟着淡入淡出（展开时稍后跟上，收起时先走）。
 * 返回的元素带 setOpen(on, { animate }) / isOpen()；animate 传 false 时直接到位，不播过渡。
 * 收起时里面的控件不可聚焦（inert）；展开完成后才放开 overflow，免得过渡中内容溢出、展开后焦点框被裁掉。
 */
export function collapsible(content, { open = false, flushTop = false } = {}) {
  const inner = h('div', { class: 'collapse-inner' }, content);
  const box = h('div', { class: ['collapse', open ? 'is-open is-settled' : '', flushTop ? 'collapse-flush' : ''] }, inner);
  inner.inert = !open;
  let seq = 0;
  const settle = () => box.classList.toggle('is-settled', box.classList.contains('is-open'));
  box.setOpen = (on, { animate = true } = {}) => {
    const want = Boolean(on);
    if (want === box.classList.contains('is-open')) return;
    const my = ++seq;
    box.classList.remove('is-settled');
    box.classList.toggle('no-anim', !animate);
    box.classList.toggle('is-open', want);
    inner.inert = !want;
    if (!animate) {
      void box.offsetHeight;
      box.classList.remove('no-anim');
      settle();
      return;
    }
    // 元素不可见时没有过渡，立刻就算结束
    afterAnimations(box, { subtree: false }).then(() => {
      if (my === seq) settle();
    });
  };
  box.isOpen = () => box.classList.contains('is-open');
  return box;
}

/** 换掉容器里的内容：高度从旧内容过渡到新内容，新内容淡入 */
export function swapContent(container, node) {
  const had = container.isConnected && container.offsetHeight > 0;
  animateHeight(container, () => container.replaceChildren(node));
  if (had && node instanceof Element) node.classList.add('swap-in');
}

/**
 * 报错位：平时收着不占地方，报错时展开，不会一下把下面的按钮顶下去；收起时也有过渡。
 * 放进 .stack-sm / .stack-md / .stack-lg / .field 里会自动按那一层的间距留空，放在最前面也可以。
 *   const err = alertSlot();
 *   err.show(t('保存失败'));           // 也可以传节点或节点数组；第二个参数是语气：error / warning / success / info
 *   err.hide();
 * 已经开着时再 show 一次（或者同一轮里先 hide 再 show），文字会重新浮现一下，让人看出这是新的一次结果；
 * 这种情况 show 返回 true。请求进行中不要先 hide：等有了结果再 show 或 hide，页面才不会缩一下又撑开。
 * field 为 true 时是输入框下面的小字报错（.field-error）。
 */
export function alertSlot({ tone = 'error', field = false, content = null, open = false } = {}) {
  const classFor = (tn) => (field ? 'field-error' : `alert alert-${tn}`);
  const box = h('div', { class: classFor(tone) }, content);
  // 收起时内容在 inert 里，不在无障碍树中，展开那一刻填进去的字读屏不会播报。
  // 播报交给常驻在 inert 外面的 live region：先清空，下一帧再写入，同样的报错再出现也会重新播报
  const live = h('div', { class: 'sr-only', role: tone === 'error' ? 'alert' : 'status' });
  const slot = collapsible(box, { open });
  slot.appendChild(live);
  slot.classList.add('alert-slot');
  let hiding = false;
  let liveSeq = 0;
  const announce = (tn) => {
    const my = ++liveSeq;
    live.setAttribute('role', tn === 'error' ? 'alert' : 'status');
    live.textContent = '';
    requestAnimationFrame(() => {
      if (my === liveSeq) live.textContent = box.textContent;
    });
  };
  slot.box = box;
  slot.show = (message, tn = tone) => {
    const again = slot.classList.contains('is-open');
    hiding = false;
    box.className = classFor(tn);
    box.replaceChildren(...[message].flat(Infinity).filter((x) => x !== null && x !== undefined && x !== false));
    slot.setOpen(true);
    announce(tn);
    if (again) {
      void box.offsetWidth;
      box.classList.add('swap-in');
    }
    return again;
  };
  // 晚一拍再收：同一轮里紧跟着又 show（表单重新校验）时不用先收再展
  slot.hide = () => {
    if (hiding || !slot.classList.contains('is-open')) return;
    hiding = true;
    queueMicrotask(() => {
      if (!hiding) return;
      hiding = false;
      liveSeq++;
      live.textContent = '';
      slot.setOpen(false);
    });
  };
  const visuallyOpen = slot.isOpen;
  slot.isOpen = () => visuallyOpen() && !hiding;
  return slot;
}

/** 常用黑名单规则模板 */
export const COMMON_BLACKLIST_RULES = [
  '(^|[;&|()\\s])rm(\\s|$)',
  '(^|[;&|()\\s])(shutdown|reboot|halt|poweroff)(\\s|$)',
  '(^|[;&|()\\s])mkfs(\\.\\w+)?(\\s|$)',
  '(^|[;&|()\\s])dd(\\s|$)',
  '(^|[;&|()\\s])(chmod|chown)\\s+(-\\w*R|--recursive)',
];

/** 命令名单的通用正则说明（可附加一句额外说明） */
export function regexListHint(extra = null) {
  const nodes = richText(t('每行一条 JavaScript 正则。空白写 {ws}，不是 {posix}；白名单要两端锚定 {anchor}。'), {
    ws: h('code', { class: 'mono-inline' }, '\\s'),
    posix: h('code', { class: 'mono-inline' }, '[:space:]'),
    anchor: h('code', { class: 'mono-inline' }, '^…$'),
  });
  if (extra) {
    if (lang === 'en') nodes.push(' ');
    nodes.push(extra);
  }
  return nodes;
}

/** 把常用黑名单规则里尚未包含的行追加到文本框末尾，并触发 input 更新计数与预览 */
export function appendCommonBlacklist(textarea) {
  const existing = new Set(
    textarea.value
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean),
  );
  const toAdd = COMMON_BLACKLIST_RULES.filter((rule) => !existing.has(rule));
  if (toAdd.length > 0) {
    const trimmed = textarea.value.replace(/[\r\n]+$/, '');
    textarea.value = trimmed.trim() ? `${trimmed}\n${toAdd.join('\n')}` : toAdd.join('\n');
    textarea.dispatchEvent(new Event('input', { bubbles: true }));
  }
  return toAdd.length;
}

/**
 * 命令名单：收起时是一行（名称、条数、预览、箭头），点开是文本框。
 * 返回 .field 元素，带 setOpen(on)；校验出错时调用方先 setOpen(true) 再聚焦文本框。
 * action 可选：放在标题行右侧的小按钮节点（如「填入常用规则」）。
 */
export function regexListField({ id, label, textarea, hint = null, errorEl = null, open = false, action = null }) {
  textarea.setAttribute('aria-label', label);
  const count = h('span', { class: 'list-toggle-count' });
  const preview = h('span', { class: 'list-toggle-preview mono' });
  const panel = collapsible(h('div', { class: 'list-panel stack-sm', id: `${id}-panel` }, textarea, hint ? h('span', { class: 'field-hint' }, hint) : null), {
    open,
  });
  const toggle = h(
    'button',
    {
      type: 'button',
      class: 'list-toggle',
      'aria-expanded': String(open),
      'aria-controls': `${id}-panel`,
      onClick: () => setOpen(!panel.isOpen(), true),
    },
    h('span', { class: 'list-toggle-label' }, label, h('span', { class: 'field-label-note' }, t('正则，每行一条'))),
    preview,
    count,
    svgIcon('chevron', 14),
  );
  function paint() {
    const lines = textarea.value
      .split(/\r?\n/)
      .map((x) => x.trim())
      .filter(Boolean);
    count.textContent = lines.length ? t('{n} 条', { n: lines.length }) : t('未设置');
    count.classList.toggle('is-empty', lines.length === 0);
    preview.textContent = lines.join('　'); // i18n-skip
  }
  function setOpen(on, focus = false) {
    panel.setOpen(on);
    toggle.setAttribute('aria-expanded', String(Boolean(on)));
    if (on && focus) textarea.focus({ preventScroll: true });
  }
  textarea.addEventListener('input', paint);
  paint();
  const head = action ? h('div', { class: 'list-head' }, toggle, action) : toggle;
  const field = h('div', { class: 'field list-field' }, head, panel, errorEl);
  field.setOpen = (on) => setOpen(on);
  return field;
}

// Toast 提示
let toastHost = null;

function getToastHost() {
  if (!toastHost || !toastHost.isConnected) {
    toastHost = h('div', { class: 'toast-stack', role: 'status', 'aria-live': 'polite' });
    document.body.appendChild(toastHost);
  }
  return toastHost;
}

export function toast(message, type = 'info', duration = 3500) {
  const host = getToastHost();
  const item = h(
    'div',
    { class: `toast toast-${type}`, role: type === 'error' ? 'alert' : null },
    h('span', { class: 'toast-mark', 'aria-hidden': 'true' }),
    h('span', { class: 'toast-msg' }, message),
    h(
      'button',
      {
        type: 'button',
        class: 'toast-close',
        'aria-label': t('关闭提示'),
        onClick: () => remove(),
      },
      svgIcon('close', 14),
    ),
  );
  // 外面套一层：退场时先淡出，再把这一层的高度收到 0，其余几条顺势挪过去
  const slot = h('div', { class: 'toast-slot' }, h('div', { class: 'toast-clip' }, item));
  let removed = false;
  let timer = null;
  let left = duration;
  let startedAt = 0;
  function remove() {
    if (removed) return;
    removed = true;
    clearTimeout(timer);
    slot.classList.add('is-leaving');
    afterAnimations(slot).then(() => slot.remove());
  }
  // 鼠标停在上面或者键盘聚焦在里面时暂停计时，移开再接着算
  function resume() {
    if (removed || !(duration > 0) || slot.matches(':hover') || slot.contains(document.activeElement)) return;
    clearTimeout(timer);
    startedAt = Date.now();
    timer = setTimeout(remove, left);
  }
  function pause() {
    if (removed || !timer) return;
    clearTimeout(timer);
    timer = null;
    left = Math.max(1000, left - (Date.now() - startedAt));
  }
  slot.addEventListener('mouseenter', pause);
  slot.addEventListener('mouseleave', resume);
  slot.addEventListener('focusin', pause);
  slot.addEventListener('focusout', () => setTimeout(resume, 0));
  host.appendChild(slot);
  resume();
  return remove;
}

// 模态框（支持多层堆叠、Esc 关闭、焦点恢复与焦点循环）
const modalStack = [];
let modalIdSeq = 0;

function getFocusable(container) {
  const nodes = container.querySelectorAll(
    'button:not([disabled]), [href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
  );
  // 收起的折叠区是 inert 而不是 display:none，里面的控件聚焦不了，不能当 Tab 陷阱的首尾
  return Array.from(nodes).filter((el) => el.offsetParent !== null && !el.closest('[inert]'));
}

export function openModal({ title, body, footer, size = 'md', dismissible = true, onClose } = {}) {
  const prevActive = document.activeElement;
  const titleId = `modal-title-${++modalIdSeq}`;
  let busy = false;
  let closed = false;

  const closeBtn = dismissible
    ? h(
        'button',
        {
          type: 'button',
          class: 'btn-icon modal-close',
          'aria-label': t('关闭弹窗'),
          onClick: () => {
            if (!busy) close();
          },
        },
        svgIcon('close', 18),
      )
    : null;

  const bodyEl = h('div', { class: 'modal-body' }, body);
  const footerEl = footer ? h('div', { class: 'modal-footer' }, footer) : null;

  const dialog = h(
    'div',
    {
      class: `modal-dialog modal-${size}`,
      role: 'dialog',
      'aria-modal': 'true',
      'aria-labelledby': titleId,
      tabindex: '-1',
    },
    h('div', { class: 'modal-header' }, h('h3', { id: titleId, class: 'modal-title' }, title || ''), closeBtn),
    bodyEl,
    footerEl,
  );

  const backdrop = h(
    'div',
    {
      class: 'modal-backdrop',
      onMouseDown: (e) => {
        if (e.target === backdrop && dismissible && !busy) close();
      },
    },
    dialog,
  );

  function onKeyDown(e) {
    if (modalStack[modalStack.length - 1] !== handle) return;
    if (e.key === 'Escape') {
      if (dismissible && !busy) {
        e.preventDefault();
        close();
      }
      return;
    }
    if (e.key === 'Tab') {
      const list = getFocusable(dialog);
      if (list.length === 0) {
        e.preventDefault();
        return;
      }
      const first = list[0];
      const last = list[list.length - 1];
      if (e.shiftKey && (document.activeElement === first || document.activeElement === dialog)) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  }

  // instant：不播退场，直接移除（退出登录这类整页切换时用）
  function close({ instant = false } = {}) {
    if (closed) return;
    closed = true;
    const idx = modalStack.indexOf(handle);
    if (idx !== -1) modalStack.splice(idx, 1);
    if (modalStack.length === 0) document.documentElement.classList.remove('has-modal');
    document.removeEventListener('keydown', onKeyDown);
    if (instant) {
      backdrop.remove();
    } else {
      backdrop.classList.add('is-leaving');
      afterAnimations(backdrop).then(() => backdrop.remove());
    }
    if (prevActive && typeof prevActive.focus === 'function' && prevActive.isConnected) {
      prevActive.focus();
    }
    if (typeof onClose === 'function') onClose();
  }

  function setBusy(v) {
    busy = Boolean(v);
    if (closeBtn) closeBtn.disabled = busy;
  }

  const handle = { close, setBusy, el: dialog, bodyEl, footerEl };
  modalStack.push(handle);
  // 弹窗开着时后面的页面不跟着滚（滚轮滚到弹窗里不能滚的地方，不会把页面带走）
  document.documentElement.classList.add('has-modal');
  document.body.appendChild(backdrop);
  document.addEventListener('keydown', onKeyDown);

  requestAnimationFrame(() => {
    const firstInput = dialog.querySelector(
      'input:not([disabled]):not([type="hidden"]), textarea:not([disabled]), select:not([disabled])',
    );
    if (firstInput) {
      firstInput.focus();
    } else {
      const focusables = getFocusable(dialog);
      (focusables[0] || dialog).focus();
    }
  });

  return handle;
}

export function closeAllModals({ instant = false } = {}) {
  while (modalStack.length > 0) {
    modalStack[modalStack.length - 1].close({ instant });
  }
}

export function confirmModal({
  title = t('确认操作'),
  message,
  detail,
  confirmText = t('确认'),
  cancelText = t('取消'),
  danger = false,
  confirmDisabled = false,
  requireInput = null,
  requireLabel = null,
  onConfirm,
}) {
  return new Promise((resolve) => {
    let settled = false;
    const errBox = alertSlot();
    let confirmInput = null;

    const confirmBtn = h(
      'button',
      {
        type: 'button',
        class: danger ? 'btn btn-danger' : 'btn btn-primary',
        disabled: Boolean(confirmDisabled) || Boolean(requireInput),
        onClick: async () => {
          if (confirmDisabled) return;
          if (requireInput && confirmInput && confirmInput.value !== requireInput) return;
          if (typeof onConfirm !== 'function') {
            settled = true;
            modal.close();
            resolve(true);
            return;
          }
          modal.setBusy(true);
          const done = busyAfter(confirmBtn, t('处理中…'));
          cancelBtn.disabled = true;
          // 输入框只读而不是禁用：样式不跳，焦点也不丢
          if (confirmInput) confirmInput.readOnly = true;
          let failed = null;
          try {
            await onConfirm();
          } catch (err) {
            failed = err || new Error(t('操作失败'));
          }
          await done();
          if (!failed) {
            settled = true;
            modal.close();
            resolve(true);
            return;
          }
          // 上一次的报错留到这一次有结果才换，对话框不会缩一下又撑开
          errBox.show(failed.message || t('操作失败'));
          modal.setBusy(false);
          cancelBtn.disabled = false;
          if (confirmInput) confirmInput.readOnly = false;
        },
      },
      confirmText,
    );

    const cancelBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-secondary',
        onClick: () => modal.close(),
      },
      cancelText,
    );

    const bodyNodes = [errBox];
    if (message) {
      bodyNodes.push(h('p', { class: 'confirm-message' }, message));
    }
    if (detail) {
      bodyNodes.push(h('div', { class: 'confirm-detail' }, detail));
    }
    if (requireInput) {
      confirmInput = h('input', {
        type: 'text',
        class: 'input mono',
        placeholder: requireInput,
        autocomplete: 'off',
        onInput: () => {
          confirmBtn.disabled = Boolean(confirmDisabled) || confirmInput.value !== requireInput;
        },
        onKeydown: (e) => {
          if (e.key === 'Enter' && !confirmBtn.disabled) {
            e.preventDefault();
            confirmBtn.click();
          }
        },
      });
      bodyNodes.push(
        h(
          'div',
          { class: 'field' },
          h(
            'label',
            { class: 'field-label' },
            requireLabel || t('请输入名称以确认：'),
            ' ',
            h('code', { class: 'mono-inline' }, requireInput),
          ),
          confirmInput,
        ),
      );
    }

    const modal = openModal({
      title,
      body: h('div', { class: 'stack-md' }, bodyNodes),
      footer: [cancelBtn, confirmBtn],
      size: 'sm',
      onClose: () => {
        if (!settled) resolve(false);
      },
    });
  });
}

// ---------- 按钮忙碌态 ----------
// 按钮原来的文字留着，后面加一个闪烁块；按钮不变灰、不变宽。读屏靠 aria-busy 和藏起来的忙碌文字。

const busyParts = new WeakMap(); // 按钮 -> { nodes, style }：加进去的节点和动过的内联样式

function showBusy(btn, busyLabel) {
  if (busyParts.has(btn)) return;
  const iconOnly = btn.classList.contains('btn-icon');
  const nodes = [h('span', { class: 'spinner', 'aria-hidden': 'true' })];
  if (!iconOnly) nodes.push(h('span', { class: 'sr-only' }, busyLabel));
  const style = { minWidth: btn.style.minWidth, paddingLeft: btn.style.paddingLeft, paddingRight: btn.style.paddingRight };
  busyParts.set(btn, { nodes, style });
  const width = btn.getBoundingClientRect().width;
  btn.classList.add('is-busy');
  btn.setAttribute('aria-busy', 'true');
  btn.append(...nodes);
  if (iconOnly || !width) return;
  // 宽度锁在原来的大小：多出来的闪烁块从两边的内边距里匀
  btn.style.minWidth = `${width}px`;
  const extra = btn.getBoundingClientRect().width - width;
  if (extra > 0.5) {
    const cs = getComputedStyle(btn);
    const pl = parseFloat(cs.paddingLeft) || 0;
    const pr = parseFloat(cs.paddingRight) || 0;
    const cut = Math.min(extra / 2, Math.max(0, Math.min(pl, pr) - 2));
    btn.style.paddingLeft = `${pl - cut}px`;
    btn.style.paddingRight = `${pr - cut}px`;
  }
}

function clearBusy(btn) {
  const parts = busyParts.get(btn);
  if (!parts) return;
  busyParts.delete(btn);
  for (const n of parts.nodes) n.remove();
  Object.assign(btn.style, parts.style);
  btn.classList.remove('is-busy');
  btn.removeAttribute('aria-busy');
}

/** 立刻切换按钮的忙碌态。新代码用 busyAfter：请求很快时什么都不闪 */
export function setButtonBusy(btn, busy, busyLabel = t('处理中…')) {
  if (busy) {
    btn.disabled = true;
    btn.classList.add('is-pending');
    showBusy(btn, busyLabel);
  } else {
    clearBusy(btn);
    btn.classList.remove('is-pending');
    btn.disabled = false;
  }
}

/**
 * 请求期间的按钮：立刻锁住防止重复点，但样子不变；超过 --busy-delay 还没结束才出现闪烁块，
 * 一旦出现至少停 --busy-min，免得一闪而过。
 *   const done = busyAfter(btn, t('保存中…'));
 *   try { await save(); } finally { await done(); }
 * done() 恢复按钮，返回的 Promise 在按钮恢复后结束：等它结束再显示结果（关弹窗、报错），可以重复调用。
 */
export function busyAfter(btn, busyLabel = t('处理中…')) {
  let shownAt = 0;
  let finished = null;
  btn.disabled = true;
  btn.classList.add('is-pending');
  const timer = setTimeout(() => {
    shownAt = Date.now();
    showBusy(btn, busyLabel);
  }, cssMs('--busy-delay', 200));
  return function done() {
    if (finished) return finished;
    clearTimeout(timer);
    const wait = shownAt ? Math.max(0, cssMs('--busy-min', 400) - (Date.now() - shownAt)) : 0;
    finished = new Promise((resolve) => {
      const restore = () => {
        clearBusy(btn);
        btn.classList.remove('is-pending');
        btn.disabled = false;
        resolve();
      };
      if (wait > 0) setTimeout(restore, wait);
      else restore();
    });
    return finished;
  };
}

/**
 * 等结果的时候让旧内容变淡（超过 --busy-delay 才开始），不清空。返回恢复函数。
 * 执行命令、刷新列表这类「旧结果还在、新结果在路上」的地方用。
 */
export function dimWhileBusy(el) {
  el.classList.add('dimmable');
  const timer = setTimeout(() => {
    el.classList.add('is-stale');
    el.setAttribute('aria-busy', 'true');
  }, cssMs('--busy-delay', 200));
  return () => {
    clearTimeout(timer);
    el.classList.remove('is-stale');
    el.removeAttribute('aria-busy');
  };
}

/** 复制按钮：复制成功后图标换成对勾，1.2 秒后恢复 */
// ---------- 分页 ----------

export const PAGE_SIZES = [50, 100, 200];

/** 页码列表：页数多时只留首尾和当前页附近，中间用 null 表示省略 */
function pageItems(cur, last) {
  if (last <= 7) return Array.from({ length: last }, (_, i) => i + 1);
  const set = new Set([1, last, cur - 1, cur, cur + 1]);
  if (cur <= 3) [2, 3, 4].forEach((n) => set.add(n));
  if (cur >= last - 2) [last - 3, last - 2, last - 1].forEach((n) => set.add(n));
  const nums = [...set].filter((n) => n >= 1 && n <= last).sort((a, b) => a - b);
  const out = [];
  nums.forEach((n, i) => {
    if (i > 0 && n - nums[i - 1] > 1) out.push(null);
    out.push(n);
  });
  return out;
}

/** 列表分页的状态：每个视图一份，筛选变了调 reset() 回到第一页 */
export function pageState(size = PAGE_SIZES[0]) {
  return {
    page: 1,
    size,
    reset() {
      this.page = 1;
    },
    /** 前端分页：按当前页切出这一页，页码越界时自动拉回 */
    slice(items) {
      const last = Math.max(1, Math.ceil(items.length / this.size));
      if (this.page > last) this.page = last;
      return items.slice((this.page - 1) * this.size, this.page * this.size);
    },
  };
}

/**
 * 分页条。总数不超过最小的每页条数时不显示（返回 null）。
 * onChange(page, size) 由调用方负责重新取数或重画。
 */
/** more：total 只是已经数到的条数，后面还有（显示成「共 N+ 条」） */
export function pager({ total, page, size, onChange, more = false }) {
  if (!(total > PAGE_SIZES[0])) return null;
  const last = Math.max(1, Math.ceil(total / size));
  let navEl = null;
  const go = (p, sz = size) => {
    const root = navEl && navEl.closest('.view-root');
    const r = onChange(Math.min(Math.max(1, p), Math.max(1, Math.ceil(total / sz))), sz);
    Promise.resolve(r).then(() => turnPage(root));
  };
  const sizeSel = h(
    'select',
    { class: 'select select-inline pager-size', 'aria-label': t('每页条数'), onChange: () => go(1, Number(sizeSel.value)) },
    PAGE_SIZES.map((n) => h('option', { value: String(n), selected: n === size }, t('每页 {n}', { n }))),
  );
  const nums = pageItems(page, last).map((n) =>
    n === null
      ? h('span', { class: 'pager-gap', 'aria-hidden': 'true' }, '…')
      : h(
          'button',
          {
            type: 'button',
            class: ['pager-num', n === page ? 'is-current' : ''],
            'aria-current': n === page ? 'page' : undefined,
            'aria-label': t('第 {n} 页', { n }),
            onClick: () => n !== page && go(n),
          },
          String(n),
        ),
  );
  const prev = iconButton('chevron', t('上一页'), () => go(page - 1), { attrs: { disabled: page <= 1, class: 'btn-icon pager-prev' } });
  const next = iconButton('chevron', t('下一页'), () => go(page + 1), { attrs: { disabled: page >= last, class: 'btn-icon pager-next' } });
  navEl = h(
    'nav',
    { class: 'pager', 'aria-label': t('分页') },
    h('span', { class: 'pager-total' }, more ? t('共 {n}+ 条', { n: total }) : t('共 {n} 条', { n: total })),
    sizeSel,
    h('div', { class: 'pager-pages' }, prev, nums, next),
  );
  return navEl;
}

const playSeq = new WeakMap();

/** 给容器加一个只管一轮动画的类名（行逐行淡入）：动画播完就去掉，之后重画不会再播 */
function playOnce(el, className) {
  if (!el || !el.isConnected) return;
  const my = (playSeq.get(el) || 0) + 1;
  playSeq.set(el, my);
  el.classList.remove(className);
  void el.offsetWidth;
  el.classList.add(className);
  afterAnimations(el).then(() => {
    if (playSeq.get(el) === my) el.classList.remove(className);
  });
}

/** 翻页后让新一页的行逐行淡入（和数据第一次画出来时一样） */
function turnPage(root) {
  playOnce(root, 'page-turn');
}

/**
 * 一组标签：超过 max 个时只放前几个，后面收成「+N」，悬停看全部，点一下就地展开。
 * items 是字符串数组，render(item) 返回单个标签节点。
 */
export function tagList(items, render, { max = 3 } = {}) {
  const list = Array.isArray(items) ? items : [];
  const box = h('div', { class: 'tag-list' });
  if (list.length <= max) {
    box.append(...list.map(render));
    return box;
  }
  const rest = list.slice(max - 1);
  const restText = rest.join(t('、'));
  const more = h(
    'button',
    {
      type: 'button',
      class: 'tag tag-more',
      'aria-label': t('还有 {n} 个：{items}', { n: rest.length, items: restText }),
      dataset: { tip: restText },
      onClick: (e) => {
        e.stopPropagation();
        more.replaceWith(...rest.map(render));
        hideTip();
      },
    },
    `+${rest.length}`,
  );
  box.append(...list.slice(0, max - 1).map(render), more);
  return box;
}

/** 复制按钮。text、successMsg 可以是函数，点的时候才取（复制的内容和提示跟着当时的状态走） */
export function copyButton(text, label = t('复制'), successMsg = t('已复制')) {
  const btn = iconButton('copy', label, async () => {
    const value = typeof text === 'function' ? text() : text;
    const ok = await copyText(value, typeof successMsg === 'function' ? successMsg() : successMsg);
    if (!ok) return;
    btn.replaceChildren(svgIcon('check', 16));
    btn.classList.add('is-done');
    clearTimeout(btn.copyTimer);
    btn.copyTimer = setTimeout(() => {
      btn.replaceChildren(svgIcon('copy', 16));
      btn.classList.remove('is-done');
    }, 1200);
  });
  return btn;
}

export async function copyText(text, successMsg = t('已复制')) {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
    } else {
      const ta = h('textarea', { value: text, class: 'sr-only' });
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    toast(successMsg, 'success', 2200);
    return true;
  } catch {
    toast(t('复制失败，请手动选中复制'), 'error');
    return false;
  }
}

export function formatTime(ts) {
  if (!ts) return '-';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return '-';
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function formatDuration(ms) {
  if (ms === null || ms === undefined) return '-';
  if (ms < 1000) return t('{n} 毫秒', { n: Math.round(ms) });
  if (ms < 60000) return t('{s} 秒', { s: (ms / 1000).toFixed(1) });
  const m = Math.floor(ms / 60000);
  if (m < 60) return t('{m} 分 {s} 秒', { m, s: Math.round((ms % 60000) / 1000) });
  return t('{h} 小时 {m} 分', { h: Math.floor(m / 60), m: m % 60 });
}

/** 字节数写成 B / KiB / MiB / GiB */
export function formatBytes(bytes) {
  if (bytes === null || bytes === undefined || Number.isNaN(Number(bytes))) return '—';
  const n = Number(bytes);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

export function hostPortKey(host, port) {
  return `${host}:${port ?? 22}`;
}

export function renderLoading(text = t('加载中')) {
  return h('div', { class: 'state-box state-loading' }, h('span', null, text), h('span', { class: 'caret', 'aria-hidden': 'true' }));
}

/** 空状态：一句话加一个操作。第二个参数保留兼容，不再显示说明文字 */
export function renderEmpty(title, _desc = null, actionNode = null, icon = null) {
  return h(
    'div',
    { class: 'state-box state-empty' },
    icon ? svgIcon(icon, 28) : null,
    h('div', { class: 'state-title' }, title),
    actionNode ? h('div', { class: 'state-action' }, actionNode) : null,
  );
}

/**
 * 往容器里加载数据再画出来。第一次：超过 --busy-delay 还没回来才显示「加载中」，数据画出来时行逐行淡入。
 * 之后再调用（刷新）：旧内容留着不清空，超过 --busy-delay 才变淡；新数据直接换进来，高度平滑过渡，
 * 带 data-row-key 的行里新增的、内容变了的会底色亮一下。
 *   const reload = loadInto(listWrap, {
 *     load: () => listKeys(),                 // 返回 Promise
 *     render: (keys) => 节点或节点数组,          // 也可以自己往容器里画（返回 undefined）
 *     isCurrent: ctx.isCurrent,               // 页面已经换走时不再画
 *     lock: refreshBtn,                       // 加载期间禁用的按钮（一个或数组）
 *   });
 *   reload();                                 // 返回 Promise，画完（或报错）后结束
 *   reload({ mark: false });                  // 翻页、换筛选条件这类「换了一批数据」的重新加载：不标变化的行
 *   reload({ enter: true });                  // 换了一批要像第一次那样进场的数据（总览换时间范围）：画上去后重播进场，不标变化的行
 * 新旧两批行一行都对不上时（整批换掉了）也不标。enter 只在这一次加载真的画上去时才播（被后一次顶掉的不播）。
 * 其他选项：loadingText（「加载中」的文字，传 false 不显示）、card（加载和报错放在 .card 里）、
 * error(err, retry)（自己画报错）、onError: 'keep'（刷新失败时保留旧内容）、
 * reserve（第一次加载时先占住高度，弹窗里用，内容出来时高度平滑撑开）。
 */
export function loadInto(
  wrap,
  { load, render, isCurrent = () => true, lock = [], loadingText = t('加载中'), card = false, error = null, onError = 'replace', reserve = false },
) {
  const locks = [lock].flat().filter(Boolean);
  const boxed = (node) => (card ? h('div', { class: 'card' }, node) : node);
  let seq = 0;
  let filled = false;
  let timer = 0;
  let undim = null;
  // 新一次加载开始、或者这一次有了结果时，收掉「加载中」的定时器和变淡
  const settle = () => {
    clearTimeout(timer);
    if (undim) undim();
    undim = null;
  };
  wrap.dataset.load = '';
  wrap.classList.toggle('load-reserve', Boolean(reserve));

  const rowTexts = () => {
    const map = new Map();
    for (const el of wrap.querySelectorAll('[data-row-key]')) map.set(el.dataset.rowKey, el.textContent);
    return map;
  };

  return async function reload(opts) {
    // 直接当事件回调用时 opts 是事件对象，照常标
    const mark = !(opts && opts.mark === false);
    const enter = Boolean(opts && opts.enter === true);
    const my = ++seq;
    const first = !filled;
    settle();
    wrap.dataset.loading = '';
    for (const el of locks) el.disabled = true;
    if (first) {
      if (loadingText !== false) {
        timer = setTimeout(() => {
          if (my === seq) wrap.replaceChildren(boxed(renderLoading(loadingText)));
        }, cssMs('--busy-delay', 200));
      }
    } else {
      undim = dimWhileBusy(wrap);
    }
    // 这一次还作数（没有被更新的一次加载顶掉、页面也没换走）才往下画
    const finish = () => {
      if (my !== seq) return false;
      settle();
      for (const el of locks) el.disabled = false;
      if (isCurrent()) return true;
      delete wrap.dataset.loading;
      return false;
    };
    // 画的时候才去掉 data-loading：占位高度（.load-reserve）留到量完旧高度
    const put = (nodes) => {
      delete wrap.dataset.loading;
      if (nodes !== undefined) wrap.replaceChildren(...[nodes].flat(Infinity).filter((x) => x !== null && x !== false));
    };
    const showError = (err) => {
      filled = false;
      const retry = () => reload();
      animateHeight(wrap, () => put(error ? error(err, retry) : boxed(renderError(err?.message, retry))));
    };
    let data;
    try {
      data = await load();
    } catch (err) {
      if (!finish()) return;
      if (!first && onError === 'keep') return put();
      showError(err);
      return;
    }
    if (!finish()) return;
    const before = first ? null : rowTexts();
    // render 出错时照样给出报错和重试，不能停在「加载中」
    let nodes;
    try {
      nodes = render(data);
    } catch (err) {
      console.error('render failed', err);
      showError(err);
      return;
    }
    const paint = () => put(nodes);
    // 第一次整页画出来不做高度过渡（内容从上往下铺开，行自己淡入）；刷新和弹窗里的才做
    if (first && !reserve) paint();
    else animateHeight(wrap, paint);
    filled = true;
    if (first) {
      // 切换语言时的重画（.is-quiet）不播进场
      if (!wrap.closest('.is-quiet')) playOnce(wrap, 'rows-in');
      return;
    }
    // 用户点出来的换批（不是切换语言的重画），.is-quiet 会留到下次换页，这里不看它
    if (enter) {
      playOnce(wrap, 'rows-in');
      return;
    }
    if (!mark) return;
    const rows = [...wrap.querySelectorAll('[data-row-key]')];
    // 一行都对不上：整批换掉了（翻到别的页），全亮没有意义
    if (!rows.some((el) => before.has(el.dataset.rowKey))) return;
    for (const el of rows) {
      if (before.get(el.dataset.rowKey) !== el.textContent) el.classList.add('is-changed');
    }
  };
}

export function renderError(message, onRetry = null) {
  return h(
    'div',
    { class: 'state-box state-error' },
    h('div', { class: 'state-title' }, t('加载失败')),
    h('p', { class: 'state-desc' }, message || t('请求发生错误')),
    onRetry
      ? h(
          'div',
          { class: 'state-action' },
          h('button', { type: 'button', class: 'btn btn-secondary', onClick: onRetry }, t('重试')),
        )
      : null,
  );
}
