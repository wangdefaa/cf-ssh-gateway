// 应用入口：hash 路由、鉴权启动与左侧边栏外框

import { aliasOf, setActorAliases } from './aliases.js';
import { clearToken, getToken, onUnauthorized, ssoWhoami, whoami } from './api.js';
import { clear, closeAllModals, h, initRadioGroups, initSelects, initTooltips, logoMark, renderLoading, svgIcon, toast } from './dom.js';
import { getThemePref, isSidebarCollapsed, setSidebarCollapsed, setThemePref } from './prefs.js';
import { onLangChange, t } from './i18n.js';
import { langButtons } from './lang-switch.js';
import { afterAnimations, cssMs, withViewTransition } from './motion.js';
import { renderAudit } from './views/audit.js';
import { renderAuthorize } from './views/authorize.js';
import { renderHelp } from './views/help.js';
import { renderSettings } from './views/settings.js';
import { renderKeys } from './views/keys.js';
import { renderKnownHosts } from './views/known-hosts.js';
import { renderLogin } from './views/login.js';
import { clearExecHistory, renderMachineDetail } from './views/machine-detail.js';
import { renderMachineForm } from './views/machine-form.js';
import { renderMachines } from './views/machines.js';
import { renderOverview } from './views/overview.js';
import { terminalManager } from './views/terminal.js';
import { renderTokens } from './views/tokens.js';

const appRoot = document.getElementById('app');

// OAuth 授权页：网关在 /oauth/authorize 这个地址返回的也是这份页面（见 src/oauthroute.ts 的 authorizePage）。
// 这时只有登录页和授权页两个画面，授权请求的参数在查询串里，不带侧栏
const AUTHORIZE_MODE = location.pathname === '/oauth/authorize';

let currentUser = null;
let shellMounted = false;
let shellEl = null;
let viewRoot = null;
let terminalRoot = null;
let navLinks = new Map();
let navIndicator = null;
let tabIndicator = null;
let tabObserver = null;
let termBadges = [];
let userNameEls = [];
let avatarEls = [];
let verLabelEl = null;
let userMenu = null;
let foldBtn = null;

let renderSeq = 0;
let lastViewHash = ''; // 换了页面才回到顶部，同一页重新渲染时保留滚动位置
let currentCleanup = null;
let pendingHashAfterLogin = null;
let pendingLoginNotice = null;
let shownLoginNotice = null; // 登录页正在显示的提示：切换语言重画时保留。函数形式的按当前语言重新取文字
let justCreatedMachine = null;
let quietRender = false; // 切换语言时重画当前页，不播放进场动画
let viaTransition = false; // 登录进入、退出时整页已经在做视图过渡：logo 不重播点灯

function safeDecode(seg) {
  try {
    return decodeURIComponent(seg);
  } catch {
    return seg;
  }
}

function parseRoute(rawHash) {
  const cleaned = (rawHash || '').replace(/^#/, '');
  const qIdx = cleaned.indexOf('?');
  const rawPath = qIdx === -1 ? cleaned : cleaned.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? '' : cleaned.slice(qIdx + 1);
  const path = rawPath === '' || rawPath === '/' ? '/overview' : rawPath.replace(/\/+$/, '');
  const query = new URLSearchParams(rawQuery);

  if (path === '/login') return { name: 'login', nav: '', params: {}, query };
  if (AUTHORIZE_MODE) return { name: 'authorize', nav: '', params: {}, query: new URLSearchParams(location.search) };
  if (path === '/overview') return { name: 'overview', nav: 'overview', params: {}, query };
  if (path === '/machines') return { name: 'machines', nav: 'machines', params: {}, query };
  if (path === '/machines/new') return { name: 'machine-new', nav: 'machines', params: {}, query };

  const editMatch = path.match(/^\/machines\/([^/]+)\/edit$/);
  if (editMatch) {
    return {
      name: 'machine-edit',
      nav: 'machines',
      params: { name: safeDecode(editMatch[1]) },
      query,
    };
  }

  const detailMatch = path.match(/^\/machines\/([^/]+)$/);
  if (detailMatch) {
    return {
      name: 'machine-detail',
      nav: 'machines',
      params: { name: safeDecode(detailMatch[1]) },
      query,
    };
  }

  if (path === '/terminal') return { name: 'terminal', nav: 'terminal', params: {}, query };
  if (path === '/keys') return { name: 'keys', nav: 'keys', params: {}, query };
  if (path === '/known-hosts') return { name: 'known-hosts', nav: 'known-hosts', params: {}, query };
  if (path === '/tokens') return { name: 'tokens', nav: 'tokens', params: {}, query };
  if (path === '/audit') return { name: 'audit', nav: 'audit', params: {}, query };
  if (path === '/settings') return { name: 'settings', nav: 'settings', params: {}, query };
  if (path === '/help') return { name: 'help', nav: 'help', params: {}, query };

  return { name: 'overview', nav: 'overview', params: {}, query };
}

function navigate(hash) {
  if (location.hash === hash) {
    dispatchRoute();
  } else {
    location.hash = hash;
  }
}

/** 改地址并且马上画出来。hashchange 是异步的，视图过渡的回调里要同步把画面换好，不能等它 */
function navigateNow(hash) {
  if (location.hash !== hash) history.pushState(null, '', hash);
  dispatchRoute();
}

function runViewCleanup() {
  if (typeof currentCleanup === 'function') {
    try {
      currentCleanup();
    } catch {
      // 忽略清理异常
    }
    currentCleanup = null;
  }
}

function unmountShell() {
  runViewCleanup();
  terminalManager.unmount();
  closeUserMenu();
  if (userMenu) userMenu.remove();
  shellMounted = false;
  shellEl = null;
  viewRoot = null;
  terminalRoot = null;
  navLinks.clear();
  navIndicator = null;
  tabIndicator = null;
  if (tabObserver) tabObserver.disconnect();
  tabObserver = null;
  termBadges = [];
  userNameEls = [];
  avatarEls = [];
  verLabelEl = null;
  userMenu = null;
  foldBtn = null;
  clear(appRoot);
}

// 侧栏按组显示（展开时有组名，收起时换成分隔线）；手机底部标签栏不分组
function navGroups() {
  return [
    {
      label: '',
      ariaLabel: t('总览'),
      items: [{ key: 'overview', href: '#/overview', label: t('总览'), icon: 'overview' }],
    },
    {
      label: t('资源'),
      items: [
        { key: 'machines', href: '#/machines', label: t('机器'), icon: 'server' },
        { key: 'terminal', href: '#/terminal', label: t('终端'), icon: 'terminal', badge: true },
      ],
    },
    {
      label: t('安全'),
      items: [
        { key: 'keys', href: '#/keys', label: t('密钥'), icon: 'key' },
        { key: 'known-hosts', href: '#/known-hosts', label: t('指纹'), icon: 'fingerprint' },
        { key: 'tokens', href: '#/tokens', label: t('令牌'), icon: 'token' },
      ],
    },
    { label: t('记录'), items: [{ key: 'audit', href: '#/audit', label: t('审计'), icon: 'audit' }] },
    {
      label: t('系统'),
      items: [
        { key: 'settings', href: '#/settings', label: t('设置'), icon: 'settings' },
        { key: 'help', href: '#/help', label: t('说明'), icon: 'book' },
      ],
    },
  ];
}

function makeBadge() {
  const b = h('span', { class: 'nav-badge', hidden: true, 'aria-label': t('已打开的终端数') }, '0');
  termBadges.push(b);
  return b;
}

function makeAvatar() {
  const a = h('span', { class: 'avatar', 'aria-hidden': 'true' }, 'A');
  avatarEls.push(a);
  return a;
}

function buildUserMenu() {
  const pref = getThemePref();
  const themeBtns = [
    ['system', 'monitor', t('跟随系统')],
    ['light', 'sun', t('浅色')],
    ['dark', 'moon', t('深色')],
  ].map(([mode, icon, label]) =>
    h(
      'button',
      {
        type: 'button',
        class: 'seg-btn',
        'aria-pressed': String(pref === mode),
        'aria-label': label,
        dataset: { tip: label, mode },
        onClick: (e) => {
          setThemePref(mode);
          for (const b of e.currentTarget.parentElement.children) b.setAttribute('aria-pressed', String(b === e.currentTarget));
        },
      },
      svgIcon(icon, 14),
    ),
  );
  verLabelEl = h('span', { class: 'menu-meta' }, '');
  const langBtns = langButtons();
  const menu = h(
    'div',
    { class: 'user-menu', role: 'menu', hidden: true },
    h('div', { class: 'menu-row' }, h('span', null, t('主题')), h('div', { class: 'seg', role: 'group', 'aria-label': t('主题') }, themeBtns)),
    h('div', { class: 'menu-row' }, h('span', null, t('语言')), h('div', { class: 'seg', role: 'group', 'aria-label': t('语言') }, langBtns)),
    h('div', { class: 'menu-sep' }),
    h(
      'button',
      { type: 'button', class: 'menu-item', role: 'menuitem', onClick: () => logout() },
      svgIcon('logout', 16),
      t('退出'),
    ),
    h('div', { class: 'menu-row menu-row-meta' }, verLabelEl),
  );
  return menu;
}

let menuAnchor = null; // 菜单开着时是打开它的按钮；关了（包括正在淡出）是 null
let menuCloseSeq = 0;

function openUserMenu(anchor) {
  if (!userMenu) return;
  if (menuAnchor === anchor) {
    closeUserMenu();
    return;
  }
  if (menuAnchor) menuAnchor.setAttribute('aria-expanded', 'false');
  menuAnchor = anchor;
  anchor.setAttribute('aria-expanded', 'true');
  const r = anchor.getBoundingClientRect();
  const st = userMenu.style;
  st.left = st.right = st.top = st.bottom = '';
  // data-side 是菜单弹出的方向，样式按它决定从哪一角长出来
  if (anchor.closest('.sidebar')) {
    userMenu.dataset.side = 'top';
    if (isSidebarCollapsed()) {
      st.left = `${Math.round(anchor.closest('.sidebar').getBoundingClientRect().right + 8)}px`;
      st.bottom = `${Math.round(window.innerHeight - r.bottom)}px`;
    } else {
      st.left = `${Math.round(r.left)}px`;
      st.bottom = `${Math.round(window.innerHeight - r.top + 6)}px`;
    }
  } else {
    userMenu.dataset.side = 'bottom-end';
    st.right = `${Math.round(window.innerWidth - r.right)}px`;
    st.top = `${Math.round(r.bottom + 6)}px`;
  }
  // 正在淡出时又点开：去掉 is-closing 就从当前的透明度往回走
  menuCloseSeq++;
  userMenu.classList.remove('is-closing');
  userMenu.hidden = false;
}

/** 关掉用户菜单：先淡出，过渡结束再隐藏。instant 为真时直接隐藏 */
function closeUserMenu({ instant = false } = {}) {
  if (!userMenu || !menuAnchor) {
    if (instant && userMenu) {
      menuCloseSeq++;
      userMenu.hidden = true;
      userMenu.classList.remove('is-closing');
    }
    return;
  }
  menuAnchor.setAttribute('aria-expanded', 'false');
  menuAnchor = null;
  const menu = userMenu;
  const my = ++menuCloseSeq;
  if (instant) {
    menu.hidden = true;
    menu.classList.remove('is-closing');
    return;
  }
  menu.classList.add('is-closing');
  afterAnimations(menu, { subtree: false }).then(() => {
    if (my !== menuCloseSeq) return;
    menu.hidden = true;
    menu.classList.remove('is-closing');
  });
}

document.addEventListener('mousedown', (e) => {
  if (!userMenu || !menuAnchor) return;
  if (userMenu.contains(e.target) || menuAnchor.contains(e.target)) return;
  closeUserMenu();
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && userMenu && menuAnchor) {
    const a = menuAnchor;
    closeUserMenu();
    a.focus();
  }
});
window.addEventListener('resize', () => closeUserMenu({ instant: true }));

function moveIndicator(animate = true) {
  if (!navIndicator) return;
  const active = navIndicator.parentElement.querySelector('.nav-link.is-active');
  if (!active || !active.offsetHeight) {
    navIndicator.hidden = true;
    return;
  }
  navIndicator.hidden = false;
  navIndicator.classList.toggle('no-anim', !animate);
  navIndicator.style.height = `${active.offsetHeight}px`;
  navIndicator.style.transform = `translateY(${active.offsetTop}px)`;
}

// 手机顶部标签栏：当前标签下面的线滑过去，和侧栏的指示块一个逻辑。位置和宽度都放在 transform 里
function moveTabIndicator(animate = true) {
  if (!tabIndicator) return;
  const active = tabIndicator.parentElement.querySelector('.tab-link.is-active');
  if (!active || !active.offsetWidth) {
    tabIndicator.hidden = true;
    return;
  }
  const first = tabIndicator.hidden;
  tabIndicator.hidden = false;
  tabIndicator.classList.toggle('no-anim', !animate || first);
  tabIndicator.style.transform = `translateX(${active.offsetLeft}px) scaleX(${active.offsetWidth})`;
}

function syncFoldButton() {
  if (!foldBtn) return;
  const collapsed = isSidebarCollapsed();
  const label = collapsed ? t('展开侧栏') : t('收起侧栏');
  foldBtn.dataset.tip = label;
  foldBtn.setAttribute('aria-label', label);
  foldBtn.setAttribute('aria-expanded', String(!collapsed));
}

function mountShell({ lamp = true } = {}) {
  if (shellMounted) {
    updateSidebarUser();
    return;
  }
  clear(appRoot);
  shellMounted = true;
  const { sidebar, topbar, tabbar } = buildChrome({ lamp });

  viewRoot = h('div', { class: 'view-root' });
  terminalRoot = h('div', { class: 'terminal-root is-hidden' });
  const mainEl = h('main', { class: 'app-main' }, viewRoot, terminalRoot);

  shellEl = h('div', { class: 'app-shell' }, sidebar, h('div', { class: 'app-column' }, topbar, tabbar, mainEl));
  appRoot.appendChild(shellEl);
  document.body.appendChild(userMenu);
  terminalManager.mount(terminalRoot);
  syncFoldButton();
  updateSidebarUser();
  updateTerminalBadge(terminalManager.getCount());
}

/** 侧栏、手机顶栏和标签栏、用户菜单。切换语言时整块重建 */
function buildChrome({ lamp = true } = {}) {
  navLinks.clear();
  termBadges = [];
  userNameEls = [];
  avatarEls = [];

  tabIndicator = h('span', { class: 'tab-ind', 'aria-hidden': 'true', hidden: true });
  navIndicator = h('span', { class: 'nav-ind', 'aria-hidden': 'true', hidden: true });
  const sideLinks = [];
  const tabLinks = [];
  const sideGroups = navGroups().map((group) => {
    const links = group.items.map((item) => {
      const side = h(
        'a',
        { href: item.href, class: 'nav-link', dataset: { tip: item.label } },
        svgIcon(item.icon, 16),
        h('span', { class: 'nav-label' }, item.label),
        item.badge ? makeBadge() : null,
      );
      const tab = h('a', { href: item.href, class: 'tab-link' }, item.label, item.badge ? makeBadge() : null);
      sideLinks.push(side);
      tabLinks.push(tab);
      navLinks.set(item.key, [side, tab]);
      return side;
    });
    return h(
      'div',
      { class: 'nav-group', role: 'group', 'aria-label': group.ariaLabel || group.label },
      group.label ? h('div', { class: 'nav-group-title', 'aria-hidden': 'true' }, h('span', { class: 'nav-label' }, group.label)) : null,
      links,
    );
  });

  foldBtn = h(
    'button',
    {
      type: 'button',
      class: 'nav-link sidebar-fold',
      onClick: () => {
        setSidebarCollapsed(!isSidebarCollapsed());
        syncFoldButton();
        closeUserMenu();
        // 侧栏宽度过渡完再对一次位置
        afterAnimations(shellEl, { subtree: false }).then(() => moveIndicator(false));
      },
    },
    svgIcon('fold', 16),
    h('span', { class: 'nav-label' }, t('收起')),
  );

  const nameEl = h('b', null, '');
  userNameEls.push(nameEl);
  const userBtn = h(
    'button',
    {
      type: 'button',
      class: 'user-btn',
      'aria-haspopup': 'menu',
      'aria-expanded': 'false',
      'aria-label': t('账户菜单'),
      dataset: { tip: t('账户') },
      onClick: (e) => openUserMenu(e.currentTarget),
    },
    makeAvatar(),
    h('span', { class: 'user-text nav-label' }, nameEl, h('small', null, t('管理员'))),
    svgIcon('more', 16),
  );

  const sidebar = h(
    'aside',
    { class: 'sidebar' },
    h(
      'a',
      { href: '#/overview', class: 'sidebar-brand', 'aria-label': 'SSH Gateway' },
      logoMark(22, { lamp }),
      h('span', { class: 'brand-name nav-label' }, 'SSH Gateway'),
    ),
    h('nav', { class: 'sidebar-nav', 'aria-label': t('主导航') }, navIndicator, sideGroups),
    h('div', { class: 'sidebar-footer' }, foldBtn, userBtn),
  );

  const topbar = h(
    'header',
    { class: 'topbar' },
    h('a', { href: '#/overview', class: 'sidebar-brand' }, logoMark(22), h('span', { class: 'brand-name' }, 'SSH Gateway')),
    h(
      'button',
      {
        type: 'button',
        class: 'user-btn user-btn-compact',
        'aria-haspopup': 'menu',
        'aria-expanded': 'false',
        'aria-label': t('账户菜单'),
        onClick: (e) => openUserMenu(e.currentTarget),
      },
      makeAvatar(),
    ),
  );
  const tabbar = h('nav', { class: 'tabbar', 'aria-label': t('主导航') }, tabLinks, tabIndicator);
  // 标签栏从隐藏变成显示（窗口变窄）、标签宽度变了（角标出现、字体加载）时，下划线直接放到位
  if (tabObserver) tabObserver.disconnect();
  tabObserver = typeof ResizeObserver === 'function' ? new ResizeObserver(() => moveTabIndicator(false)) : null;
  if (tabObserver) for (const el of [tabbar, ...tabLinks]) tabObserver.observe(el);
  userMenu = buildUserMenu();
  return { sidebar, topbar, tabbar };
}

/** 登录成功：记下是谁，用户名映射随 whoami 一起到 */
function setUser(info) {
  currentUser = info;
  setActorAliases(info.actorAliases);
}

function updateSidebarUser() {
  if (!currentUser) return;
  const raw = currentUser.name || 'admin';
  // 自己的身份配了用户名映射时显示起的名字，悬停看原来的
  const name = aliasOf(raw) || raw;
  for (const el of userNameEls) {
    el.textContent = name;
    if (name !== raw) el.title = raw;
    else el.removeAttribute('title');
  }
  for (const el of avatarEls) el.textContent = (Array.from(name)[0] || 'A').toUpperCase();
  if (verLabelEl) {
    const v = currentUser.version ? String(currentUser.version) : '';
    verLabelEl.textContent = `SSH Gateway ${v ? (v.startsWith('v') ? v : `v${v}`) : ''}`.trim();
  }
}

function updateTerminalBadge(count) {
  for (const b of termBadges) {
    b.textContent = String(count);
    b.hidden = count <= 0;
  }
}

terminalManager.subscribe(updateTerminalBadge);

function setActiveNav(key) {
  for (const [k, els] of navLinks.entries()) {
    const active = k === key;
    for (const el of els) {
      el.classList.toggle('is-active', active);
      if (active) el.setAttribute('aria-current', 'page');
      else el.removeAttribute('aria-current');
    }
  }
  const first = navIndicator && navIndicator.hidden;
  requestAnimationFrame(() => {
    moveIndicator(!first);
    moveTabIndicator();
    scrollTabIntoView(key, first);
  });
}

// 窄屏顶部标签放不下时（英文界面）可以横向滑动，切页面后把当前标签滚到中间
function scrollTabIntoView(key, instant) {
  const tab = navLinks.get(key)?.[1];
  const bar = tab && tab.parentElement;
  if (!bar || bar.scrollWidth <= bar.clientWidth) return;
  const left = Math.max(0, tab.offsetLeft - (bar.clientWidth - tab.offsetWidth) / 2);
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  bar.scrollTo({ left, behavior: instant || reduce ? 'auto' : 'smooth' });
}

function logout(notice = null) {
  if (currentUser && currentUser.sso) {
    // SSO 登录的会话在 Cloudflare Access 那边，退出要走 Access 的退出地址
    clearExecHistory();
    location.href = '/cdn-cgi/access/logout';
    return;
  }
  // token 和登录状态马上清掉；画面换到登录页放进视图过渡（外框淡出，logo 回到登录页中间）
  clearToken();
  clearExecHistory();
  currentUser = null;
  setActorAliases([]);
  justCreatedMachine = null;
  pendingLoginNotice = notice;
  withViewTransition(
    () => {
      closeAllModals({ instant: true });
      unmountShell();
      viaTransition = true;
      try {
        navigateNow('#/login');
      } finally {
        viaTransition = false;
      }
    },
    'logout',
    { reduced: 'fade' },
  );
}

onUnauthorized(() => {
  if (currentUser && currentUser.sso) {
    // Access 会话过期：重新加载，让 Access 带去登录
    location.reload();
    return;
  }
  const currentHash = location.hash;
  if (currentHash && currentHash !== '#/login') {
    pendingHashAfterLogin = currentHash;
  }
  toast(t('token 无效或已吊销'), 'error');
  logout(() => t('token 无效或已吊销，请重新登录'));
});

function createContext(route, seq) {
  return {
    user: currentUser,
    params: route.params,
    query: route.query,
    navigate,
    isCurrent: () => seq === renderSeq,
    // 设置页改了用户名映射：侧边栏里自己的名字跟着换
    refreshUser: updateSidebarUser,
    openTerminal: (machineName) => {
      if (!shellMounted) mountShell();
      terminalManager.openSession(machineName);
      navigate('#/terminal');
    },
    markJustCreated: (machineName) => {
      justCreatedMachine = machineName;
    },
    consumeJustCreated: (machineName) => {
      if (justCreatedMachine === machineName) {
        justCreatedMachine = null;
        return true;
      }
      return false;
    },
  };
}

function dispatchRoute() {
  const seq = ++renderSeq;
  const route = parseRoute(location.hash);

  // 未登录时，任何路由都跳转到登录页
  if (!currentUser || (!getToken() && !currentUser.sso)) {
    if (route.name !== 'login') {
      pendingHashAfterLogin = location.hash && location.hash !== '#/login' ? location.hash : '#/overview';
      location.hash = '#/login';
      return;
    }
    unmountShell();
    const notice = quietRender ? shownLoginNotice : pendingLoginNotice;
    pendingLoginNotice = null;
    shownLoginNotice = notice;
    renderLogin(appRoot, {
      notice: typeof notice === 'function' ? notice() : notice,
      lamp: !quietRender && !viaTransition,
      onLoggedIn: (info) => {
        const target = pendingHashAfterLogin && pendingHashAfterLogin !== '#/login' ? pendingHashAfterLogin : '#/overview';
        pendingHashAfterLogin = null;
        // 登录卡片淡出、外框淡入，logo 从中间落到左上角。数据很快回来的话等它一下，新画面一出来就是完整的
        withViewTransition(
          async () => {
            setUser(info);
            viaTransition = true;
            try {
              navigateNow(target);
            } finally {
              viaTransition = false;
            }
            await viewSettled();
          },
          'login',
          { reduced: 'fade' },
        );
      },
    });
    return;
  }

  // 已登录访问登录页则回到默认页
  if (route.name === 'login') {
    location.hash = '#/overview';
    return;
  }

  if (route.name === 'authorize') {
    unmountShell();
    const cleanup = renderAuthorize(appRoot, createContext(route, seq));
    currentCleanup = typeof cleanup === 'function' ? cleanup : null;
    return;
  }

  mountShell({ lamp: !viaTransition });
  setActiveNav(route.nav);
  closeUserMenu();
  runViewCleanup();

  if (route.name === 'terminal') {
    if (shellEl) shellEl.classList.add('is-terminal-page');
    viewRoot.classList.add('is-hidden');
    const wasHidden = terminalRoot.classList.contains('is-hidden');
    terminalRoot.classList.remove('is-hidden');
    if (wasHidden) {
      terminalRoot.classList.remove('term-enter');
      void terminalRoot.offsetWidth;
      terminalRoot.classList.add('term-enter');
    }
    terminalManager.show();
    return;
  }

  if (shellEl) shellEl.classList.remove('is-terminal-page');
  terminalManager.hide();
  terminalRoot.classList.add('is-hidden');
  viewRoot.classList.remove('is-hidden');
  viewRoot.dataset.view = route.name;

  if (location.hash !== lastViewHash) {
    lastViewHash = location.hash;
    window.scrollTo(0, 0);
  }

  const ctx = createContext(route, seq);
  let cleanup = null;
  viewRoot.classList.remove('view-enter');
  // loadInto 看到 .is-quiet 就不播行的进场
  viewRoot.classList.toggle('is-quiet', quietRender);
  if (!quietRender) {
    void viewRoot.offsetWidth;
    viewRoot.classList.add('view-enter');
    clearTimeout(dispatchRoute.enterTimer);
    dispatchRoute.enterTimer = setTimeout(() => viewRoot && viewRoot.classList.remove('view-enter'), 1200);
  }

  if (route.name === 'overview') {
    cleanup = renderOverview(viewRoot, ctx);
  } else if (route.name === 'machines') {
    cleanup = renderMachines(viewRoot, ctx);
  } else if (route.name === 'machine-new') {
    cleanup = renderMachineForm(viewRoot, ctx, { mode: 'create' });
  } else if (route.name === 'machine-edit') {
    cleanup = renderMachineForm(viewRoot, ctx, { mode: 'edit' });
  } else if (route.name === 'machine-detail') {
    cleanup = renderMachineDetail(viewRoot, ctx);
  } else if (route.name === 'keys') {
    cleanup = renderKeys(viewRoot, ctx);
  } else if (route.name === 'known-hosts') {
    cleanup = renderKnownHosts(viewRoot, ctx);
  } else if (route.name === 'tokens') {
    cleanup = renderTokens(viewRoot, ctx);
  } else if (route.name === 'audit') {
    cleanup = renderAudit(viewRoot, ctx);
  } else if (route.name === 'settings') {
    cleanup = renderSettings(viewRoot, ctx);
  } else if (route.name === 'help') {
    cleanup = renderHelp(viewRoot, ctx);
  }

  currentCleanup = typeof cleanup === 'function' ? cleanup : null;
}

/** 等当前页的数据加载完再拍新画面，最多 300ms：过渡期间页面不响应操作，不能等太久 */
function viewSettled(maxMs = 300) {
  return new Promise((resolve) => {
    // loadInto 加载期间容器带 data-loading（「加载中」的字要过一会儿才出现，不能只看它）
    const loading = () =>
      viewRoot && !viewRoot.classList.contains('is-hidden') && viewRoot.querySelector('[data-loading], .state-loading');
    if (!loading()) return resolve();
    const mo = new MutationObserver(() => {
      if (!loading()) done();
    });
    const timer = setTimeout(done, maxMs);
    function done() {
      mo.disconnect();
      clearTimeout(timer);
      resolve();
    }
    mo.observe(viewRoot, { childList: true, subtree: true, attributes: true, attributeFilter: ['data-loading'] });
  });
}

// 切换语言：重建侧栏、标签栏和菜单，重画当前页；终端会话保持连接
async function relabelUi() {
  if (!shellMounted) {
    const typed = document.getElementById('admin-token-input')?.value || '';
    quietRender = true;
    try {
      dispatchRoute();
    } finally {
      quietRender = false;
    }
    const input = document.getElementById('admin-token-input');
    if (input && typed) input.value = typed;
    return;
  }
  closeUserMenu();
  const old = ['.sidebar', '.topbar', '.tabbar'].map((sel) => shellEl.querySelector(sel));
  const oldMenu = userMenu;
  const fresh = buildChrome({ lamp: false });
  old[0].replaceWith(fresh.sidebar);
  old[1].replaceWith(fresh.topbar);
  old[2].replaceWith(fresh.tabbar);
  if (oldMenu) oldMenu.remove();
  document.body.appendChild(userMenu);
  syncFoldButton();
  updateSidebarUser();
  updateTerminalBadge(terminalManager.getCount());
  terminalManager.relabel();
  const y = window.scrollY;
  quietRender = true;
  try {
    dispatchRoute();
  } finally {
    quietRender = false;
  }
  await viewSettled();
  window.scrollTo(0, y);
}

onLangChange(relabelUi);

async function boot() {
  initTooltips();
  initSelects();
  initRadioGroups();
  window.addEventListener('hashchange', dispatchRoute);

  const saved = getToken();
  if (!saved) {
    // 没有 token：先看 Cloudflare Access 能不能直接登录
    try {
      const info = await ssoWhoami();
      if (info && info.admin === true && info.sso === true) {
        setUser(info);
        if (!location.hash || location.hash === '#' || location.hash === '#/' || location.hash === '#/login') {
          location.hash = '#/overview';
        } else {
          dispatchRoute();
        }
        return;
      }
    } catch (err) {
      if (err && err.status === 401 && /Access/.test(err.message || '')) pendingLoginNotice = err.message;
    }
    dispatchRoute();
    return;
  }

  // 校验很快时不闪「校验登录」，超过 --busy-delay 才显示
  clear(appRoot);
  const checking = setTimeout(() => {
    appRoot.replaceChildren(h('div', { class: 'login-page' }, renderLoading(t('校验登录'))));
  }, cssMs('--busy-delay', 200));

  try {
    const info = await whoami(saved).finally(() => clearTimeout(checking));
    if (info && info.admin === true) {
      setUser(info);
      if (!location.hash || location.hash === '#' || location.hash === '#/') {
        location.hash = '#/overview';
      } else {
        dispatchRoute();
      }
      return;
    }
    clearToken();
    pendingLoginNotice = () => t('需要管理 token，API token 不能登录管理界面');
  } catch (err) {
    clearToken();
    pendingLoginNotice =
      err && err.status === 401
        ? () => t('token 无效或已吊销，请重新登录')
        : err?.message || (() => t('会话校验失败，请重新登录'));
  }

  if (location.hash && location.hash !== '#/login') {
    pendingHashAfterLogin = location.hash;
  }
  navigate('#/login');
}

boot();
