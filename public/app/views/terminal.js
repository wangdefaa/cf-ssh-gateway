// 多标签交互式终端（xterm.js + FitAddon + WebSocket，切页不断开）

import { Terminal } from '/vendor/xterm.mjs';
import { FitAddon } from '/vendor/addon-fit.mjs';
import { createShellTicket, listConnections } from '../api.js';
import { clear, collapsible, confirmModal, h, svgIcon } from '../dom.js';
import { openHostKeyModal } from '../hostkey.js';
import { afterAnimations } from '../motion.js';
import { onThemeChange } from '../prefs.js';
import { lang, t } from '../i18n.js';
import { TERMINAL_FONT, terminalTheme } from '../term-theme.js';
import { CsiGuard } from '../csi-guard.js';

const HEARTBEAT_MS = 25000;
const RESIZE_THROTTLE_MS = 100;

function clamp(n, min, max) {
  return Math.max(min, Math.min(max, n));
}

function currentFontSize() {
  return window.innerWidth < 760 ? 12 : 14;
}

function toControlChar(ch) {
  if (!ch || ch.length !== 1) return null;
  const code = ch.charCodeAt(0);
  if (code >= 97 && code <= 122) return String.fromCharCode(code - 96); // a-z
  if (code >= 65 && code <= 90) return String.fromCharCode(code - 64); // A-Z
  if (ch === '@' || ch === ' ') return '\x00';
  if (ch === '[') return '\x1b';
  if (ch === '\\') return '\x1c';
  if (ch === ']') return '\x1d';
  if (ch === '^') return '\x1e';
  if (ch === '_' || ch === '/') return '\x1f';
  if (ch === '?') return '\x7f';
  return null;
}

class TerminalManager {
  constructor() {
    this.mounted = false;
    this.visible = false;
    this.sessions = [];
    this.activeId = null;
    this.nextId = 1;
    this.ctrlSticky = false;
    this.listeners = new Set();

    this.shellEl = null;
    this.tabsEl = null;
    this.tabIndEl = null;
    // 会话 id -> 标签上的各个节点。标签按会话增删，不整排重建，这样新开、关闭才有过渡
    this.tabEls = new Map();
    this.newSelectEl = null;
    // 顶栏上当前终端的录像标记
    this.recEl = null;
    this.statusBarEl = null;
    this.statusBoxEl = null;
    // 状态条上一次画的是哪个会话：同一个会话的状态变了才播展开、收起
    this.statusFor = null;
    this.stageEl = null;
    this.emptyEl = null;
    this.toolbarEl = null;
    this.ctrlBtnEl = null;

    this.resizeObserver = null;
    this.tabsObserver = null;
    this.resizeTimer = null;
    // 状态条展开、收起的过渡期间不重排终端，过渡结束后只排一次
    this.fitHeld = false;
    this.fitHoldSeq = 0;
    this.boundWindowResize = () => this.scheduleFit();

    onThemeChange((theme) => {
      const t = terminalTheme(theme);
      for (const s of this.sessions) s.term.options.theme = t;
    });
  }

  subscribe(fn) {
    this.listeners.add(fn);
    fn(this.sessions.length);
    return () => this.listeners.delete(fn);
  }

  emitCount() {
    const count = this.sessions.length;
    for (const fn of this.listeners) {
      try {
        fn(count);
      } catch {
        // 忽略订阅者异常
      }
    }
  }

  getCount() {
    return this.sessions.length;
  }

  mount(container) {
    if (this.mounted) return;
    this.mounted = true;
    clear(container);

    this.tabIndEl = h('span', { class: 'term-tab-ind', 'aria-hidden': 'true', hidden: true });
    this.tabsEl = h('div', { class: 'term-tabs', role: 'tablist', 'aria-label': t('终端会话标签') }, this.tabIndEl);

    this.newSelectEl = h(
      'select',
      {
        class: 'term-new-select',
        'aria-label': t('新建终端会话'),
        onChange: () => {
          const val = this.newSelectEl.value;
          if (!val) return;
          this.newSelectEl.value = '';
          this.openSession(val);
        },
      },
      h('option', { value: '', hidden: true }, t('+ 打开')),
    );

    // 能聚焦：键盘用户也能看到 data-tip 里的说明
    this.recEl = h('span', { class: 'badge term-rec', role: 'status', tabindex: '0', hidden: true });

    const tabbar = h(
      'div',
      { class: 'term-tabbar' },
      this.tabsEl,
      this.recEl,
      h('div', { class: 'term-new-wrap' }, this.newSelectEl),
    );

    this.statusBarEl = h('div', { class: 'term-status-bar' });
    this.statusBoxEl = collapsible(this.statusBarEl);
    this.statusBoxEl.classList.add('term-status');

    this.emptyEl = h('div', { class: 'term-empty' }, this.buildEmptyContent());

    this.stageEl = h('div', { class: 'term-stage' }, this.emptyEl);

    this.toolbarEl = this.buildShortcutToolbar();

    this.shellEl = h(
      'div',
      { class: 'terminal-shell' },
      tabbar,
      this.statusBoxEl,
      this.stageEl,
      this.toolbarEl,
    );

    container.appendChild(this.shellEl);

    if (typeof ResizeObserver === 'function') {
      this.resizeObserver = new ResizeObserver(() => this.scheduleFit());
      this.resizeObserver.observe(this.stageEl);
      // 标签栏宽度变了（窗口缩放、从别的页面切回来）：标记直接放到位，不滑
      this.tabsObserver = new ResizeObserver(() => this.placeTabIndicator(false));
      this.tabsObserver.observe(this.tabsEl);
    }
    window.addEventListener('resize', this.boundWindowResize);
    this.renderTabs();
    this.renderStatusBar();
  }

  buildEmptyContent() {
    return [
      svgIcon('terminal', 28),
      h('div', { class: 'term-empty-title' }, t('没有打开的终端')),
      h('a', { href: '#/machines', class: 'btn btn-secondary btn-sm' }, t('选择机器')),
    ];
  }

  /** 切换界面语言后更新固定文字；已经打开的终端和里面的输出不动 */
  relabel() {
    if (!this.mounted) return;
    this.tabsEl.setAttribute('aria-label', t('终端会话标签'));
    this.newSelectEl.setAttribute('aria-label', t('新建终端会话'));
    if (this.newSelectEl.options[0]) this.newSelectEl.options[0].textContent = t('+ 打开');
    this.emptyEl.replaceChildren(...this.buildEmptyContent());
    this.toolbarEl.setAttribute('aria-label', t('终端快捷键'));
    this.renderTabs();
    this.renderStatusBar();
  }

  buildShortcutToolbar() {
    const keys = [
      { label: 'Esc', seq: '\x1b' },
      { label: 'Tab', seq: '\t' },
      { label: 'Ctrl', stickyCtrl: true },
      { label: '↑', seq: '\x1b[A' },
      { label: '↓', seq: '\x1b[B' },
      { label: '←', seq: '\x1b[D' },
      { label: '→', seq: '\x1b[C' },
      { label: '|', seq: '|' },
      { label: '~', seq: '~' },
      { label: '/', seq: '/' },
    ];

    const buttons = keys.map((k) => {
      const btn = h(
        'button',
        {
          type: 'button',
          class: 'term-key',
          'aria-pressed': k.stickyCtrl ? 'false' : undefined,
          onPointerdown: (e) => {
            // 阻止按钮抢走 xterm 的输入焦点，保持移动设备软键盘打开
            e.preventDefault();
          },
          onClick: () => {
            if (k.stickyCtrl) {
              this.setCtrlSticky(!this.ctrlSticky);
              this.focusActive();
              return;
            }
            let seq = k.seq;
            if (this.ctrlSticky) {
              const ctrl = toControlChar(seq);
              if (ctrl !== null) seq = ctrl;
              this.setCtrlSticky(false);
            }
            this.sendInputToActive(seq);
            this.focusActive();
          },
        },
        k.label,
      );
      if (k.stickyCtrl) this.ctrlBtnEl = btn;
      return btn;
    });

    return h('div', { class: 'term-toolbar', role: 'toolbar', 'aria-label': t('终端快捷键') }, buttons);
  }

  setCtrlSticky(val) {
    this.ctrlSticky = Boolean(val);
    if (this.ctrlBtnEl) {
      this.ctrlBtnEl.classList.toggle('is-active', this.ctrlSticky);
      this.ctrlBtnEl.setAttribute('aria-pressed', this.ctrlSticky ? 'true' : 'false');
    }
  }

  async refreshMachineOptions() {
    if (!this.newSelectEl) return;
    try {
      const conns = await listConnections();
      const list = Array.isArray(conns) ? conns : [];
      clear(this.newSelectEl);
      this.newSelectEl.appendChild(h('option', { value: '', hidden: true }, t('+ 打开')));
      if (list.length === 0) {
        this.newSelectEl.appendChild(h('option', { value: '', disabled: true }, t('没有机器')));
        return;
      }
      for (const c of list) {
        this.newSelectEl.appendChild(h('option', { value: c.name }, c.name));
      }
    } catch {
      // 401 由 apiFetch 全局处理，其他错误保留现有下拉项
    }
  }

  show() {
    this.visible = true;
    this.refreshMachineOptions();
    this.syncVisibility();
    const active = this.getActiveSession();
    if (active) {
      requestAnimationFrame(() => {
        if (!this.visible) return;
        this.ensureTermOpened(active);
        this.fitSession(active, true);
        if (active.pendingConnect) {
          active.pendingConnect = false;
          this.connectSession(active);
        }
        active.term.focus();
      });
    }
  }

  hide() {
    this.visible = false;
  }

  getActiveSession() {
    return this.sessions.find((s) => s.id === this.activeId) || null;
  }

  focusActive() {
    const s = this.getActiveSession();
    if (s && s.termOpened && this.visible) {
      s.term.focus();
    }
  }

  sendInputToActive(data) {
    const s = this.getActiveSession();
    if (!s || !s.ws || s.ws.readyState !== WebSocket.OPEN) return;
    s.ws.send(JSON.stringify({ t: 'i', d: data }));
  }

  openSession(machineName) {
    const id = this.nextId++;
    const paneEl = h('div', { class: 'term-pane' });
    const term = new Terminal({
      fontFamily: TERMINAL_FONT,
      fontSize: currentFontSize(),
      theme: terminalTheme(),
      cursorBlink: true,
      scrollback: 5000,
    });
    const fitAddon = new FitAddon();
    term.loadAddon(fitAddon);

    const session = {
      id,
      machine: machineName,
      term,
      fitAddon,
      paneEl,
      termOpened: false,
      pendingConnect: false,
      disposed: false,
      status: 'connecting',
      statusCode: null,
      statusMessage: t('正在连接 {machine}…', { machine: machineName }),
      ws: null,
      heartbeatTimer: null,
      attemptId: 0,
      lastCols: 0,
      lastRows: 0,
      // 网关开着录像时发 {"t":"rec"}：'on' 录像中，'stopped' 中途停了（recReason 是原因）
      rec: null,
      recReason: null,
    };

    term.onData((data) => {
      if (session.disposed) return;
      let out = data;
      if (this.ctrlSticky && this.activeId === session.id) {
        if (data.length === 1) {
          const ctrl = toControlChar(data);
          if (ctrl !== null) out = ctrl;
        }
        this.setCtrlSticky(false);
      }
      if (session.ws && session.ws.readyState === WebSocket.OPEN) {
        session.ws.send(JSON.stringify({ t: 'i', d: out }));
      }
    });

    term.onBinary((data) => {
      if (session.disposed) return;
      if (session.ws && session.ws.readyState === WebSocket.OPEN) {
        session.ws.send(JSON.stringify({ t: 'b', d: data }));
      }
    });

    this.stageEl.appendChild(paneEl);
    this.sessions.push(session);
    this.activeId = id;
    this.emitCount();
    this.syncVisibility();
    this.renderTabs();
    this.renderStatusBar();

    if (this.visible) {
      requestAnimationFrame(() => {
        if (session.disposed) return;
        this.ensureTermOpened(session);
        if (!session.termOpened) {
          session.pendingConnect = true;
          return;
        }
        this.fitSession(session, false);
        this.connectSession(session);
        session.term.focus();
      });
    } else {
      session.pendingConnect = true;
    }

    return session;
  }

  ensureTermOpened(session) {
    if (session.termOpened || session.disposed) return;
    if (!session.paneEl.isConnected || session.paneEl.offsetWidth === 0) return;
    session.term.open(session.paneEl);
    session.termOpened = true;
  }

  activateSession(id) {
    if (this.activeId === id) return;
    this.activeId = id;
    this.setCtrlSticky(false);
    this.syncVisibility();
    this.renderTabs();
    this.renderStatusBar();
    const s = this.getActiveSession();
    if (s && this.visible) {
      requestAnimationFrame(() => {
        if (s.disposed || this.activeId !== s.id || !this.visible) return;
        this.ensureTermOpened(s);
        this.fitSession(s, true);
        if (s.pendingConnect) {
          s.pendingConnect = false;
          this.connectSession(s);
        }
        s.term.focus();
      });
    }
  }

  syncVisibility() {
    if (!this.emptyEl) return;
    const hasSessions = this.sessions.length > 0;
    this.emptyEl.classList.toggle('is-hidden', hasSessions);
    for (const s of this.sessions) {
      s.paneEl.classList.toggle('is-hidden', s.id !== this.activeId);
    }
  }

  scheduleFit() {
    if (!this.visible || this.fitHeld) return;
    if (this.resizeTimer) return;
    this.resizeTimer = setTimeout(() => {
      this.resizeTimer = null;
      if (!this.visible || this.fitHeld) return;
      const s = this.getActiveSession();
      if (!s) return;
      this.ensureTermOpened(s);
      this.fitSession(s, true);
    }, RESIZE_THROTTLE_MS);
  }

  /** 画面高度在过渡（状态条展开、收起）：过渡期间不重排终端，结束后按最终大小排一次、通知一次远端 */
  fitAfter(transitionDone) {
    const my = ++this.fitHoldSeq;
    this.fitHeld = true;
    transitionDone.then(() => {
      if (this.fitHoldSeq !== my) return;
      this.fitHeld = false;
      const s = this.getActiveSession();
      if (!s || !this.visible) return;
      this.ensureTermOpened(s);
      this.fitSession(s, true);
    });
  }

  fitSession(session, sendResize) {
    if (!session || session.disposed || !session.termOpened) return;
    if (session.paneEl.offsetWidth === 0 || session.paneEl.offsetHeight === 0) return;

    const targetSize = currentFontSize();
    if (session.term.options.fontSize !== targetSize) {
      session.term.options.fontSize = targetSize;
    }

    try {
      session.fitAddon.fit();
    } catch {
      return;
    }

    const cols = clamp(session.term.cols || 80, 10, 500);
    const rows = clamp(session.term.rows || 24, 5, 200);
    if (
      sendResize &&
      session.ws &&
      session.ws.readyState === WebSocket.OPEN &&
      (cols !== session.lastCols || rows !== session.lastRows)
    ) {
      session.lastCols = cols;
      session.lastRows = rows;
      session.ws.send(JSON.stringify({ t: 'r', c: cols, r: rows }));
    }
  }

  stopSessionSocket(session) {
    if (session.heartbeatTimer) {
      clearInterval(session.heartbeatTimer);
      session.heartbeatTimer = null;
    }
    if (session.ws) {
      const oldWs = session.ws;
      session.ws = null;
      try {
        oldWs.close();
      } catch {
        // 忽略关闭异常
      }
    }
  }

  async connectSession(session, { isReconnect = false } = {}) {
    if (session.disposed) return;
    this.stopSessionSocket(session);

    const attemptId = ++session.attemptId;
    session.status = 'connecting';
    // 每次连接各自录像：重连后等网关重新告诉开没开
    session.rec = null;
    session.recReason = null;
    session.statusCode = null;
    session.statusMessage = isReconnect
      ? t('正在重新连接 {machine}…', { machine: session.machine })
      : t('正在连接 {machine}…', { machine: session.machine });
    this.renderTabs();
    this.renderStatusBar();

    if (isReconnect && session.termOpened) {
      session.term.write(`\r\n\x1b[90m--- ${t('正在重新连接')} ---\x1b[0m\r\n`);
    }

    let ticketData;
    try {
      ticketData = await createShellTicket(session.machine);
    } catch (err) {
      if (session.disposed || session.attemptId !== attemptId) return;
      session.status = 'error';
      session.statusCode = err?.status || null;
      session.statusMessage = err?.message || t('申请终端票据失败');
      this.renderTabs();
      this.renderStatusBar();
      return;
    }

    if (session.disposed || session.attemptId !== attemptId) return;

    const ticket = ticketData && ticketData.ticket;
    if (!ticket) {
      session.status = 'error';
      session.statusCode = null;
      session.statusMessage = t('网关未返回有效终端票据');
      this.renderTabs();
      this.renderStatusBar();
      return;
    }

    if (this.visible && session.id === this.activeId) {
      this.ensureTermOpened(session);
      this.fitSession(session, false);
    }
    const cols = clamp(session.term.cols || 80, 10, 500);
    const rows = clamp(session.term.rows || 24, 5, 200);
    session.lastCols = cols;
    session.lastRows = rows;

    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${location.host}/v1/shell?ticket=${encodeURIComponent(ticket)}&cols=${cols}&rows=${rows}&lang=${lang}`;

    let ws;
    try {
      ws = new WebSocket(wsUrl);
    } catch {
      session.status = 'error';
      session.statusCode = null;
      session.statusMessage = t('无法建立 WebSocket 连接');
      this.renderTabs();
      this.renderStatusBar();
      return;
    }

    ws.binaryType = 'arraybuffer';
    session.ws = ws;

    let receivedAnyMessage = false;
    let gotTerminalEvent = false;
    // 远端输出先按 UTF-8 解码，再压住会让 xterm 卡死的序列参数（如 ESC[999999999L），每条连接各一份状态
    const decoder = new TextDecoder();
    const guard = new CsiGuard();
    const writeOutput = (bytes) => {
      const text = guard.filter(decoder.decode(bytes, { stream: true }), session.term.cols, session.term.rows);
      if (text) session.term.write(text);
    };

    ws.addEventListener('open', () => {
      if (session.disposed || session.ws !== ws) return;
      session.statusMessage = t('正在打开 {machine}…', { machine: session.machine });
      this.renderStatusBar();
      session.heartbeatTimer = setInterval(() => {
        if (session.ws === ws && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ t: 'p' }));
        }
      }, HEARTBEAT_MS);
    });

    ws.addEventListener('message', (ev) => {
      if (session.disposed || session.ws !== ws) return;
      receivedAnyMessage = true;

      if (ev.data instanceof ArrayBuffer) {
        writeOutput(new Uint8Array(ev.data));
        return;
      }
      if (ev.data instanceof Blob) {
        ev.data.arrayBuffer().then((buf) => {
          if (!session.disposed && session.ws === ws) {
            writeOutput(new Uint8Array(buf));
          }
        });
        return;
      }
      if (typeof ev.data !== 'string') return;

      let msg;
      try {
        msg = JSON.parse(ev.data);
      } catch {
        return;
      }

      if (msg.t === 'ready') {
        session.status = 'connected';
        session.statusCode = null;
        session.statusMessage = '';
        this.renderTabs();
        this.renderStatusBar();
        if (this.visible && this.activeId === session.id) {
          this.fitSession(session, true);
          session.term.focus();
        }
      } else if (msg.t === 'error') {
        gotTerminalEvent = true;
        session.status = 'error';
        session.statusCode = msg.status || null;
        session.statusMessage = msg.error || t('终端连接出错');
        this.renderTabs();
        this.renderStatusBar();
      } else if (msg.t === 'exit') {
        gotTerminalEvent = true;
        session.status = 'disconnected';
        session.statusCode = null;
        const hasCode = msg.code !== null && msg.code !== undefined;
        if (hasCode && msg.signal) {
          session.statusMessage = t('已退出（退出码 {code}，信号 {signal}）', { code: msg.code, signal: msg.signal });
        } else if (hasCode) {
          session.statusMessage = t('已退出（退出码 {code}）', { code: msg.code });
        } else if (msg.signal) {
          session.statusMessage = t('已退出（连接结束，信号 {signal}）', { signal: msg.signal });
        } else {
          session.statusMessage = t('已退出（连接结束）');
        }
        this.renderTabs();
        this.renderStatusBar();
      } else if (msg.t === 'rec') {
        session.rec = msg.on ? 'on' : 'stopped';
        session.recReason = msg.on ? null : String(msg.reason || '');
        this.renderRecBadge();
      } else if (msg.t === 'p') {
        // 心跳回应
      }
    });

    ws.addEventListener('close', () => {
      if (session.disposed || session.ws !== ws) return;
      if (session.heartbeatTimer) {
        clearInterval(session.heartbeatTimer);
        session.heartbeatTimer = null;
      }
      session.ws = null;
      if (!gotTerminalEvent) {
        if (!receivedAnyMessage) {
          session.status = 'error';
          session.statusCode = null;
          session.statusMessage = t('终端连接被拒绝，请重试');
        } else {
          session.status = 'disconnected';
          session.statusCode = null;
          session.statusMessage = t('终端连接已断开');
        }
        this.renderTabs();
        this.renderStatusBar();
      }
    });
  }

  async requestCloseSession(id) {
    const s = this.sessions.find((item) => item.id === id);
    if (!s) return;
    if (s.status === 'connected' || s.status === 'connecting') {
      const ok = await confirmModal({
        title: t('关闭 {name}', { name: s.machine }),
        message: t('终端还连着，关闭会断开。'),
        confirmText: t('关闭'),
        danger: true,
      });
      if (!ok) return;
    }
    this.destroySession(id);
  }

  destroySession(id) {
    const idx = this.sessions.findIndex((s) => s.id === id);
    if (idx === -1) return;
    const [s] = this.sessions.splice(idx, 1);
    s.disposed = true;
    this.stopSessionSocket(s);
    try {
      s.term.dispose();
    } catch {
      // 忽略释放异常
    }
    s.paneEl.remove();

    if (this.activeId === id) {
      const next = this.sessions[Math.min(idx, this.sessions.length - 1)] || null;
      this.activeId = next ? next.id : null;
      this.setCtrlSticky(false);
    }

    this.emitCount();
    this.syncVisibility();
    this.renderTabs();
    this.renderStatusBar();

    const active = this.getActiveSession();
    if (active && this.visible) {
      requestAnimationFrame(() => {
        this.ensureTermOpened(active);
        this.fitSession(active, true);
        active.term.focus();
      });
    }
  }

  closeAll() {
    while (this.sessions.length > 0) {
      const s = this.sessions.pop();
      s.disposed = true;
      this.stopSessionSocket(s);
      try {
        s.term.dispose();
      } catch {
        // 忽略释放异常
      }
      s.paneEl.remove();
    }
    this.activeId = null;
    this.setCtrlSticky(false);
    this.emitCount();
    this.syncVisibility();
    this.renderTabs();
    this.renderStatusBar();
  }

  unmount() {
    this.hide();
    this.closeAll();
    if (this.resizeTimer) {
      clearTimeout(this.resizeTimer);
      this.resizeTimer = null;
    }
    if (this.resizeObserver) {
      this.resizeObserver.disconnect();
      this.resizeObserver = null;
    }
    if (this.tabsObserver) {
      this.tabsObserver.disconnect();
      this.tabsObserver = null;
    }
    window.removeEventListener('resize', this.boundWindowResize);
    this.fitHoldSeq += 1;
    this.fitHeld = false;
    this.shellEl = null;
    this.tabsEl = null;
    this.tabIndEl = null;
    this.tabEls.clear();
    this.newSelectEl = null;
    this.recEl = null;
    this.statusBarEl = null;
    this.statusBoxEl = null;
    this.statusFor = null;
    this.stageEl = null;
    this.emptyEl = null;
    this.toolbarEl = null;
    this.ctrlBtnEl = null;
    this.mounted = false;
  }

  buildTab(session) {
    const dot = h('span', { class: 'term-dot', 'aria-hidden': 'true' });
    const label = h('span', { class: 'term-tab-label' });
    const close = h(
      'button',
      {
        type: 'button',
        class: 'term-tab-close',
        onClick: (e) => {
          e.stopPropagation();
          this.requestCloseSession(session.id);
        },
      },
      svgIcon('close', 12),
    );
    const tab = h(
      'div',
      {
        class: 'term-tab',
        role: 'tab',
        tabindex: '0',
        onClick: () => this.activateSession(session.id),
        onKeydown: (e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            this.activateSession(session.id);
          }
        },
      },
      dot,
      label,
      close,
    );
    return { tab, dot, label, close };
  }

  /** 按会话列表更新标签：已有的原地改，新开的浮现一次，关掉的先淡出再把位置让出来 */
  renderTabs() {
    if (!this.tabsEl) return;

    const nameTotals = new Map();
    for (const s of this.sessions) {
      nameTotals.set(s.machine, (nameTotals.get(s.machine) || 0) + 1);
    }
    const nameSeen = new Map();
    const alive = new Set();

    for (const s of this.sessions) {
      const count = (nameSeen.get(s.machine) || 0) + 1;
      nameSeen.set(s.machine, count);
      const label = nameTotals.get(s.machine) > 1 ? `${s.machine} (${count})` : s.machine;
      alive.add(s.id);

      let parts = this.tabEls.get(s.id);
      if (!parts) {
        // 会话只会加在最后，所以新标签也加在最后
        parts = this.buildTab(s);
        this.tabEls.set(s.id, parts);
        this.tabsEl.appendChild(parts.tab);
        if (this.visible) this.playTabEnter(parts.tab);
      }
      const active = s.id === this.activeId;
      parts.tab.classList.toggle('is-active', active);
      parts.tab.setAttribute('aria-selected', active ? 'true' : 'false');
      parts.dot.className = `term-dot term-dot-${s.status}`;
      if (parts.label.textContent !== label) parts.label.textContent = label;
      parts.label.title = label;
      parts.close.setAttribute('aria-label', t('关闭 {name}', { name: label }));
      parts.close.title = t('关闭');
    }

    for (const [id, parts] of this.tabEls) {
      if (alive.has(id)) continue;
      this.tabEls.delete(id);
      this.playTabLeave(parts.tab);
    }

    this.placeTabIndicator(true);
    this.renderRecBadge();
  }

  /** 顶栏的录像标记：当前终端连着（或正在连）且网关说了在录时显示；断开后就不显示了 */
  renderRecBadge() {
    const el = this.recEl;
    if (!el) return;
    const s = this.getActiveSession();
    const live = s && s.rec && (s.status === 'connected' || s.status === 'connecting');
    el.hidden = !live;
    if (!live) return;
    if (s.rec === 'on') {
      el.className = 'badge badge-danger term-rec';
      el.textContent = t('录像中');
      el.dataset.tip = t('这个终端的输出正在录像（不录输入），管理员能在审计页回放');
    } else {
      el.className = 'badge badge-warning term-rec';
      el.textContent = t('录像已停止');
      el.dataset.tip =
        s.recReason === 'truncated'
          ? t('录像超过上限，后面的不再录，终端照常能用')
          : t('录像没存上，后面的不再录，终端照常能用');
    }
  }

  playTabEnter(tab) {
    tab.classList.add('is-entering');
    afterAnimations(tab, { subtree: false }).then(() => tab.classList.remove('is-entering'));
  }

  playTabLeave(tab) {
    tab.style.setProperty('--tab-w', `${tab.getBoundingClientRect().width}px`);
    tab.classList.remove('is-entering');
    tab.classList.add('is-leaving');
    tab.inert = true;
    tab.setAttribute('aria-hidden', 'true');
    tab.setAttribute('aria-selected', 'false');
    // 终端页不可见时没有过渡，立刻移除
    afterAnimations(tab, { subtree: false }).then(() => tab.remove());
  }

  /**
   * 把顶上的标记放到当前标签上。位置按前面各标签的宽度累加，不看 offsetLeft：
   * 正在退场的标签还占着位置，累加出来的是它让出位置以后的最终位置。
   */
  placeTabIndicator(animate) {
    const ind = this.tabIndEl;
    if (!ind) return;
    const current = this.tabEls.get(this.activeId);
    const width = current ? current.tab.getBoundingClientRect().width : 0;
    if (!width) {
      ind.hidden = true;
      return;
    }
    let x = 0;
    for (const s of this.sessions) {
      if (s.id === this.activeId) break;
      const parts = this.tabEls.get(s.id);
      if (parts) x += parts.tab.getBoundingClientRect().width;
    }
    // 刚出现、终端页不可见、宽度变化时直接到位；换标签时滑过去
    const slide = animate && this.visible && !ind.hidden;
    ind.classList.toggle('no-anim', !slide);
    ind.hidden = false;
    ind.style.transform = `translateX(${x}px) scaleX(${width})`;
    if (!slide) {
      void ind.offsetWidth;
      ind.classList.remove('no-anim');
    }
  }

  /** 状态条：连接中、断开、出错时在标签栏下面展开，连上后收起 */
  renderStatusBar() {
    if (!this.statusBarEl) return;
    const s = this.getActiveSession();
    const show = Boolean(s) && s.status !== 'connected';
    // 同一个终端的状态变了才播展开、收起；切换标签、新开、关闭时和终端画面一起直接换
    const animate = Boolean(s) && this.statusFor === s.id && this.visible;
    this.statusFor = s ? s.id : null;

    // 收起的过程中内容留着一起收；直接到位时清掉
    if (show) this.fillStatusBar(s);
    else if (!animate) clear(this.statusBarEl);

    if (show !== this.statusBoxEl.isOpen()) {
      this.statusBoxEl.setOpen(show, { animate });
      if (animate) this.fitAfter(afterAnimations(this.statusBoxEl, { subtree: false }));
    }
  }

  fillStatusBar(s) {
    clear(this.statusBarEl);

    const tone =
      s.status === 'error'
        ? 'term-status-error'
        : s.status === 'connecting'
          ? 'term-status-info'
          : 'term-status-warning';
    this.statusBarEl.className = `term-status-bar ${tone}`;

    const actions = [];
    if (s.status === 'error' && s.statusCode === 412) {
      actions.push(
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-primary btn-xs',
            onClick: () => {
              openHostKeyModal(s.machine, {
                reason: s.statusMessage || t('主机公钥未登记，登记后自动重连'),
                onTrusted: () => {
                  if (!s.disposed) this.connectSession(s, { isReconnect: true });
                },
              });
            },
          },
          svgIcon('shield', 13),
          t('核对指纹'),
        ),
      );
    }

    if (s.status === 'disconnected' || s.status === 'error') {
      actions.push(
        h(
          'button',
          {
            type: 'button',
            class: 'btn btn-secondary btn-xs',
            onClick: () => this.connectSession(s, { isReconnect: true }),
          },
          svgIcon('refresh', 13),
          t('重连'),
        ),
      );
    }

    this.statusBarEl.appendChild(
      h(
        'div',
        { class: 'row-actions' },
        s.status === 'connecting' ? h('span', { class: 'spinner', 'aria-hidden': 'true' }) : null,
        h('span', null, s.statusMessage || ''),
      ),
    );
    if (actions.length > 0) {
      this.statusBarEl.appendChild(h('div', { class: 'row-actions' }, actions));
    }
  }
}

export const terminalManager = new TerminalManager();
