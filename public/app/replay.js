// 终端录像的回放：审计页 shell 记录下面的入口，和播放器弹窗。
// 录像是设置页开了「录制网页终端」以后录下的网页终端输出（不录输入），只有管理身份能看，每打开一次网关记一条审计。
// 录像分块取：每块是独立的 gzip，解压后是 asciicast v3 风格的 NDJSON，一行一个事件 [间隔秒数, 事件码, 数据]，
// 第 0 块第一行是头。取一块解析一块，第一块到了就开始播，不用等全部取完。

import { Terminal } from '/vendor/xterm.mjs';
import { getRecording, getRecordingChunk, listAudit } from './api.js';
import {
  alertSlot,
  busyAfter,
  collapsible,
  copyButton,
  dimWhileBusy,
  formatBytes,
  formatTime,
  h,
  iconButton,
  infoTip,
  openModal,
  renderError,
  renderLoading,
  svgIcon,
} from './dom.js';
import { actorLabel } from './actor.js';
import { t } from './i18n.js';
import { afterAnimations, animateHeight, cssMs } from './motion.js';
import { onThemeChange } from './prefs.js';
import { CsiGuard } from './csi-guard.js';
import { TERMINAL_FONT, terminalTheme } from './term-theme.js';

// 跳过空闲：两个事件之间超过这么多秒的停顿压到这么多秒（asciicast 的 idle_time_limit）
const IDLE_LIMIT = 2;
const SPEEDS = [0.5, 1, 2, 4, 8];
// 点命令刻度时跳到命令前这么多秒，能看到敲命令的过程
const SEEK_LEAD = 0.5;
// 进度条上按方向键一次走这么多秒
const KEY_STEP = 5;
// 一帧最多推进这么多秒（页面切到后台再回来时不一口气冲过去）
const MAX_FRAME_STEP = 0.25;
// 同时在取的块数
const FETCH_AHEAD = 3;
// 票据离过期还剩这么久就先换新的
const TICKET_MARGIN = 60_000;
// 往终端里写的时候一次最多写这么多字符；终端还没处理完的超过 HOLD_BACKLOG 时，播放时钟先停一停等它
const WRITE_PIECE = 128 * 1024;
const HOLD_BACKLOG = 256 * 1024;
// 字号和网页终端一样，不跟着弹窗缩放：画面框的大小由弹窗定，终端放不下就在框里滚动。
// 终端不留回滚历史，画面框是唯一的滚动层（往前看用进度条和搜索），不会出现两根竖滚动条
const FONT_BASE = 13;
const SCROLLBACK = 0;
// 跟随光标时，光标离画面框边缘至少留这么多行、列
const FOLLOW_MARGIN = 2;
// 画面框至少这么多行高（内容很少时也不会扁成一条）
const MIN_STAGE_ROWS = 8;
// 搜索：输入停顿多久才搜（和审计页的搜索框一样），最多列出多少处
const SEARCH_DELAY = 300;
const SEARCH_MAX = 200;
// 取命令子记录时一次取这么多条
const KIDS_PAGE = 5000;
// 搜索和复制用的文字最多记这么多（字数加上重画、插入删除的处理量）；超过就不再记，只能搜、复制前面那部分
const TEXT_LIMIT = 20_000_000;
// 文字里一行最多这么多列：光标移动、插入删除的参数都按这个封顶，写满就折到下一行
const LINE_LIMIT = 2000;
// 转义序列的参数最多留这么多字符
const PARAM_LIMIT = 32;

/**
 * 审计记录下面的一行，和 exec 的「查看输出」同一个位置、同样的样式。
 * 录好了（或者没正常结束、只录了一部分）是「回放」；没存上、过期了说明一句；没开录像的记录什么都不显示
 */
export function renderRecordingLine(row) {
  const mark = row.recording;
  if (row.action !== 'shell' || !mark) return null;
  if (mark === 'saved' || mark === 'recording' || mark === 'truncated') {
    return h(
      'div',
      { class: 'entry-out' },
      h('button', { type: 'button', class: 'entry-out-btn', onClick: () => openReplay(row) }, svgIcon('play', 13), t('回放')),
      mark === 'truncated' ? h('span', null, t('超过上限，后面没录')) : null,
    );
  }
  const note = mark === 'failed' ? t('录像没存上') : mark === 'expired' ? t('录像已过期') : null;
  return note ? h('div', { class: 'entry-out' }, note) : null;
}

/** 秒数写成 m:ss 或 h:mm:ss */
function clockOf(sec) {
  const s = Math.max(0, Math.floor(sec + 1e-6));
  const pad = (n) => String(n).padStart(2, '0');
  const hh = Math.floor(s / 3600);
  const mm = Math.floor((s % 3600) / 60);
  return hh ? `${hh}:${pad(mm)}:${pad(s % 60)}` : `${mm}:${pad(s % 60)}`;
}

/** 有序数组里第一个大于 x 的位置（也就是 <= x 的个数） */
function upperBound(arr, x) {
  let lo = 0;
  let hi = arr.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (arr[mid] <= x) lo = mid + 1;
    else hi = mid;
  }
  return lo;
}

/** gzip 字节解压成文字。网关原样转交压缩的字节；万一中途被解压过（不是 gzip 开头）就直接当文字读 */
async function gunzipText(buf) {
  const bytes = new Uint8Array(buf);
  if (!(bytes[0] === 0x1f && bytes[1] === 0x8b)) return new TextDecoder().decode(bytes);
  if (typeof DecompressionStream !== 'function') throw new Error(t('这个浏览器不能解压录像，换个新一点的浏览器再试'));
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
  return new Response(stream).text();
}

// ---------- 文字：去掉转义序列，按行攒起来，给搜索和「复制全部文字」用 ----------

/**
 * 把终端输出流还原成一行一行的文字：去掉 ANSI 转义；回车、退格、清行这些按单行近似处理，
 * 进度条、命令行编辑的重画大体对得上。全屏程序（vim、top）的画面还原不了，只是一堆字。
 * 每行记下写完它的时间（原始时间轴，秒），搜索命中时跳到那里，这一行正好已经显示出来。
 * 录像内容不可信：转义序列的参数一律封顶，一行最长 LINE_LIMIT 列，总量超过 TEXT_LIMIT 就不再往下记。
 */
class TextIndex {
  constructor() {
    this.lines = [];
    this.times = [];
    // 当前这一行：平常是字符串，只往后接；光标挪回去以后再改（回车后重写、退格、插入删除）才换成一格一个字的数组
    this.line = '';
    this.len = 0; // line 有几个字（按码点算）
    this.cells = null;
    this.col = 0;
    this.curTime = 0;
    // 转义序列的状态：0 普通，1 刚读到 ESC，2 CSI，3 OSC/DCS 等字符串，4 字符串里读到 ESC，5 ESC 后的中间字节
    this.state = 0;
    this.params = '';
    this.badParams = false;
    // 记了多少：存下的字数加上重画、插入删除的处理量，超过 TEXT_LIMIT 就停
    this.used = 0;
    this.full = false;
  }

  /** 当前这一行的文字 */
  current() {
    return (this.cells ? this.cells.join('') : this.line).trimEnd();
  }

  /** 要在行中间改了：换成数组 */
  toCells() {
    if (!this.cells) {
      this.cells = Array.from(this.line);
      this.used += this.len;
    }
    return this.cells;
  }

  lineLength() {
    return this.cells ? this.cells.length : this.len;
  }

  flush(time) {
    this.lines.push(this.current());
    this.times.push(time);
    this.used++;
    this.line = '';
    this.len = 0;
    this.cells = null;
    this.col = 0;
  }

  put(ch) {
    // 写满一行就折到下一行
    if (this.col >= LINE_LIMIT) this.flush(this.curTime);
    this.used++;
    if (!this.cells) {
      if (this.col >= this.len) {
        if (this.col > this.len) {
          this.line += ' '.repeat(this.col - this.len);
          this.used += this.col - this.len;
        }
        this.line += ch;
        this.len = ++this.col;
        return;
      }
      this.toCells();
    }
    const cells = this.cells;
    while (cells.length < this.col) {
      cells.push(' ');
      this.used++;
    }
    cells[this.col++] = ch;
  }

  csi(final) {
    const n = parseInt(this.params, 10);
    // 参数封顶：一行最多 LINE_LIMIT 列，再大的数也只走到行尾
    const arg = Number.isFinite(n) && n > 0 ? Math.min(n, LINE_LIMIT) : 0;
    const count = arg || 1;
    const len = this.lineLength();
    switch (final) {
      case 'K':
        if (arg === 0) {
          if (this.col < len) this.toCells().length = this.col;
        } else if (arg === 1) {
          if (len) {
            const end = Math.min(this.col + 1, len);
            this.toCells().fill(' ', 0, end);
            this.used += end;
          }
        } else {
          this.line = '';
          this.len = 0;
          this.cells = null;
        }
        break;
      case 'C':
        this.col = Math.min(this.col + count, LINE_LIMIT);
        break;
      case 'D':
        this.col = Math.max(0, Math.min(this.col, LINE_LIMIT) - count);
        break;
      case 'G':
        this.col = count - 1;
        break;
      case 'P':
        if (this.col < len) {
          this.toCells().splice(this.col, count);
          this.used += len - this.col;
        }
        break;
      case '@':
        // 在光标处插空格，后面的字往右挤，挤出一行的丢掉
        if (this.col < len) {
          const cells = this.toCells();
          cells.splice(this.col, 0, ...new Array(count).fill(' '));
          if (cells.length > LINE_LIMIT) cells.length = LINE_LIMIT;
          this.used += count + len - this.col;
        }
        break;
      default:
        break;
    }
  }

  feed(str, time) {
    if (this.full) return;
    this.curTime = time;
    for (const ch of str) {
      if (this.used >= TEXT_LIMIT) {
        this.full = true;
        return;
      }
      const c = ch.codePointAt(0);
      switch (this.state) {
        case 0:
          if (c === 0x1b) this.state = 1;
          else if (c === 0x9b) this.startCsi();
          else if (c === 0x9d || c === 0x90) this.state = 3;
          else if (c === 0x0a || c === 0x0b || c === 0x0c) this.flush(time);
          else if (c === 0x0d) this.col = 0;
          else if (c === 0x08) this.col = Math.max(0, Math.min(this.col, LINE_LIMIT) - 1);
          else if (c === 0x09) this.put('\t');
          else if (c >= 0x20 && c !== 0x7f && !(c >= 0x80 && c < 0xa0)) this.put(ch);
          break;
        case 1:
          if (ch === '[') this.startCsi();
          else if (ch === ']' || ch === 'P' || ch === 'X' || ch === '^' || ch === '_') this.state = 3;
          else if (c >= 0x20 && c <= 0x2f) this.state = 5;
          else this.state = 0;
          break;
        case 2:
          if (c >= 0x40 && c <= 0x7e) {
            this.state = 0;
            // 参数长得离谱的序列不是正常程序发的，整条忽略
            if (!this.badParams) this.csi(ch);
          } else if (c === 0x1b) this.state = 1;
          else if (this.params.length < PARAM_LIMIT) this.params += ch;
          else this.badParams = true;
          break;
        case 3:
          if (c === 0x07 || c === 0x9c) this.state = 0;
          else if (c === 0x1b) this.state = 4;
          break;
        case 4:
          this.state = ch === '\\' ? 0 : 3;
          break;
        case 5:
          if (c >= 0x30 && c <= 0x7e) this.state = 0;
          break;
        default:
          this.state = 0;
      }
    }
  }

  startCsi() {
    this.state = 2;
    this.params = '';
    this.badParams = false;
  }

  /** 记个状态，解析一块出错时退回去 */
  snapshot() {
    return {
      n: this.lines.length,
      line: this.line,
      len: this.len,
      cells: this.cells ? this.cells.slice() : null,
      col: this.col,
      curTime: this.curTime,
      state: this.state,
      params: this.params,
      badParams: this.badParams,
      used: this.used,
      full: this.full,
    };
  }

  restore(s) {
    this.lines.length = s.n;
    this.times.length = s.n;
    this.line = s.line;
    this.len = s.len;
    this.cells = s.cells;
    this.col = s.col;
    this.curTime = s.curTime;
    this.state = s.state;
    this.params = s.params;
    this.badParams = s.badParams;
    this.used = s.used;
    this.full = s.full;
  }

  /** 全部文字（最后一行还没换行的也算上） */
  all() {
    const tail = this.current();
    const body = this.lines.join('\n');
    if (!tail) return body;
    return this.lines.length ? `${body}\n${tail}` : tail;
  }

  /**
   * 按行找（不分大小写），返回 { hits: [{ time, line, at, mark }], total }。
   * 个别字母转小写后长度会变，这样的行位置对不齐，mark 为 false：只给位置，不标高亮
   */
  search(query, max) {
    const q = query.toLowerCase();
    const sameQuery = q.length === query.length;
    const hits = [];
    let total = 0;
    const check = (line, time) => {
      const lower = line.toLowerCase();
      const at = lower.indexOf(q);
      if (at < 0) return;
      total++;
      if (hits.length < max) hits.push({ time, line, at, mark: sameQuery && lower.length === line.length });
    };
    for (let i = 0; i < this.lines.length; i++) check(this.lines[i], this.times[i]);
    const tail = this.current();
    if (tail) check(tail, this.curTime);
    return { hits, total };
  }
}

// ---------- 录像数据 ----------

/** 解析出来的事件。时间有两套：原始的（T），和跳过空闲以后的（D），都是从开始算起的秒数 */
class Recording {
  constructor() {
    this.header = null;
    this.cols = 80;
    this.rows = 24;
    this.T = [];
    this.D = [];
    this.K = [];
    this.V = [];
    this.endT = 0;
    this.endD = 0;
    this.exit = null;
    this.truncatedAt = null;
    this.text = new TextIndex();
  }

  get count() {
    return this.K.length;
  }

  setHeader(v) {
    this.header = v;
    const term = v && typeof v.term === 'object' && v.term ? v.term : {};
    const size = (n, fallback) => (Number.isInteger(n) && n > 0 && n <= 2000 ? n : fallback);
    this.cols = size(term.cols, 80);
    this.rows = size(term.rows, 24);
  }

  /**
   * 一块解压后的文字。块与块之间时间接着算。
   * 整块要么全记上，要么一点不记：先把每行解析完，记的中途出错就退回这块之前的样子，重试这块时不会重复
   */
  addChunk(text) {
    const items = [];
    for (const line of text.split('\n')) {
      if (!line.trim()) continue;
      try {
        items.push(JSON.parse(line));
      } catch {
        // 坏行跳过
      }
    }
    const saved = this.snapshot();
    try {
      for (const v of items) {
        if (Array.isArray(v)) this.addEvent(v);
        else if (v && typeof v === 'object' && !this.header && this.count === 0) this.setHeader(v);
      }
    } catch (err) {
      this.restore(saved);
      throw err;
    }
  }

  snapshot() {
    return {
      n: this.K.length,
      header: this.header,
      cols: this.cols,
      rows: this.rows,
      endT: this.endT,
      endD: this.endD,
      exit: this.exit,
      truncatedAt: this.truncatedAt,
      text: this.text.snapshot(),
    };
  }

  restore(s) {
    for (const arr of [this.T, this.D, this.K, this.V]) arr.length = s.n;
    this.header = s.header;
    this.cols = s.cols;
    this.rows = s.rows;
    this.endT = s.endT;
    this.endD = s.endD;
    this.exit = s.exit;
    this.truncatedAt = s.truncatedAt;
    this.text.restore(s.text);
  }

  push(code, data) {
    this.T.push(this.endT);
    this.D.push(this.endD);
    this.K.push(code);
    this.V.push(data);
  }

  addEvent([dt, code, data]) {
    const gap = Number(dt);
    const step = Number.isFinite(gap) && gap > 0 ? gap : 0;
    this.endT += step;
    this.endD += Math.min(step, IDLE_LIMIT);
    if (code === 'o') {
      if (typeof data !== 'string' || !data) return;
      this.push('o', data);
      this.text.feed(data, this.endT);
    } else if (code === 'r') {
      const m = /^(\d+)x(\d+)$/.exec(String(data));
      const c = m ? Number(m[1]) : 0;
      const r = m ? Number(m[2]) : 0;
      if (c > 0 && c <= 2000 && r > 0 && r <= 2000) this.push('r', [c, r]);
    } else if (code === 'x') {
      this.exit = data === null || data === undefined ? '' : String(data);
      this.push('x', this.exit);
    } else if (code === 'm' && data === 'truncated') {
      this.truncatedAt = this.endT;
      this.push('m', data);
    }
    // 认不出的事件码照 asciicast 的规矩忽略，时间照样往前走
  }
}

// ---------- 往终端里写：排队，一次一段，等终端处理完再写下一段 ----------

/**
 * xterm 的 write 是异步的，reset() 不会清掉还没处理的写入。所以写入、改尺寸、清屏都排进一个队列，
 * 上一段处理完才交下一段；跳转时清掉排着的，只剩最多一段在途，清屏才干净。
 * 要写的事件只记范围，轮到时才从录像里拼出不超过 WRITE_PIECE 的一段：一下跳到很长的录像结尾时也不会把整段输出再拷一份。
 */
class Feed {
  constructor(term, rec, onResize) {
    this.term = term;
    this.rec = rec;
    this.onResize = onResize;
    this.ops = [];
    this.busy = false;
    this.backlog = 0;
    this.inflight = 0;
    this.disposed = false;
    this.waiters = [];
    this.guard = new CsiGuard();
  }

  /** 把事件 [from, to) 排进队列：输出接着写，遇到改尺寸时先把前面的写完再改 */
  events(from, to) {
    if (to <= from) return;
    let size = 0;
    for (let i = from; i < to; i++) if (this.rec.K[i] === 'o') size += this.rec.V[i].length;
    this.ops.push({ i: from, to, off: 0 });
    this.backlog += size;
    this.pump();
  }

  /** 清掉排着的写入，清屏，改回开头的尺寸 */
  reset(cols, rows) {
    this.ops = [{ reset: [cols, rows] }];
    this.backlog = this.inflight;
    this.pump();
  }

  /** 排着的都写完时结束 */
  idle() {
    if (!this.busy && !this.ops.length) return Promise.resolve();
    return new Promise((resolve) => this.waiters.push(resolve));
  }

  /** 从排在最前面的事件范围里拼下一段；途中遇到改尺寸且前面没有要写的，就地改掉 */
  nextPiece(op) {
    const { K, V } = this.rec;
    let out = '';
    while (op.i < op.to && out.length < WRITE_PIECE) {
      const k = K[op.i];
      if (k === 'r') {
        if (out) break;
        this.term.resize(V[op.i][0], V[op.i][1]);
        this.onResize();
        op.i++;
      } else if (k === 'o') {
        const v = V[op.i];
        const room = WRITE_PIECE - out.length;
        if (v.length - op.off <= room) {
          out += op.off ? v.slice(op.off) : v;
          op.off = 0;
          op.i++;
        } else {
          out += v.slice(op.off, op.off + room);
          op.off += room;
        }
      } else op.i++;
    }
    return out;
  }

  pump() {
    while (!this.busy && !this.disposed) {
      const op = this.ops[0];
      if (!op) {
        const ws = this.waiters;
        this.waiters = [];
        for (const fn of ws) fn();
        return;
      }
      if (op.reset) {
        this.ops.shift();
        this.guard.reset();
        this.term.reset();
        this.term.resize(op.reset[0], op.reset[1]);
        this.onResize();
        continue;
      }
      const raw = this.nextPiece(op);
      if (op.i >= op.to) this.ops.shift();
      if (!raw) continue;
      const piece = this.guard.filter(raw, this.term.cols, this.term.rows);
      if (!piece) {
        this.backlog = Math.max(0, this.backlog - raw.length);
        continue;
      }
      this.busy = true;
      this.inflight = raw.length;
      this.term.write(piece, () => {
        this.busy = false;
        this.backlog = Math.max(0, this.backlog - this.inflight);
        this.inflight = 0;
        this.pump();
      });
    }
  }

  dispose() {
    this.disposed = true;
    this.ops = [];
    const ws = this.waiters;
    this.waiters = [];
    for (const fn of ws) fn();
  }
}

/** 一次终端会话的全部命令（id 正序），给进度条画刻度 */
async function listCommands(parent) {
  const out = [];
  let after;
  for (;;) {
    const chunk = await listAudit({ parent, after, limit: KIDS_PAGE });
    const rows = Array.isArray(chunk) ? chunk : [];
    out.push(...rows);
    if (rows.length < KIDS_PAGE) return out;
    after = rows[rows.length - 1].id;
  }
}

/**
 * 播放器的数据从哪来。录像是这一个；任务回放（run-replay.js）是另一个，在本地把各步拼成同样格式的块。
 * open() 返回 { chunks, status, ts?, bytes?, note? }；chunk(seq, signal) 返回一块解压好的文字；
 * commands() 返回进度条上的刻度（{ ts, detail, outcome }）。块数中途变多时调 onMeta（播放器会设上）
 */
function recordingSource(id) {
  let ticket = '';
  let ticketDeadline = 0;
  let ticketPromise = null;

  /** 按网关给的过期时间算还剩多久；本机时钟和网关差太多（算出来不合理）时按 10 分钟算 */
  function take(m) {
    ticket = String(m.ticket || '');
    const life = Number(m.ticketExpiresAt) - Date.now();
    const lifeMs = life > 0 && life < 3_600_000 ? life : 600_000;
    ticketDeadline = Date.now() + lifeMs - Math.min(TICKET_MARGIN, lifeMs / 2);
    return m;
  }

  /** 拿一张能用的票据。快过期时重新打开一次录像（网关会再记一条查看审计），换票据时块数可能变多（录像还没结束） */
  function ensureTicket() {
    if (ticket && Date.now() < ticketDeadline) return Promise.resolve(ticket);
    if (!ticketPromise) {
      ticketPromise = getRecording(id)
        .then((m) => {
          take(m);
          source.onMeta?.(m);
          return ticket;
        })
        .finally(() => {
          ticketPromise = null;
        });
    }
    return ticketPromise;
  }

  const source = {
    onMeta: null,
    title: t('终端回放'),
    hint: t('录像按原样保存、不打码，屏幕上出现过的密码或密钥都在其中。每次打开均记入审计。'),
    searchLabel: t('在录像的输出里搜索'),
    copyTooLong: t('录像太长，只复制了前面一部分'),
    copyPartial: t('录像还没取完，只复制了已取的部分'),
    searchTooLong: t('录像太长，只搜了前面一部分'),
    searchPartial: t('录像还没取完，只搜了已取的部分'),
    progress: (done, total) => t('已取 {done}/{total} 块', { done, total }),
    loadFailed: (done, total, error) => t('取录像失败（已取 {done}/{total} 块）：{error}', { done, total, error }),
    /** 打开录像：记审计、拿票据和块数 */
    open: async () => take(await getRecording(id)),
    async chunk(seq, signal) {
      let retried = false;
      for (;;) {
        const tk = await ensureTicket();
        try {
          const buf = await getRecordingChunk({ id, seq, ticket: tk, signal });
          return await gunzipText(buf);
        } catch (err) {
          // 票据过期或者本机时钟不准：换一张再试一次
          if (err && err.status === 403 && !retried) {
            retried = true;
            if (ticket === tk) ticketDeadline = 0;
            continue;
          }
          throw err;
        }
      }
    },
    commands: () => listCommands(id),
  };
  return source;
}

/** 输入框、按钮这些自己要用空格的地方，空格不拿来播放暂停（终端的隐藏输入框除外） */
function ownsSpace(el) {
  return (
    el instanceof Element &&
    Boolean(el.closest('input, select, button, [role="button"], textarea:not(.xterm-helper-textarea), [contenteditable="true"]'))
  );
}

// ---------- 播放器 ----------

/** 打开播放器弹窗：默认看一条 shell 记录的录像；source 换成别的来源（见 recordingSource）就放别的 */
export function openReplay(row, source = recordingSource(row.id)) {
  const id = row.id;
  const rec = new Recording();
  let alive = true;

  // 取块
  let meta = null;
  let loadedSeq = 0;
  let loading = false;
  let controller = null;

  // 播放
  let term = null;
  let feed = null;
  let playing = false;
  let wantPlay = true; // 第一块到了自动播；按过暂停就不再自动播
  let ended = false;
  let waiting = false;
  let pos = 0; // 当前时间轴上的秒数
  let idx = 0; // 下一个要写进终端的事件
  let speed = 1;
  let skipIdle = true;
  let raf = 0;
  let lastFrame = 0;
  let dragging = false;
  let dragPos = 0;
  let commands = [];
  let tickNodes = [];
  let tickFocus = -1; // 刻度里能用 Tab 聚焦的那一个
  let undim = null;
  let fitRaf = 0;
  // 播放时画面框跟不跟着光标滚
  let following = true;
  let selfScroll = null;
  let followRaf = 0;
  // 画面里真正用到的列数、行数（只增不减）。录像时的窗口可能比回放的画面框大，右边、下边是大片空白：
  // 画面只按用到的范围占位，空白处不出滚动条
  let usedCols = 0;
  let usedRows = 0;
  let usedRaf = 0;
  let usedApplied = '';
  // 录像里出现过的最大行数（开头的和中途改过窗口大小的），扫到第几个事件了；画面框最高按它算
  let rowsSeen = 0;
  let rowsScanned = 0;
  let stageApplied = '';
  let unTheme = null;
  let lastPaint = '';
  // 下面那个提示位正显示着什么：'error' 取块出错，'end' 结尾的「后面没录」
  let statusKind = null;
  let searchTimer = 0;
  let endChecked = false;
  let stopDrag = null;

  // ---------- 界面 ----------
  const screen = h('div', { class: 'replay-screen' });
  const stage = h('div', { class: 'replay-stage', onScroll: () => onStageScroll() });

  const playBtn = iconButton('playOn', t('播放'), () => togglePlay(), { bordered: true, attrs: { class: 'btn-icon btn-icon-bordered replay-play' } });
  const timeEl = h('span', { class: 'replay-time' });
  const waitEl = h('span', { class: 'caret replay-wait', 'aria-hidden': 'true', hidden: true });
  const fillEl = h('span', { class: 'replay-fill' });
  const thumbEl = h('span', { class: 'replay-thumb' });
  const track = h(
    'div',
    {
      class: 'replay-track',
      role: 'slider',
      tabindex: '0',
      'aria-label': t('播放进度'),
      'aria-valuemin': '0',
      onPointerdown: (e) => onTrackDown(e),
      onKeydown: (e) => onTrackKey(e),
    },
    h('span', { class: 'replay-rail' }, fillEl),
    thumbEl,
  );
  // 命令刻度在进度条上面单独一层。键盘：整组只占一个 Tab 位置，左右键在刻度之间挪，回车或空格跳过去
  const ticksEl = h('div', {
    class: 'replay-ticks',
    role: 'group',
    'aria-label': t('命令刻度'),
    onPointerdown: (e) => onTickDown(e),
    onKeydown: (e) => onTickKey(e),
  });
  const timeline = h('div', { class: 'replay-timeline' }, track, ticksEl);

  const speedGroup = h(
    'div',
    { class: 'radio-group replay-speed', role: 'radiogroup', 'aria-label': t('倍速') },
    SPEEDS.map((v) =>
      h(
        'label',
        { class: 'radio-pill' },
        h('input', { type: 'radio', name: `replaySpeed${id}`, value: String(v), checked: v === speed, onChange: () => setSpeed(v) }),
        `${v}×`,
      ),
    ),
  );
  const idleBox = h('input', { type: 'checkbox', checked: skipIdle, onChange: () => setSkipIdle(idleBox.checked) });
  const idleField = h(
    'span',
    { class: 'label-with-tip replay-idle' },
    h('label', { class: 'checkbox-row' }, idleBox, t('跳过空闲')),
    infoTip(t('超过 2 秒的空闲停顿压缩为 2 秒，总时长同步缩短。')),
  );

  const searchInput = h('input', {
    type: 'search',
    class: 'input',
    placeholder: t('搜索输出'),
    'aria-label': source.searchLabel,
    onInput: () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(runSearch, SEARCH_DELAY);
    },
    onKeydown: (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        clearTimeout(searchTimer);
        runSearch();
      } else if (e.key === 'Escape' && searchInput.value) {
        // 先清搜索框，不关弹窗
        e.stopPropagation();
        e.preventDefault();
        searchInput.value = '';
        runSearch();
      }
    },
  });
  // 复制完的提示跟着当时的状态：文字只记了前面一部分、还没取完时说清楚复制了多少
  const copyBtn = copyButton(
    () => rec.text.all(),
    t('复制全部文字'),
    () =>
      rec.text.full ? source.copyTooLong : meta && !allLoaded() ? source.copyPartial : t('已复制全部文字'),
  );
  copyBtn.classList.add('btn-icon-bordered');

  const hitsHead = h('div', { class: 'replay-hits-head', role: 'status' });
  const hitsList = h('div', { class: 'replay-hits' });
  const hitsBox = collapsible(h('div', { class: 'replay-hits-wrap' }, hitsHead, hitsList));
  // 收起时不占间距（和报错位一样）
  hitsBox.classList.add('alert-slot');

  const noteSlot = alertSlot({ tone: 'warning' });
  const statusSlot = alertSlot();
  const progressEl = h('span', { class: 'replay-progress', hidden: true });

  const metaLine = h(
    'div',
    { class: 'replay-meta' },
    h('span', { class: 'mono' }, row.connection || '-'),
    h('span', null, formatTime(row.ts)),
    row.actor ? actorLabel(row.actor) : null,
    progressEl,
  );

  // 终端出来之前控件点不了；打开失败时变淡
  const controls = h(
    'div',
    { class: 'replay-controls' },
    h('div', { class: 'replay-bar' }, playBtn, h('span', { class: 'replay-clock' }, timeEl, waitEl), timeline),
    h(
      'div',
      { class: 'replay-tools' },
      speedGroup,
      idleField,
      h('div', { class: 'replay-find' }, h('div', { class: 'toolbar-search replay-search' }, svgIcon('search', 15), searchInput), copyBtn),
    ),
  );
  controls.inert = true;

  const body = h(
    'div',
    { class: 'replay stack-md' },
    metaLine,
    noteSlot,
    stage,
    controls,
    hitsBox,
    statusSlot,
    h('p', { class: 'field-hint' }, source.hint),
  );

  // 和任务详情同一个尺寸；底部只有「关闭」，靠右
  const closeBtn = h('button', { type: 'button', class: 'btn btn-secondary', onClick: () => modal.close() }, t('关闭'));
  const modal = openModal({
    title: source.title,
    size: 'xl',
    body,
    footer: [closeBtn],
    onClose: () => cleanup(),
  });
  const dialog = modal.el;
  dialog.classList.add('replay-dialog');

  // 空格播放暂停：焦点在输入框、按钮上时不抢（按钮自己会响应空格）
  dialog.addEventListener('keydown', (e) => {
    if (e.key !== ' ' || e.ctrlKey || e.metaKey || e.altKey || ownsSpace(e.target)) return;
    e.preventDefault();
    togglePlay();
  });
  window.addEventListener('resize', scheduleFit);
  // 弹窗默认聚焦第一个输入框，但控件这时还点不了（inert），焦点会留在弹窗外面：先放到弹窗上
  requestAnimationFrame(() => {
    if (alive && !dialog.contains(document.activeElement)) dialog.focus({ preventScroll: true });
  });

  // 还没有数据：过一会儿才显示「加载中」，占住高度，终端出来时平滑撑开
  stage.classList.add('is-empty');
  const loadingTimer = setTimeout(() => {
    if (alive && !term && !stage.firstChild) stage.replaceChildren(renderLoading());
  }, cssMs('--busy-delay', 200));

  // 来源中途换票据、块数变多时告诉播放器
  source.onMeta = (m) => {
    if (alive) applyMeta(m);
  };
  paint();
  start();
  return modal;

  // ---------- 取数据 ----------

  function applyMeta(m) {
    // 换票据时块数可能变多（录像还没结束），按新的接着取
    meta = { ...m, chunks: Math.max(Number(m.chunks) || 0, meta ? meta.chunks : 0) };
  }
  function fetchChunk(seq, signal) {
    return source.chunk(seq, signal);
  }

  /** 第一步：打开（录像这时记审计、拿票据和块数），再接着取块 */
  async function start() {
    try {
      applyMeta(await source.open());
    } catch (err) {
      if (!alive) return;
      showStageError(err);
      return;
    }
    if (!alive) return;
    if (meta.status === 'recording' || meta.status === 'failed') {
      noteSlot.show(meta.status === 'recording' ? t('这段录像没有正常结束，只有已录的部分') : t('录像中途没存上，只有前面的部分'));
      // 提示展开完再按剩下的高度排一次终端
      afterAnimations(noteSlot).then(scheduleFit);
    } else if (meta.note) {
      noteSlot.show(meta.note);
      afterAnimations(noteSlot).then(scheduleFit);
    }
    const bytes = Number(meta.bytes);
    if (Number.isFinite(bytes) && bytes > 0) metaLine.insertBefore(h('span', null, formatBytes(bytes)), progressEl);
    source
      .commands()
      .then((rows) => {
        if (!alive) return;
        commands = rows;
        buildTicks();
        paintTicks();
      })
      .catch(() => {
        // 取不到命令只是少了刻度，不影响播放
      });
    // 网关在没有块时直接 404；万一给了 0 块，就画一个空终端
    if (meta.chunks > 0) await loadChunks();
    else onAllLoaded();
  }

  /** 按顺序取块：最多 FETCH_AHEAD 块同时在取，按序号解析。取完或者出错停下时结束（出错不往外抛） */
  async function loadChunks() {
    if (loading || !meta || loadedSeq >= meta.chunks) return;
    loading = true;
    const ctl = new AbortController();
    controller = ctl;
    const inflight = new Map();
    let next = loadedSeq;
    paintProgress();
    try {
      while (alive && loadedSeq < meta.chunks) {
        while (next < meta.chunks && inflight.size < FETCH_AHEAD) {
          const p = fetchChunk(next, ctl.signal);
          p.catch(() => {});
          inflight.set(next, p);
          next++;
        }
        const text = await inflight.get(loadedSeq);
        inflight.delete(loadedSeq);
        if (!alive) return;
        rec.addChunk(text);
        loadedSeq++;
        onChunk();
      }
    } catch (err) {
      ctl.abort();
      if (!alive || (err && err.name === 'AbortError')) return;
      if (!term) showStageError(err);
      else {
        statusKind = 'error';
        showStatus(loadErrorContent(err), 'error');
      }
    } finally {
      loading = false;
      if (controller === ctl) controller = null;
      if (alive) {
        paintProgress();
        if (loadedSeq >= meta.chunks) onAllLoaded();
        paint();
        schedule();
      }
    }
  }

  /** 下面的提示位：弹窗里内容放不下时，展开完把它滚进视野 */
  function showStatus(content, tone) {
    statusSlot.show(content, tone);
    afterAnimations(statusSlot).then(() => {
      if (alive && statusSlot.isOpen()) statusSlot.scrollIntoView({ block: 'nearest' });
    });
  }

  function loadErrorContent(err) {
    return [
      h('span', null, source.loadFailed(loadedSeq, meta.chunks, err?.message || t('加载失败'))),
      h(
        'button',
        {
          type: 'button',
          class: 'btn btn-secondary btn-xs replay-retry',
          // 报错留着，按钮转忙；取到下一块时收起，又失败时换成新的报错。取完（或又停下）再恢复按钮
          onClick: async (e) => {
            const done = busyAfter(e.currentTarget);
            await loadChunks();
            await done();
          },
        },
        t('重试'),
      ),
    ];
  }

  /** 还没画出终端就出错了：报错和重试放在终端的位置。重试期间报错留着、按钮转忙，有结果再换 */
  function showStageError(err) {
    clearTimeout(loadingTimer);
    const retry = async (e) => {
      const done = e && e.currentTarget instanceof HTMLButtonElement ? busyAfter(e.currentTarget) : null;
      if (!meta) await start();
      else await loadChunks();
      if (done) await done();
    };
    controls.classList.add('is-off');
    animateHeight(stage, () => stage.replaceChildren(renderError(err?.message, retry)));
  }

  function onChunk() {
    if (!term) mountTerm();
    if (statusKind === 'error') {
      statusKind = null;
      statusSlot.hide();
    }
    paintProgress();
    paintTicks();
    scheduleFit();
    if (searchInput.value.trim()) runSearch();
    if (wantPlay && !playing && !ended && term && !dragging) play();
    schedule();
  }

  function onAllLoaded() {
    if (!term) mountTerm();
    if (rec.truncatedAt !== null || meta.status === 'truncated') paint();
    // 录好了的最后该有退出事件，超了上限的该有截断标记；没有说明结尾那块丢了（还在录、没存上的本来就不完整，不查）
    if (!endChecked) {
      endChecked = true;
      const missing =
        (meta.status === 'saved' && rec.exit === null) || (meta.status === 'truncated' && rec.truncatedAt === null);
      if (missing) {
        noteSlot.show(t('录像结尾缺失，后面的内容可能没存上'));
        afterAnimations(noteSlot).then(scheduleFit);
      }
    }
  }

  function paintProgress() {
    const show = Boolean(meta) && loadedSeq < meta.chunks;
    progressEl.hidden = !show;
    if (show) progressEl.textContent = source.progress(loadedSeq, meta.chunks);
  }

  // ---------- 终端 ----------

  function mountTerm() {
    clearTimeout(loadingTimer);
    controls.inert = false;
    controls.classList.remove('is-off');
    // 焦点放到播放按钮上：直接按空格就能暂停（焦点还在弹窗本身或关闭按钮上时才挪，用户已经点进别处就不动）
    const active = document.activeElement;
    if (alive && (!dialog.contains(active) || active === dialog || active === dialog.querySelector('.modal-close') || active === closeBtn)) {
      playBtn.focus({ preventScroll: true });
    }
    term = new Terminal({
      cols: rec.cols,
      rows: rec.rows,
      fontFamily: TERMINAL_FONT,
      fontSize: FONT_BASE,
      theme: terminalTheme(),
      disableStdin: true,
      cursorBlink: false,
      scrollback: SCROLLBACK,
    });
    // 只读：按键一概不交给终端，空格、Esc 照常冒泡到弹窗（Esc 关弹窗），选中文字复制照常能用
    term.attachCustomKeyEventHandler(() => false);
    // 滚轮也不交给终端（它没有回滚历史，会把滚轮吞掉）：交给浏览器滚画面框
    term.attachCustomWheelEventHandler(() => false);
    term.onWriteParsed(scheduleUsed);
    term.onResize(scheduleUsed);
    feed = new Feed(term, rec, scheduleFit);
    term.onCursorMove(scheduleFollow);
    unTheme = onThemeChange((theme) => {
      if (term) term.options.theme = terminalTheme(theme);
    });
    animateHeight(stage, () => {
      stage.classList.remove('is-empty');
      stage.replaceChildren(screen);
      term.open(screen);
      measureUsed();
      fit();
    });
    scheduleFit();
  }

  /**
   * 画面框的宽度和下面的进度条对齐，高度按内容定（sizeStage），弹窗放不下时在框里滚动。
   * 终端按录像的行列和固定字号画，放不下就在框里滚动；尺寸变了（窗口、录像里改了大小、上下的提示展开收起）只需要把光标留在视野里
   */
  function scheduleFit() {
    if (fitRaf || !alive) return;
    fitRaf = requestAnimationFrame(() => {
      fitRaf = 0;
      fit();
    });
  }

  function fit() {
    if (!term || !alive) return;
    sizeStage();
    follow();
  }

  /**
   * 画面框的高度按内容定：录像的文字有几行就留几行（至少 MIN_STAGE_ROWS 行），最多到录像里最大的行数；
   * 画面里实际用到的行（全屏程序的画面没有换行）更多时按用到的算。高度写进 --fit-h，弹窗放不下时 CSS 让它缩、在框里滚动
   */
  function sizeStage() {
    const scr = screen.querySelector('.xterm-screen');
    if (!term || !scr || !term.rows || !scr.offsetHeight) return;
    rowsSeen = Math.max(rowsSeen, rec.rows);
    for (; rowsScanned < rec.K.length; rowsScanned++) {
      if (rec.K[rowsScanned] === 'r') rowsSeen = Math.max(rowsSeen, rec.V[rowsScanned][1]);
    }
    const textRows = rec.text.lines.length + 1;
    const rows = Math.min(rowsSeen, Math.max(MIN_STAGE_ROWS, textRows, usedRows));
    const rowH = scr.offsetHeight / term.rows;
    const st = getComputedStyle(stage);
    // 上下内边距，加上边框和横向滚动条占的高度
    const extra = parseFloat(st.paddingTop) + parseFloat(st.paddingBottom) + (stage.offsetHeight - stage.clientHeight);
    const px = `${Math.ceil(rows * rowH + extra)}px`;
    if (px === stageApplied) return;
    stageApplied = px;
    stage.style.setProperty('--fit-h', px);
  }

  function scheduleUsed() {
    if (usedRaf || !alive) return;
    usedRaf = requestAnimationFrame(() => {
      usedRaf = 0;
      measureUsed();
    });
  }

  /** 有字、有底色或反显的格子算用到了 */
  function cellUsed(cell) {
    const ch = cell.getChars();
    return (ch !== '' && ch !== ' ') || !cell.isBgDefault() || cell.isInverse() !== 0;
  }

  /** 量画面里用到的范围（含光标），比之前大就把画面撑到这么大，多出来的空白裁掉 */
  function measureUsed() {
    if (!term || !alive) return;
    const buf = term.buffer.active;
    const cell = buf.getNullCell();
    let cols = Math.max(usedCols, Math.min(buf.cursorX + 1, term.cols));
    let rows = Math.max(usedRows, buf.cursorY + 1);
    for (let y = 0; y < term.rows; y++) {
      const line = buf.getLine(buf.viewportY + y);
      if (!line) continue;
      // 已经算进去的行只看更靠右的格子；还没算进去的行整行看
      const stop = y < rows ? cols : 0;
      for (let x = term.cols - 1; x >= stop; x--) {
        if (!line.getCell(x, cell) || !cellUsed(cell)) continue;
        cols = Math.max(cols, x + Math.max(cell.getWidth(), 1));
        rows = Math.max(rows, y + 1);
        break;
      }
    }
    const grew = rows > usedRows;
    usedCols = cols;
    usedRows = rows;
    if (grew) sizeStage();
    // 录像里改过窗口大小时，同样的范围要按新的行列重算
    const key = `${cols}x${rows}@${term.cols}x${term.rows}`;
    if (key === usedApplied) return;
    const scr = screen.querySelector('.xterm-screen');
    if (!scr || !scr.offsetWidth || !term.cols || !term.rows) return;
    usedApplied = key;
    // 多留 1px：格子宽度是小数，别把最后一列的字裁掉半个
    const w = Math.min(scr.offsetWidth, Math.ceil((Math.min(cols, term.cols) * scr.offsetWidth) / term.cols) + 1);
    const hgt = Math.min(scr.offsetHeight, Math.ceil((Math.min(rows, term.rows) * scr.offsetHeight) / term.rows) + 1);
    screen.style.width = `${w}px`;
    screen.style.height = `${hgt}px`;
  }

  /** 光标所在的位置（画面框滚动坐标里的像素） */
  function cursorBox() {
    const scr = screen.querySelector('.xterm-screen');
    if (!term || !scr || !term.rows || !term.cols) return null;
    const rowH = scr.offsetHeight / term.rows;
    const colW = scr.offsetWidth / term.cols;
    const buf = term.buffer.active;
    return { top: screen.offsetTop + buf.cursorY * rowH, left: screen.offsetLeft + buf.cursorX * colW, rowH, colW };
  }

  /** 画面框放不下整屏时，让光标留在看得见的地方（用户自己滚走了就不跟） */
  function follow() {
    if (!following || !term) return;
    const c = cursorBox();
    if (!c) return;
    const mY = c.rowH * FOLLOW_MARGIN;
    const mX = c.colW * FOLLOW_MARGIN;
    let top = stage.scrollTop;
    let left = stage.scrollLeft;
    if (c.top - mY < top) top = c.top - mY;
    else if (c.top + c.rowH + mY > top + stage.clientHeight) top = c.top + c.rowH + mY - stage.clientHeight;
    if (c.left - mX < left) left = c.left - mX;
    else if (c.left + c.colW + mX > left + stage.clientWidth) left = c.left + c.colW + mX - stage.clientWidth;
    top = Math.max(0, Math.round(top));
    left = Math.max(0, Math.round(left));
    if (top === stage.scrollTop && left === stage.scrollLeft) return;
    selfScroll = { top, left };
    stage.scrollTo(left, top);
  }

  function scheduleFollow() {
    if (followRaf || !alive) return;
    followRaf = requestAnimationFrame(() => {
      followRaf = 0;
      follow();
    });
  }

  /** 用户自己拖了画面框：光标还在视野里就继续跟，挪出去了就不跟，等下一次播放、跳转再跟 */
  function onStageScroll() {
    if (selfScroll) {
      const mine = Math.abs(stage.scrollTop - selfScroll.top) <= 1 && Math.abs(stage.scrollLeft - selfScroll.left) <= 1;
      selfScroll = null;
      if (mine) return;
    }
    const c = cursorBox();
    if (!c) return;
    following =
      c.top >= stage.scrollTop &&
      c.top + c.rowH <= stage.scrollTop + stage.clientHeight &&
      c.left >= stage.scrollLeft &&
      c.left + c.colW <= stage.scrollLeft + stage.clientWidth;
  }

  // ---------- 时间轴 ----------

  function times() {
    return skipIdle ? rec.D : rec.T;
  }

  function total() {
    return skipIdle ? rec.endD : rec.endT;
  }

  function allLoaded() {
    return Boolean(meta) && loadedSeq >= meta.chunks;
  }

  /** 原始时间（秒）换成当前时间轴上的位置 */
  function rawToPos(r) {
    if (!skipIdle) return r;
    const i = upperBound(rec.T, r) - 1;
    const baseT = i >= 0 ? rec.T[i] : 0;
    const baseD = i >= 0 ? rec.D[i] : 0;
    return baseD + Math.min(r - baseT, IDLE_LIMIT);
  }

  function posToRaw(p) {
    if (!skipIdle) return p;
    const i = upperBound(rec.D, p) - 1;
    const baseT = i >= 0 ? rec.T[i] : 0;
    const baseD = i >= 0 ? rec.D[i] : 0;
    return baseT + (p - baseD);
  }

  function flushTo(p) {
    const n = upperBound(times(), p);
    if (n > idx) {
      feed.events(idx, n);
      idx = n;
    }
  }

  /** 跳到时间轴上的 p：往后跳接着写；往前跳先清屏，再把 p 之前的一次写进去 */
  function seek(p) {
    if (!term) return;
    const target = Math.max(0, Math.min(p, total()));
    const n = upperBound(times(), target);
    if (n < idx) {
      feed.reset(rec.cols, rec.rows);
      idx = 0;
    }
    if (n > idx) feed.events(idx, n);
    idx = n;
    pos = target;
    following = true;
    feed.idle().then(scheduleFollow);
    // 停着的时候跳到了结尾：和播完一样，再按播放从头开始
    ended = !playing && allLoaded() && !loading && target >= total();
    waiting = false;
    // 从结尾往回跳：收起「后面没录」的提示（取块出错的提示留着）
    if (statusKind === 'end' && !ended) {
      statusKind = null;
      statusSlot.hide();
    }
    // 要重放的多：终端处理完之前画面变淡（很快的话不变）
    if (feed.backlog > HOLD_BACKLOG) {
      if (undim) undim();
      const off = dimWhileBusy(stage);
      undim = off;
      feed.idle().then(() => {
        off();
        if (undim === off) undim = null;
      });
    }
    lastFrame = performance.now();
    paint();
    schedule();
  }

  function play() {
    if (!term) return;
    if (ended || (allLoaded() && pos >= total())) seek(0);
    following = true;
    scheduleFollow();
    playing = true;
    wantPlay = true;
    lastFrame = performance.now();
    paint();
    schedule();
  }

  function pause() {
    playing = false;
    wantPlay = false;
    waiting = false;
    paint();
  }

  function togglePlay() {
    if (!term) return;
    if (playing) pause();
    else play();
  }

  function setSpeed(v) {
    speed = v;
    lastFrame = performance.now();
  }

  function setSkipIdle(on) {
    if (on === skipIdle) return;
    const rawPos = posToRaw(pos);
    const rawDrag = posToRaw(dragPos);
    skipIdle = on;
    pos = rawToPos(rawPos);
    dragPos = rawToPos(rawDrag);
    // 换算有误差：屏幕上已经写到的事件要都在新位置之前，落在前面就挪到最后写进去的那个事件上；
    // 新位置之前还有没写的就补上，停着的时候画面也对得上
    if (term) {
      const tl = times();
      if (idx > 0 && upperBound(tl, pos) < idx) pos = tl[idx - 1];
      flushTo(pos);
    }
    paint();
    paintTicks();
    if (searchInput.value.trim()) runSearch();
  }

  function schedule() {
    if (!raf && alive && playing) {
      raf = requestAnimationFrame(frame);
    }
  }

  function frame(now) {
    raf = 0;
    if (!alive || !playing || !term) return;
    const dt = Math.min(Math.max(0, now - lastFrame) / 1000, MAX_FRAME_STEP);
    lastFrame = now;
    // 终端还有不少没处理完：时钟先等等，画面和进度条才对得上
    if (feed.backlog < HOLD_BACKLOG) pos += dt * speed;
    const end = total();
    if (pos >= end) {
      pos = end;
      flushTo(pos);
      if (allLoaded() && !loading) {
        playing = false;
        ended = true;
        waiting = false;
      } else if (!loading) {
        // 取块出错停下了：等重试取到新的块再接着播（wantPlay 还在）
        playing = false;
        waiting = false;
      } else waiting = true;
    } else {
      waiting = false;
      flushTo(pos);
    }
    paint();
    if (playing) raf = requestAnimationFrame(frame);
  }

  // ---------- 进度条 ----------

  function posFromEvent(e) {
    const r = track.getBoundingClientRect();
    const frac = r.width > 0 ? Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)) : 0;
    return frac * total();
  }

  function onTrackDown(e) {
    if (e.button !== 0 || !term || dragging) return;
    e.preventDefault();
    track.focus({ preventScroll: true });
    const resume = playing;
    const pointer = e.pointerId;
    playing = false;
    dragging = true;
    dragPos = posFromEvent(e);
    track.classList.add('is-dragging');
    paint();
    try {
      // 拖出窗口也接着收到移动
      track.setPointerCapture(pointer);
    } catch {
      // 拿不到指针也能拖
    }
    // 松手可能在进度条外面、弹窗外面：监听挂在 window 上（指针捕获丢了也收得到），窗口失焦也算松手
    const move = (ev) => {
      if (ev.pointerId !== pointer) return;
      dragPos = posFromEvent(ev);
      paint();
    };
    const detach = () => {
      window.removeEventListener('pointermove', move);
      window.removeEventListener('pointerup', up);
      window.removeEventListener('pointercancel', up);
      window.removeEventListener('blur', up);
      track.classList.remove('is-dragging');
      dragging = false;
      if (stopDrag === detach) stopDrag = null;
    };
    const up = (ev) => {
      if (ev.type !== 'blur' && ev.pointerId !== pointer) return;
      detach();
      seek(dragPos);
      // 拖到了最后就停在那里，不从头再播
      if (resume && !(allLoaded() && pos >= total())) play();
    };
    stopDrag = detach;
    window.addEventListener('pointermove', move);
    window.addEventListener('pointerup', up);
    window.addEventListener('pointercancel', up);
    window.addEventListener('blur', up);
  }

  function onTrackKey(e) {
    if (!term) return;
    const map = { ArrowLeft: -KEY_STEP, ArrowDown: -KEY_STEP, ArrowRight: KEY_STEP, ArrowUp: KEY_STEP };
    if (e.key in map) seek(pos + map[e.key]);
    else if (e.key === 'Home') seek(0);
    else if (e.key === 'End') seek(total());
    else return;
    e.preventDefault();
  }

  /** 录像开始的时刻（毫秒）：头里的 timestamp 是秒，带小数就直接用；只到整秒时用审计行的时间补上毫秒 */
  function startMs() {
    const ts = rec.header ? Number(rec.header.timestamp) : NaN;
    const rowTs = Number((meta && meta.ts) || row.ts);
    if (!Number.isFinite(ts) || ts <= 0) return rowTs;
    const ms = ts * 1000;
    if (!Number.isInteger(ts)) return ms;
    return rowTs >= ms && rowTs < ms + 1000 ? rowTs : ms;
  }

  /** 每条命令一个刻度，建一次；位置和显不显示在 paintTicks 里改，节点不换，键盘焦点不会丢 */
  function buildTicks() {
    tickNodes = commands.map((_, i) =>
      h('span', { class: 'replay-tick', role: 'button', tabindex: '-1', hidden: true, dataset: { i: String(i) } }),
    );
    ticksEl.replaceChildren(...tickNodes);
  }

  /** 进度条上的命令刻度：悬停或聚焦看命令，点一下（回车、空格）跳到命令前一点。只显示已经取到的那一段里的 */
  function paintTicks() {
    if (!term || !tickNodes.length) return;
    const base = startMs();
    const end = total();
    let first = -1;
    for (let i = 0; i < commands.length; i++) {
      const c = commands[i];
      const node = tickNodes[i];
      const raw = (Number(c.ts) - base) / 1000;
      const show = Number.isFinite(raw) && raw <= rec.endT + IDLE_LIMIT;
      node.hidden = !show;
      if (!show) continue;
      if (first < 0) first = i;
      const at = Math.min(rawToPos(Math.max(0, raw)), end);
      const target = Math.max(0, rawToPos(Math.max(0, raw - SEEK_LEAD)));
      const label =
        c.outcome === 'hidden'
          ? t('不回显输入')
          : c.outcome === 'cmd-keys'
            ? `${c.detail || ''} ${t('（按键还原）')}`
            : String(c.detail || '');
      const tip = `${clockOf(at)}  ${label}`;
      node.style.left = `${end > 0 ? (at / end) * 100 : 0}%`;
      node.dataset.pos = String(target);
      node.dataset.tip = tip;
      node.setAttribute('aria-label', tip);
    }
    setTickFocus(tickFocus >= 0 && !tickNodes[tickFocus].hidden ? tickFocus : first);
  }

  /** 刻度这一组里只有一个能 Tab 到 */
  function setTickFocus(i) {
    if (tickFocus >= 0 && tickFocus !== i && tickNodes[tickFocus]) tickNodes[tickFocus].tabIndex = -1;
    tickFocus = i;
    if (i >= 0) tickNodes[i].tabIndex = 0;
  }

  function tickOf(e) {
    return e.target instanceof Element ? e.target.closest('.replay-tick') : null;
  }

  function onTickDown(e) {
    const tick = tickOf(e);
    if (!tick || e.button !== 0 || !term) return;
    e.preventDefault();
    setTickFocus(Number(tick.dataset.i));
    tick.focus({ preventScroll: true });
    seek(Number(tick.dataset.pos));
  }

  function onTickKey(e) {
    const tick = tickOf(e);
    if (!tick || !term || e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === 'Enter' || e.key === ' ') {
      // 空格在这里是「跳过去」，不是播放暂停
      e.preventDefault();
      e.stopPropagation();
      seek(Number(tick.dataset.pos));
      return;
    }
    const shown = tickNodes.filter((n) => !n.hidden);
    const at = shown.indexOf(tick);
    let next;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = shown[at + 1];
    else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = shown[at - 1];
    else if (e.key === 'Home') next = shown[0];
    else if (e.key === 'End') next = shown[shown.length - 1];
    else return;
    e.preventDefault();
    if (!next) return;
    setTickFocus(Number(next.dataset.i));
    next.focus({ preventScroll: true });
  }

  // ---------- 画状态 ----------

  function paint() {
    const end = total();
    const shown = dragging ? dragPos : pos;
    const frac = end > 0 ? Math.min(1, shown / end) : 0;
    fillEl.style.transform = `scaleX(${frac})`;
    thumbEl.style.left = `${frac * 100}%`;
    const more = meta && !allLoaded() ? '+' : '';
    const label = `${clockOf(shown)} / ${clockOf(end)}${more}`;
    const state = `${label}|${playing}|${ended}|${waiting && playing}`;
    if (state === lastPaint) return;
    lastPaint = state;
    timeEl.textContent = label;
    track.setAttribute('aria-valuemax', String(Math.round(end)));
    track.setAttribute('aria-valuenow', String(Math.round(shown)));
    track.setAttribute('aria-valuetext', label);
    waitEl.hidden = !(waiting && playing);
    const on = playing;
    const icon = on ? 'pause' : ended ? 'refresh' : 'playOn';
    const name = on ? t('暂停') : ended ? t('重新播放') : t('播放');
    if (playBtn.dataset.icon !== icon) {
      playBtn.dataset.icon = icon;
      playBtn.replaceChildren(svgIcon(icon, 16));
    }
    playBtn.setAttribute('aria-label', name);
    playBtn.dataset.tip = t('{name}（空格）', { name });
    // 播到头了：录像被截断时说一声
    if (ended && !statusKind && (rec.truncatedAt !== null || (meta && meta.status === 'truncated'))) {
      statusKind = 'end';
      showStatus(t('超过上限，后面没录'), 'warning');
    }
  }

  // ---------- 搜索 ----------

  function runSearch() {
    const q = searchInput.value.trim();
    if (!q) {
      hitsBox.setOpen(false);
      return;
    }
    const { hits, total: count } = rec.text.search(q, SEARCH_MAX);
    const main = !count
      ? t('没找到')
      : count > hits.length
        ? t('{n} 处，只列出前 {max} 处', { n: count, max: SEARCH_MAX })
        : t('{n} 处', { n: count });
    // 文字只记了前面一部分，或者还没取完：说清楚搜的范围
    const scope = rec.text.full ? source.searchTooLong : meta && !allLoaded() ? source.searchPartial : '';
    hitsHead.replaceChildren(h('span', null, main), scope ? h('span', { class: 'replay-hits-note' }, scope) : '');
    const nodes = hits.map((hit) => {
      const at = rawToPos(hit.time);
      const from = Math.max(0, hit.at - 30);
      const to = Math.min(hit.line.length, hit.at + q.length + 60);
      // 大小写转换改了长度的行位置对不齐，不标高亮，只能点过去看
      const text = hit.mark
        ? [hit.line.slice(from, hit.at), h('mark', null, hit.line.slice(hit.at, hit.at + q.length)), hit.line.slice(hit.at + q.length, to)]
        : [hit.line.slice(from, to)];
      return h(
        'button',
        {
          type: 'button',
          class: 'replay-hit',
          onClick: (e) => {
            for (const el of hitsList.querySelectorAll('.is-active')) el.classList.remove('is-active');
            e.currentTarget.classList.add('is-active');
            seek(at);
          },
        },
        h('span', { class: 'replay-hit-time' }, clockOf(at)),
        h(
          'span',
          { class: 'replay-hit-text' },
          from > 0 ? '…' : '',
          ...text,
          to < hit.line.length ? '…' : '',
        ),
      );
    });
    hitsList.replaceChildren(...nodes);
    hitsList.hidden = !nodes.length;
    hitsBox.setOpen(true);
  }

  // ---------- 关闭 ----------

  /** 关弹窗：停播放、停取块、等退场播完再释放终端 */
  function cleanup() {
    alive = false;
    playing = false;
    clearTimeout(loadingTimer);
    clearTimeout(searchTimer);
    if (raf) cancelAnimationFrame(raf);
    if (fitRaf) cancelAnimationFrame(fitRaf);
    if (followRaf) cancelAnimationFrame(followRaf);
    if (usedRaf) cancelAnimationFrame(usedRaf);
    raf = 0;
    fitRaf = 0;
    followRaf = 0;
    if (controller) controller.abort();
    if (stopDrag) stopDrag();
    window.removeEventListener('resize', scheduleFit);
    if (unTheme) unTheme();
    if (undim) undim();
    if (feed) feed.dispose();
    const old = term;
    term = null;
    if (old) {
      const backdrop = dialog.parentElement;
      afterAnimations(backdrop || dialog).then(() => {
        try {
          old.dispose();
        } catch {
          // 忽略释放异常
        }
      });
    }
  }
}
