// 留存的命令输出：审计记录下面的入口，和查看输出的弹窗。
// 输出是设置页开了「命令输出留存」以后存下的，只有管理身份能看，每看一次网关记一条审计

import { actorLabel } from './actor.js';
import { ansiSegments, stripAnsi } from './ansi.js';
import { getExecOutput, getRunStepOutput } from './api.js';
import { copyButton, formatBytes, formatTime, h, loadInto, openModal, svgIcon } from './dom.js';
import { t } from './i18n.js';

/**
 * 审计记录下面的一行。有输出时是「查看输出」，没存上、过期、命令本来就没输出时说明一句；
 * 没开留存时的记录（exec_output 为空）什么都不显示。command() 返回画好的命令（带打码标记），弹窗里要再画一份
 */
export function renderOutputLine(row, command) {
  const mark = row.exec_output;
  if (row.action !== 'exec' || !mark) return null;
  if (mark === 'saved' || mark === 'truncated') {
    return h(
      'div',
      { class: 'entry-out' },
      h(
        'button',
        { type: 'button', class: 'entry-out-btn', onClick: () => openExecOutput(row, command) },
        svgIcon('eye', 13),
        t('查看输出'),
      ),
      mark === 'truncated' ? h('span', null, t('只存了开头和结尾')) : null,
    );
  }
  const note =
    mark === 'empty'
      ? t('没有输出')
      : mark === 'expired'
        ? t('输出已过保留期限，清理掉了')
        : mark === 'failed'
          ? t('输出没存上')
          : null;
  return note ? h('div', { class: 'entry-out' }, note) : null;
}

// 终端的 16 色按名字对到 app.css 里的颜色：黑和白用浅一档的字色，亮白用正文色
const ANSI_NAMES = ['k', 'r', 'g', 'y', 'b', 'm', 'c', 'w'];

/**
 * 输出里的文字：颜色、粗体这些按终端的样子画出来，别的转义序列去掉（ansi.js）。
 * 只用固定的类名，文字一律当文本放，不解析成网页
 */
function ansiNodes(text) {
  return ansiSegments(text).map((seg) => {
    const plain = seg.fg === null && !seg.bold && !seg.dim && !seg.italic && !seg.underline;
    if (plain) return seg.text;
    const color = seg.fg === null ? '' : seg.fg === 15 ? 'ansi-W' : `ansi-${ANSI_NAMES[seg.fg % 8]}`;
    const cls = [color, seg.bold ? 'ansi-bold' : '', seg.dim ? 'ansi-dim' : '', seg.italic ? 'ansi-italic' : '', seg.underline ? 'ansi-under' : ''];
    return h('span', { class: cls }, seg.text);
  });
}

/** 一路输出。超过保存上限时分成开头和结尾两块，中间标出省略了多少 */
function streamBlock(name, s, { stderr = false, copyLabel }) {
  const gap = s.omitted > 0 ? t('中间省略 {size}', { size: formatBytes(s.omitted) }) : '';
  const all = stripAnsi(gap ? `${s.text}\n… ${gap} …\n${s.tail}` : s.text);
  const preClass = stderr ? 'exec-pre exec-pre-stderr' : 'exec-pre';
  let body;
  if (!s.bytes) body = h('div', { class: 'exec-pre text-subtle' }, t('（空）'));
  else if (gap) {
    body = [
      h('pre', { class: preClass }, ansiNodes(s.text)),
      h('div', { class: 'exec-out-gap' }, gap),
      h('pre', { class: preClass }, ansiNodes(s.tail)),
    ];
  } else body = h('pre', { class: preClass }, ansiNodes(s.text));
  return h(
    'div',
    { class: ['exec-stream', stderr ? 'exec-stream-stderr' : ''] },
    h(
      'div',
      { class: 'exec-stream-head' },
      h('span', null, s.bytes ? `${name} · ${formatBytes(s.bytes)}` : name),
      s.bytes ? copyButton(all, copyLabel) : null,
    ),
    body,
  );
}

function renderOutput(out) {
  const bar = [
    out.exitCode === 0
      ? h('span', { class: 'badge badge-success mono' }, t('退出码 {code}', { code: 0 }))
      : out.exitCode !== null && out.exitCode !== undefined
        ? h('span', { class: 'badge badge-danger mono' }, t('退出码 {code}', { code: out.exitCode }))
        : h('span', { class: 'badge badge-warning' }, t('无退出码')),
  ];
  if (out.signal) bar.push(h('span', { class: 'badge badge-danger mono' }, t('信号 {signal}', { signal: out.signal })));
  if (out.timedOut) bar.push(h('span', { class: 'badge badge-warning' }, t('已超时')));
  if (out.abnormal) bar.push(h('span', { class: 'badge badge-warning' }, t('异常关闭')));
  if (out.captureTruncated) bar.push(h('span', { class: 'badge badge-warning' }, t('输出已截断（超 2 MiB）')));
  return h(
    'div',
    { class: 'exec-result exec-out' },
    h('div', { class: 'exec-result-bar' }, bar),
    out.truncated
      ? h('div', { class: 'alert alert-warning' }, t('输出超过了单次保存的上限，只存了每一路的开头和结尾，中间的没有存。'))
      : null,
    streamBlock('STDOUT', out.stdout, { copyLabel: t('复制 stdout') }),
    streamBlock('STDERR', out.stderr, { stderr: true, copyLabel: t('复制 stderr') }),
  );
}

/** 打开弹窗看一条 exec 记录留存的输出 */
export function openExecOutput(row, command) {
  let open = true;
  const content = h('div', null);
  const closeBtn = h('button', { type: 'button', class: 'btn btn-secondary', onClick: () => modal.close() }, t('关闭'));
  const modal = openModal({
    title: t('命令输出'),
    size: 'lg',
    body: h(
      'div',
      { class: 'stack-md' },
      h(
        'dl',
        { class: 'kv-grid' },
        h('dt', null, t('时间')),
        h('dd', null, formatTime(row.ts)),
        h('dt', null, t('机器')),
        h('dd', { class: 'mono' }, row.connection || '-'),
        h('dt', null, t('身份')),
        h('dd', null, actorLabel(row.actor)),
        h('dt', null, t('命令')),
        h('dd', { class: 'mono exec-out-cmd' }, typeof command === 'function' ? command() : row.detail || ''),
      ),
      content,
      h('p', { class: 'field-hint' }, t('输出按原样保存、不打码，可能包含密码或密钥。每次查看均记入审计。')),
    ),
    footer: [closeBtn],
    onClose: () => {
      open = false;
    },
  });
  // 输出很快回来时不闪「加载中」；内容出来时弹窗高度平滑撑开
  loadInto(content, {
    load: () => getExecOutput(row.id),
    render: renderOutput,
    isCurrent: () => open,
    error: (err) => h('div', { class: 'alert alert-error' }, err?.message || t('加载失败')),
    reserve: true,
  })();
  return modal;
}

// ---------- 任务里各步的输出 ----------
// 打开任务时直接取各步的输出，不记审计（单独执行的命令点「查看输出」才取，每看一次记一条）。
// 取到的按任务缓存在这一页里：列表刷新、再打开同一个任务时直接画，不再去取

/** 最多缓存几个任务 */
const RUN_CACHE_MAX = 20;
/** 同时取几步 */
const PARALLEL = 3;

const runCache = new Map();
const queue = [];
let busy = 0;

function runEntry(run) {
  let e = runCache.get(run);
  if (e) {
    // 用到的放到最后，满了从最久没用的删起
    runCache.delete(run);
  } else {
    e = { outs: new Map(), done: new Map() };
  }
  runCache.set(run, e);
  while (runCache.size > RUN_CACHE_MAX) runCache.delete(runCache.keys().next().value);
  return e;
}

function pump() {
  while (busy < PARALLEL && queue.length) {
    const job = queue.shift();
    busy++;
    job().finally(() => {
      busy--;
      pump();
    });
  }
}

function queued(fn) {
  return new Promise((resolve, reject) => {
    queue.push(() => fn().then(resolve, reject));
    pump();
  });
}

/** 任务里一步的输出（内容同 getExecOutput）。取失败的下次重新取 */
export function runStepOutput(run, id) {
  const e = runEntry(run);
  let p = e.outs.get(id);
  if (!p) {
    p = queued(() => getRunStepOutput({ run, id }));
    p.then(
      (out) => e.done.set(id, out),
      () => e.outs.delete(id),
    );
    e.outs.set(id, p);
  }
  return p;
}

/** 已经取到的输出，列表刷新后直接画，不闪也不再取；没取到返回 null */
export function cachedRunStepOutput(run, id) {
  return runCache.get(run)?.done.get(id) ?? null;
}

/** 末尾的换行不画，免得多一行空白（换行后面还跟着复位颜色的序列时也算末尾） */
function stripTrailingNewline(text) {
  return String(text).replace(/\n((?:\x1b\[[0-9;:]*m)*)$/, '$1');
}

/** 一路输出的几行：只存了头尾的中间标出省略了多少 */
function streamNodes(s, stderr) {
  if (!s || !s.bytes) return [];
  const text = (x) => h('div', { class: ['aud-term-text', stderr ? 'is-stderr' : ''] }, ansiNodes(stripTrailingNewline(x)));
  return [
    stderr ? h('div', { class: 'aud-term-tag' }, 'stderr') : null,
    text(s.text),
    s.omitted > 0 ? h('div', { class: 'aud-term-note' }, t('中间省略 {size}', { size: formatBytes(s.omitted) })) : null,
    s.omitted > 0 ? text(s.tail) : null,
  ].filter(Boolean);
}

/** 详情里直接画在命令下面的输出：stdout，再是标了 stderr 的一段；两路都空时说「没有输出」 */
export function renderInlineOutput(out) {
  const nodes = [...streamNodes(out.stdout, false), ...streamNodes(out.stderr, true)];
  return nodes.length ? nodes : [h('div', { class: 'aud-term-note' }, t('没有输出'))];
}

/** 一路输出的全文（只存了头尾的，中间写省略了多少；去掉转义序列），复制用 */
function streamText(s) {
  if (!s || !s.bytes) return '';
  return stripAnsi(s.omitted > 0 ? `${s.text}\n… ${t('中间省略 {size}', { size: formatBytes(s.omitted) })} …\n${s.tail}` : s.text);
}

/** 「复制输出」按钮；没有输出时返回 null */
export function outputCopyButton(out) {
  const all = [streamText(out.stdout), streamText(out.stderr)].filter(Boolean).join('\n');
  return all ? copyButton(all, t('复制输出')) : null;
}
