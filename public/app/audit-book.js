// 审计页的记录：按天分组，一条一行。标题一句话写谁在哪台机器上做了什么，下面一行是命令、路径这类内容。
// 点一行在原地展开详情：完整的命令、终端里敲过的命令、任务的每一步、报错原因和能用的操作。
// 机器详情页的近期记录仍用 ledger.js 的时间线

import { collapsible, copyText, formatDuration, formatTime, h, openModal, richText, svgIcon } from './dom.js';
import { cachedRunStepOutput, openExecOutput, outputCopyButton, renderInlineOutput, runStepOutput } from './exec-output.js';
import { t } from './i18n.js';
import {
  KIDS_SHOWN,
  actionMeta,
  clock,
  dayLabel,
  describeOutcome,
  listAllKids,
  renderKid,
  runOpened,
  runStats,
  runSummary,
  shellReasons,
  stepLabel,
  withMasks,
} from './ledger.js';
import { actorLabel } from './actor.js';
import { animateHeight } from './motion.js';
import { openReplay } from './replay.js';
import { openRunReplay } from './run-replay.js';

/**
 * 画记录要用的上下文：
 *   tokenNames  签发过的令牌名（Set），身份是令牌时前面标「令牌」
 *   machines    现有机器名（Set）；null 表示还不知道，不标「已删除」
 */
export function bookEnv({ tokens = [], connections = null } = {}) {
  return {
    tokenNames: new Set(tokens.filter((x) => x && typeof x.name === 'string').map((x) => x.name)),
    machines: Array.isArray(connections) ? new Set(connections.map((c) => c.name)) : null,
  };
}

const mono = (content) => h('span', { class: 'm' }, content);

const isGone = (name, env) => Boolean(name && env.machines && !env.machines.has(name));

/** 令牌经 MCP 记成「名字/mcp」，经 Access 记成「名字(邮箱)」，按名字认 */
function isTokenActor(actor, env) {
  const base = String(actor || '')
    .replace(/\/mcp$/, '')
    .replace(/\(.*\)$/, '');
  return Boolean(base) && env.tokenNames.has(base);
}

/** 身份：令牌前面灰字标「令牌」；经 Access 的身份缩成名字后面的小标签（via: false 时不带，标题行用） */
function actorNode(actor, env, { nameClass = 'm', via = true } = {}) {
  const label = actorLabel(actor, { nameClass, via });
  if (!isTokenActor(actor, env)) return label;
  return richText(t('令牌 {name}'), { name: label }).map((p) =>
    typeof p === 'string' ? h('span', { class: 'aud-kind' }, p) : p,
  );
}

function machineNode(name, env) {
  return [mono(name), isGone(name, env) ? h('span', { class: 'aud-gone' }, t('（已删除）')) : null];
}

/** 能回放的录像：录好了、还在录、超过上限只录了一部分 */
const canReplay = (row) => row.action === 'shell' && ['saved', 'recording', 'truncated'].includes(row.recording);

/** 带机器的动作。命令、路径不写进标题，放在下面一行 */
function withMachine() {
  return {
    exec: t('{who} 在 {machine} 执行'),
    upload: t('{who} 上传文件到 {machine}'),
    'upload.prepare': t('{who} 上传文件到 {machine}'),
    download: t('{who} 从 {machine} 下载文件'),
    'read-file': t('{who} 读取 {machine} 上的文件'),
    'write-file': t('{who} 写入 {machine} 上的文件'),
    mkdirp: t('{who} 在 {machine} 上建目录'),
    walk: t('{who} 列出 {machine} 上的目录'),
    test: t('{who} 测试连接 {machine}'),
    'trust-host': t('{who} 登记 {machine} 的主机指纹'),
    probe: t('{who} 探测 {machine} 的主机指纹'),
    'conn.create': t('{who} 新增机器 {machine}'),
    'conn.update': t('{who} 修改机器 {machine}'),
    'conn.delete': t('{who} 删除机器 {machine}'),
    'key.install': t('{who} 往 {machine} 安装公钥'),
    'session.close': t('{who} 断开 {machine} 的连接'),
    'exec.output.view': t('{who} 查看 {machine} 的命令输出'),
    'recording.view': t('{who} 查看 {machine} 的终端录像'),
  };
}

/** 不带机器的动作（也用于本该带机器、但记录上没有机器名的，比如保存前登记指纹） */
function alone() {
  return {
    exec: t('{who} 执行命令'),
    test: t('{who} 测试连接'),
    'trust-host': t('{who} 登记主机指纹'),
    probe: t('{who} 探测主机指纹'),
    'session.close': t('{who} 断开连接'),
    'key.create': t('{who} 新增密钥'),
    'key.delete': t('{who} 删除密钥'),
    'token.create': t('{who} 签发令牌'),
    'token.update': t('{who} 修改令牌'),
    'token.revoke': t('{who} 吊销令牌'),
    'token.delete': t('{who} 删除令牌'),
    'oauth.authorize': t('{who} 批准 OAuth 授权'),
    'oauth.deny': t('{who} 拒绝 OAuth 授权'),
    'oauth.connect': t('{who} 经 OAuth 连上网关'),
    'oauth.revoke': t('{who} 吊销 OAuth 授权'),
    'oauth.delete': t('{who} 删除 OAuth 授权'),
    'known-hosts.delete': t('{who} 删除指纹'),
    'host-ca.add': t('{who} 登记主机 CA'),
    'host-ca.delete': t('{who} 删除主机 CA'),
    'settings.update': t('{who} 修改设置'),
    'audit.export': t('{who} 导出审计'),
    'audit.prune': t('{who} 清理审计'),
    'audit.archive.download': t('{who} 下载审计归档'),
    'exec.output.prune': t('{who} 清理输出'),
    'exec.output.purge': t('{who} 删除全部输出'),
    'recording.prune': t('{who} 清理录像'),
    'vpc.update': t('{who} 修改 VPC 网络'),
  };
}

const failedShell = (row) => /^error/.test(String(row.outcome || ''));

/** 标题：谁在哪台机器上做了什么 */
function title(row, env) {
  const [label] = actionMeta()[row.action] || [row.action];
  const slots = {
    who: actorNode(row.actor, env, { via: false }),
    machine: row.connection ? machineNode(row.connection, env) : null,
    action: label,
  };
  if (row.action === 'run' && slots.machine) {
    // 目的是客户端自己写的：浅色，加引号
    const purpose = String(row.detail || '').trim();
    if (!purpose) return richText(t('{who} 在 {machine} 的任务'), slots);
    return richText(t('{who} 在 {machine} 的任务「{purpose}」'), { ...slots, purpose });
  }
  if (row.action === 'shell' && slots.machine) {
    if (row.outcome === 'started') return richText(t('{who} 在 {machine} 打开终端'), slots);
    const ended = row.duration_ms !== null && row.duration_ms !== undefined && !failedShell(row);
    const tpl = ended ? t('{who} 在 {machine} 的终端会话 {dur}', { dur: formatDuration(row.duration_ms) }) : t('{who} 在 {machine} 的终端会话');
    return richText(tpl, slots);
  }
  const machine = withMachine()[row.action];
  if (machine && slots.machine) return richText(machine, slots);
  const only = alone()[row.action];
  if (only && !slots.machine) return richText(only, slots);
  // 认不出的动作：动作名原样放进句子
  if (slots.machine) return richText(t('{who} {action} · {machine}'), slots);
  return richText(t('{who} {action}'), slots);
}

/**
 * 结果：终端会话的时长已经写在标题里，这里只写怎么结束的（断开原因、非零退出码），正常结束写「已结束」。
 * 失败的会话照常写「失败 · 时长」
 */
function result(row) {
  // 任务：步数和失败、被拒绝的步数，按实时统计算（结束后也可能有晚到的步骤）
  // 开任务时就被拒绝的记录不是任务，走下面普通的失败显示
  if (row.action === 'run' && runOpened(row)) return runSummary(runStats(row), row.outcome === 'started');
  const res = describeOutcome(row);
  if (row.action !== 'shell' || row.outcome === 'started' || failedShell(row)) return res;
  const reason = String(row.outcome || '').split(' in=')[0];
  const exit = reason.match(/^exit=(\S+)$/);
  const text = shellReasons()[reason] || (exit && exit[1] !== '0' ? `exit ${exit[1]}` : t('已结束'));
  return { ...res, text };
}

/** 终端会话列表里带的命令（隐藏输入的不算） */
const shellCmds = (row) =>
  (Array.isArray(row.commands) ? row.commands : []).filter((c) => c.outcome !== 'hidden' && c.detail).map((c) => c.detail);

/** 任务的步骤：上传完成那条和准备上传是同一步，不重复列 */
const runSteps = (row) =>
  (Array.isArray(row.commands) ? row.commands : []).filter((c) => c.action !== 'upload' && c.detail).map((c) => c.detail);

/** 标题下面一行：命令、路径这类内容（一行放不下省略）；终端会话是回放入口和敲过的命令；任务是各步的命令和路径 */
function whatLine(row) {
  if (row.action === 'run') {
    const steps = runSteps(row);
    return steps.length ? h('span', { class: 'aud-what' }, withMasks(steps.join(' · '))) : null;
  }
  if (row.action === 'shell') {
    const cmds = shellCmds(row);
    const link = canReplay(row)
      ? h(
          'span',
          {
            class: 'aud-link',
            onClick: (e) => {
              // 在整行的按钮里：点「回放」不展开这一行
              e.stopPropagation();
              e.preventDefault();
              openReplay(row);
            },
          },
          t('回放'),
        )
      : null;
    if (!link && !cmds.length) return null;
    return h(
      'span',
      { class: 'aud-what' },
      link,
      link && cmds.length ? ' · ' : null,
      cmds.length ? withMasks(cmds.join(' · ')) : null,
    );
  }
  return row.detail ? h('span', { class: 'aud-what' }, withMasks(row.detail)) : null;
}

// ---------- 展开后的详情 ----------

function block(name, body, small = null) {
  return h(
    'div',
    { class: 'aud-block' },
    h('h3', { class: 'aud-block-title' }, name, small ? h('small', null, small) : null),
    body,
  );
}

function actionBtn(icon, label, onClick) {
  return h('button', { type: 'button', class: 'btn btn-secondary btn-sm', onClick }, svgIcon(icon, 14), label);
}

/**
 * 子记录列表：先列前几条，点「更多」时整份取来（列表只带了最近一部分时要去取）。
 * render 画一条，shown 是收起时列几条
 */
function kidList(row, { render, shown, listTag = 'div', listClass, boxClass }) {
  const embedded = Array.isArray(row.commands) ? row.commands : [];
  const total = Math.max(row.command_count || 0, embedded.length);
  const list = h(listTag, { class: listClass });
  let all = total > embedded.length ? null : embedded;
  let open = false;
  const more = h('button', { type: 'button', class: 'aud-more' });
  const paint = () => {
    const kids = open ? all : (all || embedded).slice(0, shown);
    list.replaceChildren(...kids.map(render));
    more.hidden = total <= shown;
    more.replaceChildren(svgIcon('chevron', 14), open ? t('收起') : t('更多 {n} 条', { n: total - shown }));
    more.classList.toggle('is-open', open);
    more.setAttribute('aria-expanded', String(open));
  };
  const box = h('div', { class: boxClass }, list, more);
  more.addEventListener('click', async () => {
    if (open) {
      open = false;
      animateHeight(box, paint);
      return;
    }
    if (!all) {
      more.disabled = true;
      more.replaceChildren(t('加载中'));
      try {
        all = await listAllKids(row.id);
      } catch (err) {
        more.replaceChildren(err?.message || t('加载失败'));
        return;
      } finally {
        more.disabled = false;
      }
    }
    open = true;
    animateHeight(box, paint);
  });
  paint();
  return { box, total };
}

/** 终端会话的命令 */
function detailKids(row) {
  const { box, total } = kidList(row, { render: renderKid, shown: KIDS_SHOWN, listClass: 'aud-kids', boxClass: 'aud-code aud-cmds' });
  return total ? block(t('命令'), box, t('共 {n} 条', { n: total })) : null;
}

/**
 * 任务里各步留存的输出：打开详情弹窗时才去取（不记审计），先占个位。
 * 取到的按任务缓存在这一页，再打开时直接画，不再取
 */
function runOutputs(row) {
  const waiting = [];
  let active = false;
  // 输出画在命令下面，「复制输出」浮在代码块右上角
  const draw = (slot, out) => {
    slot.out.replaceChildren(...renderInlineOutput(out));
    const copy = outputCopyButton(out);
    slot.tools.replaceChildren(...(copy ? [copy] : []));
  };
  const fill = (slot) => {
    runStepOutput(row.id, slot.c.id).then(
      (out) => animateHeight(slot.box, () => draw(slot, out)),
      (err) =>
        animateHeight(slot.box, () =>
          slot.out.replaceChildren(h('div', { class: 'aud-term-note' }, t('输出取不到：{msg}', { msg: err?.message || t('加载失败') }))),
        ),
    );
  };
  return {
    /** box 是这一步的代码块，out 是命令下面放输出的位置，tools 放「复制输出」 */
    attach(c, { box, out, tools }) {
      const slot = { c, box, out, tools };
      const done = cachedRunStepOutput(row.id, c.id);
      if (done) draw(slot, done);
      else {
        out.append(h('div', { class: 'aud-term-wait' }, t('正在取输出')));
        if (active) fill(slot);
        else waiting.push(slot);
      }
    },
    start() {
      if (active) return;
      active = true;
      for (const slot of waiting.splice(0)) fill(slot);
    },
  };
}

const hasStored = (c) => c.action === 'exec' && (c.exec_output === 'saved' || c.exec_output === 'truncated');

/**
 * 一步的代码块：命令前面带 $，下面接着输出；文件操作写路径。不换行，太宽横向滚动，太高纵向滚动
 */
function stepTerm(c, masked, outputs) {
  const exec = c.action === 'exec';
  const out = h('div', { class: 'aud-term-out' });
  const inner = h(
    'div',
    { class: 'aud-term-inner' },
    h('div', { class: 'aud-term-cmd' }, exec ? h('span', { class: 'aud-term-ps', 'aria-hidden': 'true' }, '$ ') : null, masked()),
    out,
  );
  // 「复制输出」浮在右上角，不跟着内容滚动；悬停或聚焦这一步时出现，触屏上一直显示
  const tools = h('span', { class: 'aud-term-tools' });
  const box = h('div', { class: 'aud-term' }, h('div', { class: 'aud-term-scroll' }, inner), tools);
  if (hasStored(c)) outputs.attach(c, { box, out, tools });
  else if (exec) {
    const note = { empty: t('没有输出'), expired: t('输出已过保留期限，清理掉了'), failed: t('输出没存上') }[c.exec_output];
    if (note) out.append(h('div', { class: 'aud-term-note' }, note));
  }
  return box;
}

/** 任务里的一步：上面一行是时间、动作和结果，下面是命令和输出的代码块，再下面是被拒绝、出错的原因 */
function renderStep(c, outputs) {
  const res = describeOutcome(c);
  const tone = res.tone ? `is-${res.tone}` : '';
  const masked = () => withMasks(String(c.detail || ''));
  const label = stepLabel(c.action);
  return h(
    'li',
    { class: 'aud-step' },
    h('span', { class: ['aud-mark', tone], 'aria-hidden': 'true' }),
    h(
      'div',
      { class: 'aud-step-head' },
      h('span', { class: 'aud-step-time' }, clock(c.ts)),
      label ? h('span', { class: 'aud-step-kind' }, label) : null,
      h('span', { class: ['aud-step-res', tone] }, res.text),
    ),
    h(
      'div',
      { class: 'aud-step-body' },
      c.detail ? stepTerm(c, masked, outputs) : null,
      res.error ? h('div', { class: ['aud-step-err', tone] }, res.error) : null,
      res.note ? h('div', { class: 'aud-step-note' }, res.note) : null,
    ),
  );
}

/** 任务收起时列几步 */
const STEPS_SHOWN = 10;

function detailSteps(row, hooks) {
  const outputs = runOutputs(row);
  hooks.onOpen = () => outputs.start();
  const { box, total } = kidList(row, {
    render: (c) => renderStep(c, outputs),
    shown: STEPS_SHOWN,
    listTag: 'ol',
    listClass: 'aud-steps',
    boxClass: 'aud-steps-box',
  });
  if (!total) return block(t('步骤'), h('p', { class: 'aud-block-text' }, t('还没有步骤')));
  const stored = (Array.isArray(row.commands) ? row.commands : []).some(hasStored);
  return block(t('步骤'), [
    box,
    stored ? h('p', { class: 'aud-step-hint' }, t('输出按原样显示，没有打码。')) : null,
  ], t('{n} 步', { n: runStats(row).steps }));
}

/** 自动结束的任务说明原因（时限见网关的 run.ts） */
function runNote(row) {
  const m = String(row.outcome || '').match(/ (idle|expired)$/);
  if (!m) return null;
  return m[1] === 'idle' ? t('空闲超过 {n} 分钟，自动结束', { n: 15 }) : t('超过 {n} 小时，自动结束', { n: 4 });
}

/** exec 留存的输出：只说状态，内容点「查看输出」才取 */
function outputNote(row) {
  const mark = row.exec_output;
  if (row.action !== 'exec' || !mark) return null;
  return (
    {
      saved: t('留存了这次的输出。'),
      truncated: t('只存了开头和结尾。'),
      empty: t('没有输出'),
      expired: t('输出已过保留期限，清理掉了'),
      failed: t('输出没存上'),
    }[mark] || null
  );
}

function recordingNote(row) {
  if (row.action !== 'shell') return null;
  return (
    {
      truncated: t('超过上限，后面没录'),
      recording: t('还在录'),
      failed: t('录像没存上'),
      expired: t('录像已过期'),
    }[row.recording] || null
  );
}

/** 展开的那一块：时间、身份、机器的全称，完整的内容和报错，能做的操作 */
/** modal：画进弹窗时操作按钮不放在内容里，交给 hooks.actions 放进弹窗底部 */
function renderDetail(row, env, hooks = {}, { modal = false } = {}) {
  const res = result(row);
  const shell = row.action === 'shell';
  const run = row.action === 'run';
  const masked = () => withMasks(String(row.detail || ''));
  const machine = row.connection
    ? isGone(row.connection, env)
      ? [row.connection, h('span', { class: 'aud-gone' }, t('（已删除）'))]
      : h('a', { href: `#/machines/${encodeURIComponent(row.connection)}` }, row.connection)
    : null;
  const who = actorNode(row.actor, env, { nameClass: '' });
  const meta = [
    [t('时间'), formatTime(row.ts)],
    (shell || run) && row.outcome !== 'started' ? [t('时长'), formatDuration(row.duration_ms)] : null,
    [t('身份'), who],
    [t('目标机器'), machine],
    run && !modal ? [t('自述目的'), row.detail] : null,
  ].filter((x) => x && x[1] !== null && x[1] !== undefined && x[1] !== '');

  const blocks = [];
  const actions = [];
  if (row.action === 'exec') {
    if (row.detail) blocks.push(block(t('命令'), h('pre', { class: 'aud-code' }, masked())));
    const note = outputNote(row);
    if (note) blocks.push(block(t('输出'), h('p', { class: 'aud-block-text' }, note)));
    if (row.exec_output === 'saved' || row.exec_output === 'truncated') {
      actions.push(actionBtn('eye', t('查看输出'), () => openExecOutput(row, masked)));
    }
    if (row.detail) actions.push(actionBtn('copy', t('复制命令'), () => copyText(String(row.detail))));
  } else if (run) {
    blocks.push(detailSteps(row, hooks));
    if (runStats(row).steps || row.command_count) actions.push(actionBtn('play', t('回放'), () => openRunReplay(row)));
  } else if (!shell && row.detail) {
    blocks.push(block(t('详情'), h('pre', { class: 'aud-code' }, masked())));
  }
  if (shell) {
    const kids = detailKids(row);
    if (kids) blocks.push(kids);
    if (canReplay(row)) actions.push(actionBtn('play', t('回放录像'), () => openReplay(row)));
  }
  if (res.note) blocks.push(block(t('备注'), h('pre', { class: 'aud-code' }, res.note)));
  if (res.error) {
    blocks.push(block(t('错误'), h('pre', { class: 'aud-code is-err' }, res.error)));
    actions.push(actionBtn('copy', t('复制错误'), () => copyText(res.error)));
  }
  const recNote = recordingNote(row) || (run ? runNote(row) : null);
  if (modal) hooks.actions = actions;

  return h(
    'div',
    { class: ['aud-body', modal ? 'is-modal' : ''] },
    h(
      'dl',
      { class: 'aud-meta' },
      meta.map(([k, v]) => h('div', null, h('dt', null, k), h('dd', null, v))),
    ),
    blocks,
    !modal && actions.length ? h('div', { class: 'aud-actions' }, actions) : null,
    recNote ? h('p', { class: 'aud-note' }, recNote) : null,
  );
}

// ---------- 一行 ----------

/**
 * 任务的步骤多、代码块宽，点一行在弹窗里看详情，不在原地展开。
 * 弹窗开着时这一行标成打开的样子；关掉后焦点回到这一行
 */
function openRunDetail(row, env, li) {
  const hooks = {};
  const body = renderDetail(row, env, hooks, { modal: true });
  const actions = (hooks.actions || []).map((btn) => {
    btn.classList.remove('btn-sm');
    return btn;
  });
  if (actions[0]) actions[0].classList.add('aud-modal-lead');
  li.classList.add('is-open');
  const modal = openModal({
    title: row.detail || t('任务'),
    size: 'xl',
    body,
    footer: [...actions, h('button', { type: 'button', class: 'btn btn-secondary', onClick: () => modal.close() }, t('关闭'))],
    onClose: () => li.classList.remove('is-open'),
  });
  hooks.onOpen?.();
  return modal;
}

/** opts.open：展开着的记录 id（Set），点一行时在这里加减，刷新后照样展开。任务是弹窗，只在第一次画出来时打开一次 */
function renderRow(row, env, opts) {
  const res = result(row);
  const tone = res.tone ? `is-${res.tone}` : '';
  const pop = row.action === 'run';
  const open = !pop && opts.open.has(row.id);
  const bodyId = `aud-body-${row.id}`;
  // 详情展开时才做的事（任务去取各步的输出）
  const hooks = {};
  const body = pop ? null : collapsible(renderDetail(row, env, hooks), { open });
  if (body) body.id = bodyId;
  if (open) hooks.onOpen?.();
  const head = h(
    'button',
    {
      type: 'button',
      class: 'aud-head',
      ...(pop ? { 'aria-haspopup': 'dialog' } : { 'aria-expanded': String(open), 'aria-controls': bodyId }),
      onClick: () => {
        if (pop) {
          openRunDetail(row, env, li);
          return;
        }
        const next = !body.isOpen();
        if (next) {
          opts.open.add(row.id);
          hooks.onOpen?.();
        } else opts.open.delete(row.id);
        li.classList.toggle('is-open', next);
        head.setAttribute('aria-expanded', String(next));
        body.setOpen(next);
      },
    },
    h('span', { class: 'aud-time' }, clock(row.ts)),
    h('span', { class: ['aud-mark', tone], 'aria-hidden': 'true' }),
    h('span', { class: 'aud-text' }, title(row, env)),
    h('span', { class: ['aud-res', tone] }, res.text),
    pop ? null : h('span', { class: 'aud-chev', 'aria-hidden': 'true' }, svgIcon('chevron', 14)),
    whatLine(row),
  );
  // data-row-key：loadInto 刷新时靠它认出新增、变了的记录，让底色亮一下
  const li = h('li', { class: ['aud-row', open ? 'is-open' : '', pop ? 'is-pop' : ''], dataset: { rowKey: row.id } }, head, body);
  // 从总览「最近失败」跳过来、地址栏带着这个任务：画完这一帧再打开，只开一次。
  // 页面第一次画出来时列表可能还没挂到文档上，到时候按 id 找页面上的那一行
  if (pop && opts.open.has(row.id)) {
    opts.open.delete(row.id);
    requestAnimationFrame(() => {
      const shown = document.querySelector(`.aud-row[data-row-key="${row.id}"]`) || li;
      // 先把焦点放到这一行上，关掉弹窗时回到这里
      shown.querySelector('.aud-head')?.focus({ preventScroll: true });
      openRunDetail(row, env, shown);
    });
  }
  return li;
}

/** 方向键在各行之间移动焦点（Home / End 到头尾），回车、空格展开收起 */
function onKeys(e) {
  const head = e.target instanceof Element ? e.target.closest('.aud-head') : null;
  if (!head) return;
  const heads = [...e.currentTarget.querySelectorAll('.aud-head')];
  const i = heads.indexOf(head);
  const next = {
    ArrowDown: heads[i + 1],
    ArrowUp: heads[i - 1],
    Home: heads[0],
    End: heads[heads.length - 1],
  }[e.key];
  if (!next) return;
  e.preventDefault();
  next.focus({ preventScroll: true });
  next.scrollIntoView({ block: 'nearest' });
}

/** 整页记录，按天分组 */
export function renderBookRows(rows, env, opts) {
  const box = h('div', { class: 'aud-days', onKeyDown: onKeys });
  let group = null;
  let lastDay = '';
  for (const r of rows) {
    const day = dayLabel(r.ts);
    if (day !== lastDay) {
      group = h('ol', { class: 'aud-rows', 'aria-label': day });
      box.append(h('div', { class: 'aud-day', 'aria-hidden': 'true' }, day), group);
      lastDay = day;
    }
    group.appendChild(renderRow(r, env, opts));
  }
  return box;
}
