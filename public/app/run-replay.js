// 任务回放：把各步的命令、留存的输出和结果按时间拼成一段终端输出，用终端录像的播放器放（replay.js）。
// 命令在这一步开始时出现，输出和结果在做完时整块出现，先 stdout 后 stderr；没留存输出的步骤只有命令和结果。
// 输出和任务详情一样取（exec-output.js 的 runStepOutput，不记审计），这一页里已经取过的直接用

import { formatBytes } from './dom.js';
import { cachedRunStepOutput, runStepOutput } from './exec-output.js';
import { t } from './i18n.js';
import { describeOutcome, listAllKids, stepLabel } from './ledger.js';
import { openReplay } from './replay.js';
import { castChunk, runSchedule, termLine, termOutput } from './run-script.js';

// 画面的列数、行数：命令的输出没有窗口大小，按常见的宽终端算，太长的行折到下一行
const COLS = 120;
const ROWS = 30;

const RESET = '\x1b[0m';
const DIM = '\x1b[2m';
const TONE = { err: '\x1b[31m', warn: '\x1b[33m', ok: DIM, '': DIM };
const PROMPT = '\x1b[1;32m$\x1b[0m ';
const LABEL = '\x1b[36m';
const STDERR = '\x1b[31m';

const paint = (color, text) => (text ? `${color}${text}${RESET}` : '');
const noteLine = (text) => `${paint(DIM, termLine(text))}\r\n`;

/** 任务的全部步骤（id 正序）：列表只带了最近一部分时整份取 */
async function allSteps(row) {
  const embedded = Array.isArray(row.commands) ? row.commands : [];
  const total = Math.max(row.command_count || 0, embedded.length);
  return total > embedded.length ? listAllKids(row.id) : embedded;
}

const hasStored = (c) => c.action === 'exec' && (c.exec_output === 'saved' || c.exec_output === 'truncated');

/** 这一步一开始画的：命令前面带 $ 换行；其他操作写名字和路径，结果接在同一行后面 */
function stepHead(c) {
  if (c.action === 'exec') return `${PROMPT}${termLine(c.detail)}\r\n`;
  const path = c.detail ? ` ${termLine(c.detail)}` : '';
  return `${paint(LABEL, `# ${termLine(stepLabel(c.action))}`)}${path}`;
}

/** 一路输出：末尾补上换行；只存了头尾的，中间写省略了多少 */
function streamText(s, color) {
  if (!s || !s.bytes) return '';
  const lines = (x) => {
    const v = termOutput(x);
    return v && !v.endsWith('\n') ? `${v}\r\n` : v;
  };
  const body = (x) => (color ? paint(color, lines(x)) : lines(x));
  if (!(s.omitted > 0)) return body(s.text);
  return `${body(s.text)}${noteLine(`… ${t('中间省略 {size}', { size: formatBytes(s.omitted) })} …`)}${body(s.tail)}`;
}

/** 命令留存的输出。输出过期、被清理掉（404）只少这一步；断网这类错误往外抛，播放器显示重试 */
async function execOutput(row, c) {
  if (!hasStored(c)) {
    const note = { expired: t('输出已过保留期限，清理掉了'), failed: t('输出没存上') }[c.exec_output];
    return note ? noteLine(note) : '';
  }
  let out = cachedRunStepOutput(row.id, c.id);
  if (!out) {
    try {
      out = await runStepOutput(row.id, c.id);
    } catch (err) {
      if (err?.status !== 404) throw err;
      return noteLine(t('输出取不到：{msg}', { msg: err.message || '' }));
    }
  }
  return streamText(out.stdout, '') + streamText(out.stderr, STDERR);
}

/** 这一步做完时画的：命令是输出加上结果（退出码 0 不写，和终端里一样）；其他操作把结果接在路径后面 */
async function stepTail(row, c) {
  const res = describeOutcome(c);
  const color = TONE[res.tone] ?? DIM;
  const extra = (res.error ? `${paint(color, termLine(res.error))}\r\n` : '') + (res.note ? noteLine(res.note) : '');
  if (c.action !== 'exec') return `  ${paint(color, termLine(res.text))}\r\n${extra}`;
  const quiet = /^exit=0(\s|$)/.test(String(c.outcome || ''));
  const result = quiet ? '' : `${paint(color, termLine(res.text))}\r\n`;
  return (await execOutput(row, c)) + result + extra;
}

/** 进度条上的刻度：命令写命令，其他操作写名字和路径 */
function tickLabel(c) {
  if (c.action === 'exec') return String(c.detail || '');
  return [stepLabel(c.action), c.detail].filter(Boolean).join(' ');
}

/** 跑完了的命令（有退出码、超时、异常断开、后台命令被停掉）；被拒绝、出错没跑起来的本来就没有输出 */
const ran = (c) => /^(exit=|timeout$|abnormal$|stopped$)/.test(String(c.outcome || ''));

/** 回放前的提示：任务还没结束；有跑完的命令没留存输出 */
function noteOf(steps, running) {
  const bare = steps.filter((c) => c.action === 'exec' && !c.exec_output && ran(c)).length;
  const parts = [];
  if (running) parts.push(t('任务还在进行，只有已经做完的步骤。'));
  if (bare) parts.push(t('{n} 步没有留存输出，回放里只有命令和结果。', { n: bare }));
  return parts.join(' ') || null;
}

/** 打开播放器放一个任务（row 是审计列表里 action=run 的那一行）。一步一块，取一块放一块 */
export function openRunReplay(row) {
  const runTs = Number(row.ts);
  let steps = [];
  let plan = [];
  let endAt = null;
  return openReplay(row, {
    onMeta: null,
    title: t('任务回放'),
    hint: t('输出按原样显示、不打码；每步完成时整块出现，先 stdout 后 stderr。'),
    searchLabel: t('在回放的输出里搜索'),
    copyTooLong: t('内容太长，只复制了前面一部分'),
    copyPartial: t('还没取完，只复制了已取的部分'),
    searchTooLong: t('内容太长，只搜了前面一部分'),
    searchPartial: t('还没取完，只搜了已取的部分'),
    progress: (done, total) => t('已取 {done}/{total} 步', { done, total }),
    loadFailed: (done, total, error) => t('取输出失败（已取 {done}/{total} 步）：{error}', { done, total, error }),
    async open() {
      steps = await allSteps(row);
      plan = runSchedule(runTs, steps);
      const running = row.outcome === 'started';
      const last = plan.length ? plan[plan.length - 1].outAt : 0;
      endAt = running ? null : Math.max(last, Number(row.duration_ms) || 0);
      return { chunks: steps.length, status: 'run', ts: runTs, note: noteOf(steps, running) };
    },
    async chunk(seq) {
      const c = steps[seq];
      const at = plan[seq];
      const header = seq ? null : { version: 3, term: { cols: COLS, rows: ROWS }, timestamp: runTs / 1000 };
      const events = [
        [at.cmdAt, stepHead(c)],
        [at.outAt, await stepTail(row, c)],
      ];
      // 最后一步后面写一行结束，时刻是任务结束的时候
      if (seq === steps.length - 1 && endAt !== null) {
        events.push([endAt, `\r\n${noteLine(t('任务结束：{summary}', { summary: describeOutcome(row).text }))}`]);
      }
      return castChunk(events, seq ? plan[seq - 1].outAt : 0, header);
    },
    commands: async () => steps.map((c, i) => ({ ts: runTs + plan[i].cmdAt, detail: tickLabel(c), outcome: '' })),
  });
}
