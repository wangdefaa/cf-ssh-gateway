// 留存的命令输出：审计记录下面的入口，和查看输出的弹窗。
// 输出是设置页开了「命令输出留存」以后存下的，只有管理身份能看，每看一次网关记一条审计

import { getExecOutput } from './api.js';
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

/** 一路输出。超过保存上限时分成开头和结尾两块，中间标出省略了多少 */
function streamBlock(name, s, { stderr = false, copyLabel }) {
  const gap = s.omitted > 0 ? t('中间省略 {size}', { size: formatBytes(s.omitted) }) : '';
  const all = gap ? `${s.text}\n… ${gap} …\n${s.tail}` : s.text;
  const preClass = stderr ? 'exec-pre exec-pre-stderr' : 'exec-pre';
  let body;
  if (!s.bytes) body = h('div', { class: 'exec-pre text-subtle' }, t('（空）'));
  else if (gap) body = [h('pre', { class: preClass }, s.text), h('div', { class: 'exec-out-gap' }, gap), h('pre', { class: preClass }, s.tail)];
  else body = h('pre', { class: preClass }, s.text);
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
        h('dd', null, row.actor || '-'),
        h('dt', null, t('命令')),
        h('dd', { class: 'mono exec-out-cmd' }, typeof command === 'function' ? command() : row.detail || ''),
      ),
      content,
      h('p', { class: 'field-hint' }, t('输出按原样保存，没有打码，里面可能有密码、密钥之类的内容。每次查看都记进审计。')),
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
