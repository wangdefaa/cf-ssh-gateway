// 机器详情页：连接信息、主机公钥、命令面板（含内存历史）与最近操作

import {
  closeSession,
  deleteConnection,
  execCommand,
  listAudit,
  listConnections,
  listHostCas,
  listKnownHosts,
  probeHost,
  testConnection,
} from '../api.js';
import {
  alertSlot,
  busyAfter,
  clear,
  collapsible,
  confirmModal,
  copyButton,
  dimWhileBusy,
  formatDuration,
  formatTime,
  h,
  iconButton,
  loadInto,
  renderEmpty,
  richText,
  svgIcon,
  swapContent,
  toast,
} from '../dom.js';
import { hostCaFor, kexInfo, openHostKeyModal, renderProbePanel } from '../hostkey.js';
import { t } from '../i18n.js';
import { renderLedger } from '../ledger.js';
import { osIcon } from '../os-icons.js';

// 本页命令面板的内存历史：按机器名保存最近 20 条，退出登录时清空
const execHistoryByMachine = new Map();

export function clearExecHistory() {
  execHistoryByMachine.clear();
}

function getHistory(name) {
  if (!execHistoryByMachine.has(name)) execHistoryByMachine.set(name, []);
  return execHistoryByMachine.get(name);
}

function pushHistory(name, entry) {
  const list = getHistory(name);
  list.unshift(entry);
  if (list.length > 20) list.length = 20;
}

function ptyLabel(v) {
  if (v === true) return t('开（强制分配）');
  if (v === false) return t('关（强制不分配）');
  return t('默认（不分配）');
}

export function renderMachineDetail(container, ctx) {
  clear(container);
  const name = ctx.params.name;
  const justCreated = ctx.consumeJustCreated(name);

  let activeTimer = null;
  let cleanedUp = false;

  const root = h('div', { class: 'stack-lg' });
  container.appendChild(root);

  function stopExecTimer() {
    if (activeTimer) {
      clearInterval(activeTimer);
      activeTimer = null;
    }
  }

  const stillHere = () => ctx.isCurrent() && !cleanedUp;

  // 机器信息很快回来时不闪「加载中」。最近操作在页面画出来以后单独加载（见 renderDetail 里的 refreshAudit）
  const loadAll = loadInto(root, {
    load: () => Promise.all([listConnections(), listKnownHosts(), listHostCas().catch(() => [])]),
    render: ([conns, knownHosts, hostCas]) => {
      const conn = (Array.isArray(conns) ? conns : []).find((c) => c.name === name);
      if (!conn) {
        return h(
          'div',
          { class: 'card' },
          renderEmpty(
            t('找不到机器「{name}」', { name }),
            null,
            h('a', { href: '#/machines', class: 'btn btn-secondary' }, t('返回')),
            'server',
          ),
        );
      }
      const matchedHosts = (Array.isArray(knownHosts) ? knownHosts : []).filter(
        (kh) => kh.host === conn.host && kh.port === conn.port,
      );
      renderDetail(conn, matchedHosts, hostCaFor(conn.host, hostCas));
    },
    isCurrent: stillHere,
    card: true,
  });

  /** hostCa：负责这个主机名的主机 CA（没登记指纹时，主机出示它签的证书也能连） */
  function renderDetail(conn, initialKnownHosts, hostCa) {
    clear(root);

    let knownHosts = initialKnownHosts;
    const editHref = `#/machines/${encodeURIComponent(conn.name)}/edit`;

    // 测试连接的结果：展开出来，不会一下把下面的内容顶下去
    const testResult = alertSlot();

    // 主机公钥列表与内联探测容器（探测结果展开出来，重新探测时换内容）
    const hostKeyListWrap = h('div', { class: 'stack-sm' });
    const inlineProbeWrap = h('div', null);
    const inlineProbeBox = collapsible(inlineProbeWrap);
    inlineProbeBox.classList.add('alert-slot');

    // 最近审计容器
    const auditBodyWrap = h('div', { class: 'card-body-flush' });

    async function refreshKnownHosts() {
      try {
        const list = await listKnownHosts();
        if (!ctx.isCurrent() || cleanedUp) return;
        knownHosts = (Array.isArray(list) ? list : []).filter(
          (kh) => kh.host === conn.host && kh.port === conn.port,
        );
        renderKnownHostRecords();
      } catch {
        // 保持已有显示
      }
    }

    // 最近操作：执行命令、测试连接之后刷新。旧记录留着，新增的那条底色亮一下；刷新失败保持已有显示
    const refreshAudit = loadInto(auditBodyWrap, {
      load: () => listAudit({ limit: 20, connection: conn.name }),
      render: (list) => {
        const audits = Array.isArray(list) ? list : [];
        return audits.length ? renderLedger(audits, { showConnection: false }) : renderEmpty(t('没有记录'));
      },
      isCurrent: stillHere,
      onError: 'keep',
    });

    function renderKnownHostRecords() {
      clear(hostKeyListWrap);
      if (knownHosts.length === 0) {
        hostKeyListWrap.appendChild(
          h(
            'div',
            { class: 'row-actions' },
            h('span', { class: 'badge badge-warning' }, t('未登记')),
            hostCa
              ? h(
                  'span',
                  { class: 'text-subtle small' },
                  ...richText(t('主机出示 {ca} 签发的证书时可以连'), {
                    ca: h('a', { href: '#/known-hosts', class: 'mono' }, hostCa.name),
                  }),
                )
              : null,
          ),
        );
        return;
      }
      for (const kh of knownHosts) {
        hostKeyListWrap.appendChild(
          h(
            'div',
            { class: 'callout' },
            h(
              'div',
              { class: 'row-actions', style: { justifyContent: 'space-between' } },
              h('span', { class: 'tag' }, kh.key_type),
              h('span', { class: 'text-subtle small mono' }, formatTime(kh.added_at)),
            ),
            h(
              'div',
              { class: 'mono-copy-row' },
              h('code', { class: 'mono break-all', style: { fontSize: '12px' } }, kh.fingerprint),
              copyButton(kh.fingerprint, t('复制指纹'), t('已复制指纹')),
            ),
          ),
        );
      }
    }

    // 头部操作
    const testBtn = iconButton('plug', t('测试连接'), () => runTestConnection(), { bordered: true });

    // 上一次的结果留到这一次有结果才换。测试时顺带读系统和架构；「刷新系统信息」也走这里，转圈的是它自己
    async function runTestConnection(btn = testBtn) {
      const done = busyAfter(btn, t('测试中…'));
      try {
        const res = await testConnection(conn.name, { sysinfo: true });
        await done();
        if (!stillHere()) return;
        if (res.sysinfo) {
          conn.sysinfo = res.sysinfo;
          renderSysinfo();
        }
        testResult.show(
          [
            h('div', { class: 'alert-title' }, t('连接测试成功')),
            h(
              'div',
              { class: 'alert-body' },
              res.fingerprint
                ? richText(t('延迟：{latency}，主机公钥类型：{keyType}，指纹：{fingerprint}'), {
                    latency: formatDuration(res.latencyMs),
                    keyType: h('code', { class: 'mono-inline' }, res.keyType),
                    fingerprint: h('code', { class: 'mono-inline break-all' }, res.fingerprint),
                  })
                : richText(t('延迟：{latency}，主机公钥类型：{keyType}'), {
                    latency: formatDuration(res.latencyMs),
                    keyType: h('code', { class: 'mono-inline' }, res.keyType),
                  }),
            ),
            res.kex ? h('div', { class: 'alert-body' }, ...richText(t('密钥交换：{kex}'), { kex: kexInfo(res.kex) })) : null,
            res.hostCa
              ? h(
                  'div',
                  { class: 'alert-body' },
                  ...richText(t('由主机 CA {ca} 的证书验证通过，未单独登记指纹'), {
                    ca: h('a', { href: '#/known-hosts', class: 'mono' }, res.hostCa),
                  }),
                )
              : null,
          ],
          'success',
        );
        refreshAudit();
      } catch (err) {
        await done();
        if (!stillHere()) return;
        if (err && err.status === 412) {
          testResult.hide();
          const hop = err.data && err.data.hop ? err.data.hop : null;
          openHostKeyModal(hop || conn.name, {
            reason: err.message || (hop ? t('跳板 {hop} 的主机公钥未登记，登记后自动重试', { hop }) : t('主机公钥未登记，登记后自动重试')),
            onTrusted: async () => {
              if (!hop) await refreshKnownHosts();
              await runTestConnection();
            },
          });
          return;
        }
        testResult.show([
          h('div', { class: 'alert-title' }, t('连接测试失败')),
          h('div', { class: 'alert-body' }, err?.message || t('无法登录目标机器')),
        ]);
        refreshAudit();
      }
    }

    const closeBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn-icon btn-icon-bordered',
        'aria-label': t('断开缓存连接'),
        dataset: { tip: t('断开缓存连接') },
        onClick: async () => {
          const done = busyAfter(closeBtn, t('断开中…'));
          try {
            const res = await closeSession(conn.name);
            await done();
            const closed = res && Array.isArray(res.closed) ? res.closed : [];
            const busy = res && Array.isArray(res.busy) ? res.busy : [];
            if (busy.length > 0) {
              // 有后台命令在跑时普通的断开不动它们；要停得管理员自己点头
              await confirmModal({
                title: t('有后台命令在跑'),
                message: t('这台机器上有后台命令在跑，连接没有断开。要停掉这些命令再断开吗？'),
                confirmText: t('停掉并断开'),
                danger: true,
                onConfirm: async () => {
                  const forced = await closeSession(conn.name, { jobs: true });
                  toast(t('已停掉 {n} 条后台命令并断开连接', { n: forced?.stoppedJobs ?? 0 }), 'success');
                },
              });
            } else toast(closed.length > 0 ? t('已断开网关缓存的 SSH 连接') : t('当前无缓存中的 SSH 连接'), 'success');
            refreshAudit();
          } catch (err) {
            await done();
            toast(err?.message || t('断开连接失败'), 'error');
          }
        },
      },
      svgIcon('close', 16),
    );

    const termBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-primary',
        onClick: () => ctx.openTerminal(conn.name),
      },
      svgIcon('terminal', 14),
      t('终端'),
    );

    const deleteBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn-icon btn-icon-bordered btn-icon-danger',
        'aria-label': t('删除机器'),
        dataset: { tip: t('删除机器') },
        onClick: async () => {
          const usedAsJumpBy = Array.isArray(conn.usedAsJumpBy) ? conn.usedAsJumpBy : [];
          if (usedAsJumpBy.length > 0) {
            await confirmModal({
              title: t('删除机器：{name}', { name: conn.name }),
              message: t('这台机器是 {machines} 的跳板，先修改它们才能删除', { machines: usedAsJumpBy.join(t('、')) }),
              confirmText: t('确认删除'),
              danger: true,
              confirmDisabled: true,
            });
            return;
          }
          await confirmModal({
            title: t('删除机器：{name}', { name: conn.name }),
            message: t('连接配置和凭据会一起删除，已打开的终端会断开。审计记录保留。'),
            confirmText: t('确认删除'),
            danger: true,
            requireInput: conn.name,
            requireLabel: t('请输入机器名以确认删除：'),
            onConfirm: async () => {
              try {
                await deleteConnection(conn.name);
              } catch (err) {
                if (err && err.status === 409 && Array.isArray(err.usedBy) && err.usedBy.length > 0) {
                  throw new Error(t('这台机器是 {machines} 的跳板，先修改它们才能删除', { machines: err.usedBy.join(t('、')) }));
                }
                throw err;
              }
              toast(t('已删除机器 {name}', { name: conn.name }), 'success');
              ctx.navigate('#/machines');
            },
          });
        },
      },
      svgIcon('trash', 16),
    );

    const metaBadges = [];
    if (conn.group) metaBadges.push(h('span', { class: 'tag' }, conn.group));
    for (const tag of conn.tags || []) {
      metaBadges.push(h('span', { class: 'tag' }, tag));
    }

    const header = h(
      'div',
      { class: 'page-header' },
      h(
        'div',
        { class: 'page-title-wrap' },
        h('a', { href: '#/machines', class: 'page-back', style: { flexBasis: '100%' } }, svgIcon('arrowLeft', 14), t('机器')),
        h('h1', { class: 'page-title' }, conn.name),
        h(
          'div',
          { class: 'row-actions', style: { flexBasis: '100%', marginTop: '2px' } },
          h('span', { class: 'mono text-muted break-all' }, `${conn.username}@${conn.host}:${conn.port}`),
          metaBadges,
        ),
      ),
      h(
        'div',
        { class: 'page-actions' },
        termBtn,
        testBtn,
        closeBtn,
        h(
          'a',
          { href: editHref, class: 'btn-icon btn-icon-bordered', 'aria-label': t('编辑'), dataset: { tip: t('编辑') } },
          svgIcon('edit', 16),
        ),
        deleteBtn,
      ),
    );

    // 新建引导横幅（主机公钥已登记时不需要这一步）
    let createdBanner = null;
    if (justCreated && initialKnownHosts.length === 0) {
      createdBanner = h(
        'div',
        { class: 'alert alert-info' },
        h(
          'div',
          { class: 'row-actions', style: { justifyContent: 'space-between' } },
          h(
            'div',
            null,
            h('div', { class: 'alert-title' }, t('下一步：核对指纹')),
          ),
          h(
            'button',
            {
              type: 'button',
              class: 'btn btn-primary btn-sm',
              onClick: () => {
                openHostKeyModal(conn.name, {
                  onTrusted: async () => {
                    if (createdBanner) createdBanner.remove();
                    await refreshKnownHosts();
                    await refreshAudit();
                  },
                });
              },
            },
            svgIcon('shield', 14),
            t('核对'),
          ),
        ),
      );
    }

    // 卡片 1：连接信息
    const authNode =
      conn.authType === 'password'
        ? t('密码')
        : conn.keyId
          ? h(
              'span',
              null,
              ...richText(conn.keyCert ? t('密钥库：{key}，签发短期证书') : t('密钥库：{key}'), {
                key: h('a', { href: '#/keys' }, conn.keyName || conn.keyId),
              }),
            )
          : t('直接保存的私钥');

    function renderRegexList(list) {
      if (!list || list.length === 0) return h('span', { class: 'text-subtle' }, t('未配置'));
      return h(
        'div',
        { class: 'tag-list' },
        list.map((r) => h('code', { class: 'mono-inline' }, r)),
      );
    }

    function renderRouteNode(jumpHosts, network) {
      const hops = Array.isArray(jumpHosts) ? jumpHosts : [];
      if (hops.length === 0 && network) {
        return h(
          'span',
          { class: 'route-inline' },
          ...richText(t('经网络 {network}（Workers VPC）'), { network: h('span', { class: 'mono' }, network) }),
        );
      }
      if (hops.length === 0) return t('直连');
      const nodes = [];
      for (const hop of hops) {
        nodes.push(h('a', { href: `#/machines/${encodeURIComponent(hop)}`, class: 'mono' }, hop));
        nodes.push(h('span', { class: 'jump-arrow', 'aria-hidden': 'true' }, '→'));
      }
      nodes.push(t('本机'));
      return h('span', { class: 'route-inline' }, nodes);
    }

    function renderPrivilegeNode(c) {
      if (!c.privilegeEnabled) return h('span', { class: 'text-subtle' }, t('未开启'));
      const sudoTarget = c.sudoUser || 'root';
      const suTarget = c.suUser || 'root';
      return h(
        'div',
        { class: 'priv-summary' },
        h(
          'div',
          null,
          ...richText(c.hasSudoPassword ? t('{cmd}（已存密码）') : t('{cmd}（未存密码）'), {
            cmd: h('span', { class: 'mono' }, `sudo → ${sudoTarget}`),
          }),
        ),
        h(
          'div',
          null,
          ...richText(c.hasSuPassword ? t('{cmd}（已存密码）') : t('{cmd}（未存密码）'), {
            cmd: h('span', { class: 'mono' }, `su → ${suTarget}`),
          }),
        ),
      );
    }

    // 系统和架构：测试连接时读到的（见 sysinfo.ts），没读过时只放一个刷新按钮
    const sysOsDd = h('dd', null);
    const sysArchDd = h('dd', null);
    const sysRefreshBtn = iconButton('refresh', t('刷新系统信息'), () => runTestConnection(sysRefreshBtn), { size: 14 });

    function renderSysinfo() {
      const info = conn.sysinfo || null;
      const subtle = (text) => h('span', { class: 'text-subtle' }, text);
      const os = info && info.os;
      const osText = os
        ? h('span', { dataset: { tip: t('读取于 {time}', { time: formatTime(info.at) }) } }, os.pretty || os.name)
        : subtle(info ? t('未读到（无 /etc/os-release）') : t('未读取（测试连接时获取）'));
      swapContent(sysOsDd, h('span', { class: 'sysinfo-line' }, os ? osIcon(os, 16) : null, osText, sysRefreshBtn));
      const arch = !info
        ? subtle(t('还没读取'))
        : info.arch
          ? h('span', { class: 'mono' }, info.arch)
          : info.archNote === 'denied'
            ? subtle(t('命令名单不允许执行 uname -m'))
            : subtle(t('没读到'));
      swapContent(sysArchDd, arch);
    }
    renderSysinfo();

    const infoCard = h(
      'section',
      { class: 'card' },
      h('div', { class: 'card-header' }, h('h2', { class: 'card-title' }, t('连接'))),
      h(
        'div',
        { class: 'card-body' },
        h(
          'dl',
          { class: 'kv-grid' },
          h('dt', null, t('认证方式')),
          h('dd', null, authNode),
          h('dt', null, t('系统')),
          sysOsDd,
          h('dt', null, t('架构')),
          sysArchDd,
          h('dt', null, t('路线')),
          h('dd', null, renderRouteNode(conn.jumpHosts, conn.network)),
          h('dt', null, t('提权')),
          h('dd', null, renderPrivilegeNode(conn)),
          h('dt', null, 'PTY'),
          h('dd', null, ptyLabel(conn.pty)),
          h('dt', null, t('命令白名单')),
          h('dd', null, renderRegexList(conn.commandWhitelist)),
          h('dt', null, t('命令黑名单')),
          h('dd', null, renderRegexList(conn.commandBlacklist)),
          h('dt', null, t('更新时间')),
          h('dd', { class: 'mono' }, formatTime(conn.updatedAt)),
        ),
      ),
    );

    // 卡片 2：主机公钥
    const probeBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-secondary btn-sm',
        onClick: () => runInlineProbe(),
      },
      svgIcon('shield', 14),
      t('核对指纹'),
    );

    // 探测结果展开出来；再探测一次时旧结果留着变淡，新结果回来再换
    function showInlineProbe(node) {
      swapContent(inlineProbeWrap, node);
      inlineProbeBox.setOpen(true);
    }

    async function runInlineProbe() {
      const done = busyAfter(probeBtn, t('探测中…'));
      const undim = dimWhileBusy(inlineProbeWrap);
      const settle = async () => {
        await done();
        undim();
      };
      try {
        const probe = await probeHost(conn.name);
        await settle();
        if (!stillHere()) return;
        showInlineProbe(
          renderProbePanel(probe, {
            connection: conn.name,
            onTrusted: async () => {
              await refreshKnownHosts();
              await refreshAudit();
              // 登记后重新展示一致状态
              showInlineProbe(renderProbePanel({ ...probe, registered: 'match' }, { connection: conn.name }));
            },
          }),
        );
        refreshAudit();
      } catch (err) {
        await settle();
        if (!stillHere()) return;
        if (err && err.status === 412 && err.data && err.data.hop) {
          inlineProbeBox.setOpen(false);
          openHostKeyModal(err.data.hop, {
            reason: err.message || t('跳板 {hop} 的主机公钥未登记，登记后自动重试', { hop: err.data.hop }),
            onTrusted: () => runInlineProbe(),
          });
          return;
        }
        showInlineProbe(
          h(
            'div',
            { class: 'alert alert-error' },
            h('div', { class: 'alert-title' }, t('探测失败')),
            h('div', { class: 'alert-body' }, err?.message || t('无法连接目标服务器')),
          ),
        );
      }
    }

    const hostKeyCard = h(
      'section',
      { class: 'card' },
      h(
        'div',
        { class: 'card-header' },
        h('h2', { class: 'card-title' }, t('指纹')),
        probeBtn,
      ),
      h('div', { class: 'card-body stack-md' }, hostKeyListWrap, inlineProbeBox),
    );

    // 卡片 3：命令面板
    const cmdInput = h('textarea', {
      id: 'exec-cmd-input',
      class: 'textarea mono',
      rows: '3',
      placeholder: t('输入单条命令，按 Ctrl/⌘ + Enter 执行'),
      onKeydown: (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
          e.preventDefault();
          runExec();
        }
      },
    });

    const dirInput = h('input', {
      id: 'exec-dir-input',
      type: 'text',
      class: 'input mono',
      placeholder: t('工作目录（可选）'),
    });

    const timeoutInput = h('input', {
      id: 'exec-timeout-input',
      type: 'number',
      class: 'input mono',
      min: '1',
      max: '3600',
      value: '30',
    });

    const ptyCheckbox = h('input', {
      type: 'checkbox',
      checked: conn.pty === true,
    });

    const canPrivilege = Boolean(conn.privilegeEnabled);
    let execPrivilege = '';
    const privRadios = [];
    const privHintEl = h('span', { class: 'exec-priv-hint is-hidden' });

    function updatePrivHint() {
      if (!canPrivilege) return;
      if (execPrivilege === 'sudo') {
        privHintEl.textContent = t('以 {user} 执行', { user: conn.sudoUser || 'root' });
        privHintEl.classList.remove('is-hidden');
      } else if (execPrivilege === 'su') {
        privHintEl.textContent = t('以 {user} 执行', { user: conn.suUser || 'root' });
        privHintEl.classList.remove('is-hidden');
      } else {
        privHintEl.textContent = '';
        privHintEl.classList.add('is-hidden');
      }
    }

    function setExecPrivilege(val) {
      if (!canPrivilege) return;
      const next = val === 'sudo' || val === 'su' ? val : '';
      execPrivilege = next;
      for (const r of privRadios) {
        if (r.value === next) {
          r.checked = true;
          r.dispatchEvent(new Event('change', { bubbles: true }));
        }
      }
      updatePrivHint();
    }

    function makeExecPrivRadio(value, label) {
      const inp = h('input', {
        type: 'radio',
        name: 'execPrivilege',
        value,
        checked: execPrivilege === value,
        onChange: () => {
          execPrivilege = value;
          updatePrivHint();
        },
      });
      privRadios.push(inp);
      return h('label', { class: 'radio-pill' }, inp, label);
    }

    const privRadioGroup = canPrivilege
      ? h(
          'div',
          { class: 'radio-group', role: 'radiogroup', 'aria-label': t('执行身份') },
          makeExecPrivRadio('', t('普通')),
          makeExecPrivRadio('sudo', 'sudo'),
          makeExecPrivRadio('su', 'su'),
        )
      : null;

    // 用时放在按钮文字后面：平时藏着，执行久了（按钮进入忙碌态）才显示，按钮宽度不变
    const elapsedEl = h('span', { class: 'exec-elapsed', 'aria-hidden': 'true' });
    const execBtn = h(
      'button',
      {
        type: 'submit',
        class: 'btn btn-primary exec-run',
        dataset: { tip: '⌘/Ctrl + Enter' },
      },
      svgIcon('play', 14),
      t('执行'),
      elapsedEl,
    );

    const execResultWrap = h('div', { class: 'stack-sm' });
    const historyWrap = h('div', { class: 'stack-sm' });
    let execRunning = false;

    function renderHistory() {
      clear(historyWrap);
      const list = getHistory(conn.name);
      if (list.length === 0) return;
      historyWrap.appendChild(h('div', { class: 'field-hint' }, t('最近')));
      historyWrap.appendChild(
        h(
          'div',
          { class: 'history-list' },
          list.map((item) => {
            let chipTitle = item.command;
            if (item.privilege && item.directory) {
              chipTitle = t('{command}（{privilege}，目录：{dir}）', {
                command: item.command,
                privilege: item.privilege,
                dir: item.directory,
              });
            } else if (item.privilege) {
              chipTitle = t('{command}（{privilege}）', { command: item.command, privilege: item.privilege });
            } else if (item.directory) {
              chipTitle = t('{command}（目录：{dir}）', { command: item.command, dir: item.directory });
            }
            return h(
              'button',
              {
                type: 'button',
                class: 'history-chip',
                title: chipTitle,
                onClick: () => {
                  cmdInput.value = item.command;
                  dirInput.value = item.directory || '';
                  timeoutInput.value = String(item.timeoutSec || 30);
                  ptyCheckbox.checked = Boolean(item.pty);
                  if (canPrivilege) setExecPrivilege(item.privilege || '');
                  cmdInput.focus();
                },
              },
              item.privilege ? h('span', { class: 'history-chip-priv' }, item.privilege) : null,
              h('span', { class: 'history-chip-text' }, item.command.replace(/\s+/g, ' ')),
            );
          }),
        ),
      );
    }

    async function runExec() {
      if (execRunning) return;
      const command = cmdInput.value.trim();
      if (!command) {
        toast(t('请输入要执行的命令'), 'warning');
        cmdInput.focus();
        return;
      }
      const timeoutSec = Number(timeoutInput.value);
      if (!Number.isFinite(timeoutSec) || timeoutSec < 1 || timeoutSec > 3600) {
        toast(t('超时时间须在 1–3600 秒之间'), 'warning');
        timeoutInput.focus();
        return;
      }
      const directory = dirInput.value.trim();
      const pty = ptyCheckbox.checked;
      const privilege = canPrivilege && (execPrivilege === 'sudo' || execPrivilege === 'su') ? execPrivilege : null;

      execRunning = true;
      const startedAt = Date.now();
      // 上一次的结果留着，慢了才变淡；按钮慢了才显示忙碌和用时
      const done = busyAfter(execBtn, t('执行中…'));
      const undim = dimWhileBusy(execResultWrap);
      const tick = () => {
        elapsedEl.textContent = `${((Date.now() - startedAt) / 1000).toFixed(1)}s`;
      };
      tick();
      stopExecTimer();
      activeTimer = setInterval(tick, 100);
      const settle = async () => {
        stopExecTimer();
        await done();
        undim();
      };

      try {
        const payload = {
          connection: conn.name,
          command,
          timeoutMs: Math.round(timeoutSec * 1000),
          pty,
        };
        if (directory) payload.directory = directory;
        if (privilege) payload.privilege = privilege;
        const res = await execCommand(payload);
        const elapsed = Date.now() - startedAt;
        await settle();
        if (!stillHere()) return;

        pushHistory(conn.name, { command, directory, timeoutSec, pty, privilege, ts: Date.now() });
        renderHistory();
        renderExecOutput(res, elapsed);
        refreshAudit();
      } catch (err) {
        await settle();
        if (!stillHere()) return;
        if (err && err.status === 412) {
          execRunning = false;
          const hop = err.data && err.data.hop ? err.data.hop : null;
          openHostKeyModal(hop || conn.name, {
            reason: err.message || (hop ? t('跳板 {hop} 的主机公钥未登记，登记后自动重试', { hop }) : t('主机公钥未登记，登记后自动重试')),
            onTrusted: async () => {
              if (!hop) await refreshKnownHosts();
              await runExec();
            },
          });
          return;
        }
        showExecResult(
          h(
            'div',
            { class: 'alert alert-error' },
            h('div', { class: 'alert-title' }, t('命令执行失败')),
            h('div', { class: 'alert-body' }, err?.message || t('执行出错')),
          ),
        );
        refreshAudit();
      } finally {
        stopExecTimer();
        execRunning = false;
      }
    }

    // 新结果换进来：高度从旧结果过渡到新结果，不是先清空再出现
    function showExecResult(node) {
      swapContent(execResultWrap, node);
      node.classList.add('swap-in');
    }

    function renderExecOutput(res, elapsedMs) {
      const stdout = res.stdout || '';
      const stderr = res.stderr || '';

      const exitBadge =
        res.exitCode === 0
          ? h('span', { class: 'badge badge-success mono' }, t('退出码 {code}', { code: 0 }))
          : res.exitCode !== null && res.exitCode !== undefined
            ? h('span', { class: 'badge badge-danger mono' }, t('退出码 {code}', { code: res.exitCode }))
            : h('span', { class: 'badge badge-warning' }, t('无退出码'));

      const barItems = [exitBadge];
      if (res.signal) barItems.push(h('span', { class: 'badge badge-danger mono' }, t('信号 {signal}', { signal: res.signal })));
      if (res.timedOut) barItems.push(h('span', { class: 'badge badge-warning' }, t('已超时')));
      if (res.abnormal) barItems.push(h('span', { class: 'badge badge-warning' }, t('异常关闭')));
      if (res.truncated) barItems.push(h('span', { class: 'badge badge-warning' }, t('输出已截断（超 2 MiB）')));
      barItems.push(h('span', { class: 'text-subtle mono', style: { marginLeft: 'auto' } }, t('耗时 {duration}', { duration: formatDuration(elapsedMs) })));

      const stdoutBlock = h(
        'div',
        { class: 'exec-stream' },
        h(
          'div',
          { class: 'exec-stream-head' },
          h('span', null, 'STDOUT'),
          stdout ? copyButton(stdout, t('复制 stdout')) : null,
        ),
        stdout
          ? h('pre', { class: 'exec-pre' }, stdout)
          : h('div', { class: 'exec-pre text-subtle' }, t('（空）')),
      );

      const stderrBlock = h(
        'div',
        { class: 'exec-stream exec-stream-stderr' },
        h(
          'div',
          { class: 'exec-stream-head' },
          h('span', null, 'STDERR'),
          stderr ? copyButton(stderr, t('复制 stderr')) : null,
        ),
        stderr
          ? h('pre', { class: 'exec-pre exec-pre-stderr' }, stderr)
          : h('div', { class: 'exec-pre text-subtle' }, t('（空）')),
      );

      showExecResult(
        h(
          'div',
          { class: 'exec-result' },
          h('div', { class: 'exec-result-bar' }, barItems),
          stdoutBlock,
          stderrBlock,
        ),
      );
    }

    const execCard = h(
      'section',
      { class: 'card' },
      h(
        'div',
        { class: 'card-header' },
        h('h2', { class: 'card-title' }, t('命令')),
      ),
      h(
        'form',
        {
          class: 'card-body stack-md',
          onSubmit: (e) => {
            e.preventDefault();
            runExec();
          },
        },
        h(
          'div',
          { class: 'field' },
          h('label', { class: 'sr-only', for: 'exec-cmd-input' }, t('命令')),
          cmdInput,
        ),
        h(
          'div',
          { class: canPrivilege ? 'exec-controls exec-controls-priv' : 'exec-controls' },
          h(
            'div',
            { class: 'field' },
            h('label', { class: 'field-label', for: 'exec-dir-input' }, t('工作目录')),
            dirInput,
          ),
          h(
            'div',
            { class: 'field' },
            h('label', { class: 'field-label', for: 'exec-timeout-input' }, t('超时（秒）')),
            timeoutInput,
          ),
          h(
            'label',
            { class: 'checkbox-row', style: { paddingBottom: '7px' } },
            ptyCheckbox,
            t('分配 PTY'),
          ),
          canPrivilege ? null : execBtn,
        ),
        canPrivilege ? h('div', { class: 'exec-priv-bar' }, privRadioGroup, privHintEl, execBtn) : null,
        historyWrap,
        execResultWrap,
      ),
    );

    // 卡片 4：最近操作
    const auditCard = h(
      'section',
      { class: 'card' },
      h(
        'div',
        { class: 'card-header' },
        h('h2', { class: 'card-title' }, t('最近操作')),
        h(
          'div',
          { class: 'row-actions' },
          iconButton('refresh', t('刷新'), () => refreshAudit()),
          h('a', { href: `#/audit?connection=${encodeURIComponent(conn.name)}`, class: 'btn btn-ghost btn-sm' }, t('全部')),
        ),
      ),
      auditBodyWrap,
    );

    renderKnownHostRecords();
    renderHistory();

    root.appendChild(header);
    if (createdBanner) root.appendChild(createdBanner);
    root.appendChild(testResult);
    root.appendChild(h('div', { class: 'detail-grid' }, infoCard, hostKeyCard));
    root.appendChild(execCard);
    root.appendChild(auditCard);
    refreshAudit();
  }

  loadAll();

  return () => {
    cleanedUp = true;
    stopExecTimer();
  };
}
