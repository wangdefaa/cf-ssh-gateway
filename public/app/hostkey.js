// 主机公钥探测、核对与登记的可复用流程

import { probeHost, trustHost } from './api.js';
import { alertSlot, busyAfter, copyButton, h, loadInto, openModal, svgIcon, toast } from './dom.js';
import { t } from './i18n.js';

/**
 * 哪把主机 CA 负责这个主机名（和网关一样按 * ? 通配、不分大小写）。只说明「主机出示证书就能连」，
 * 证书本身要连接时才核对
 */
export function hostCaFor(host, cas) {
  const name = String(host || '').toLowerCase();
  return (
    (Array.isArray(cas) ? cas : []).find((ca) =>
      (ca.hosts || []).some((p) => {
        const re = String(p)
          .toLowerCase()
          .replace(/[.+^${}()|[\]\\]/g, '\\$&')
          .replace(/\*/g, '.*')
          .replace(/\?/g, '.');
        return new RegExp(`^${re}$`).test(name);
      }),
    ) || null
  );
}

// 256 位椭圆曲线（Ed25519、P-256）：2026 年 12 月 NSA 的建议不再认可，网关协商时排在最后（见 src/hostkey.ts）
const WEAK_KEY_TYPES = [
  'ssh-ed25519',
  'ecdsa-sha2-nistp256',
  'ssh-ed25519-cert-v01@openssh.com',
  'ecdsa-sha2-nistp256-cert-v01@openssh.com',
];

export function isWeakKeyType(keyType) {
  return WEAK_KEY_TYPES.includes(String(keyType || ''));
}

/** 256 位曲线的公钥旁边挂一个「不推荐」，悬停说明怎么换；别的类型返回 null */
export function weakKeyBadge(keyType, tip) {
  if (!isWeakKeyType(keyType)) return null;
  return h('span', { class: 'badge badge-warning', dataset: { tip } }, t('不推荐'));
}

/** 和 src/algorithms.ts 的 PQ_KEX 一致 */
export function isPqKex(kex) {
  return kex === 'mlkem768x25519-sha256';
}

/** 密钥交换算法：后量子的带一个标记，不是的说明怎么启用 */
export function kexInfo(kex) {
  return h(
    'span',
    { class: 'kex-info' },
    h('code', { class: 'mono-inline' }, kex),
    isPqKex(kex)
      ? h('span', { class: 'badge badge-success' }, t('后量子'))
      : h(
          'span',
          { class: 'badge badge-warning', dataset: { tip: t('服务器升级到 OpenSSH 9.9+ 后会自动改用后量子密钥交换') } },
          t('非后量子'),
        ),
  );
}

export function sshKeygenCommand(keyType) {
  const t = String(keyType || '').toLowerCase();
  if (t.includes('ed25519')) return 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub';
  if (t.includes('ecdsa')) return 'ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub';
  if (t.includes('rsa')) return 'ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub';
  if (t.includes('dss') || t.includes('dsa')) return 'ssh-keygen -lf /etc/ssh/ssh_host_dsa_key.pub';
  return 'ssh-keygen -lf /etc/ssh/ssh_host_*_key.pub';
}

/**
 * 渲染 probe 结果面板，可用于详情卡片内联显示或模态框
 */
export function renderProbePanel(probe, { connection, onTrusted, onNavigateKnownHosts } = {}) {
  const status = probe.registered;
  const errBox = alertSlot();
  const verifyCmd = sshKeygenCommand(probe.keyType);

  let bannerClass = 'alert-warning';
  let bannerTitle = t('指纹未登记');
  let bannerText = t('在服务器上核对指纹一致后再登记。');

  if (status === 'match') {
    bannerClass = 'alert-success';
    bannerTitle = t('指纹一致');
    bannerText = '';
  } else if (status === 'mismatch') {
    bannerClass = 'alert-error';
    bannerTitle = t('指纹和登记的不一致');
    bannerText = t('可能是中间人攻击，也可能是服务器重装了。确认重装后，先删掉旧指纹再重新登记。');
  }

  const actions = [];
  if (status === 'none') {
    const trustBtn = h(
      'button',
      {
        type: 'button',
        class: 'btn btn-primary',
        onClick: async () => {
          const done = busyAfter(trustBtn, t('登记中…'));
          try {
            const res = await trustHost({
              connection,
              fingerprint: probe.fingerprint,
              keyType: probe.keyType,
            });
            await done();
            // 登记成功后这块面板马上会被换掉或关掉，按钮继续锁着（样子不变），免得重复点
            trustBtn.disabled = true;
            trustBtn.classList.add('is-pending');
            toast(res.result === 'exists' ? t('指纹已存在') : t('已登记'), 'success');
            if (typeof onTrusted === 'function') {
              await onTrusted(res, probe);
            }
          } catch (err) {
            await done();
            trustBtn.disabled = false;
            trustBtn.classList.remove('is-pending');
            errBox.show(err?.message || t('登记失败'));
          }
        },
      },
      t('核对无误，登记'),
    );
    actions.push(trustBtn);
  } else if (status === 'mismatch') {
    actions.push(
      h(
        'a',
        {
          href: '#/known-hosts',
          class: 'btn btn-danger-outline',
          onClick: () => {
            if (typeof onNavigateKnownHosts === 'function') onNavigateKnownHosts();
          },
        },
        t('去删除旧指纹'),
      ),
    );
  }

  return h(
    'div',
    { class: 'stack-md probe-panel' },
    h(
      'div',
      { class: `alert ${bannerClass}` },
      h('div', { class: 'alert-title' }, bannerTitle),
      bannerText ? h('div', { class: 'alert-body' }, bannerText) : null,
    ),
    h(
      'dl',
      { class: 'kv-grid' },
      h('dt', null, t('地址')),
      h('dd', { class: 'mono' }, `${probe.host}:${probe.port}`),
      h('dt', null, t('类型')),
      h(
        'dd',
        { class: 'tag-list' },
        h('span', { class: 'mono' }, probe.keyType),
        weakKeyBadge(probe.keyType, t('256 位椭圆曲线，安全性可能已被削弱；仅在服务器没有 RSA 或 P-384 主机公钥时使用')),
      ),
      h('dt', null, t('公钥指纹')),
      h(
        'dd',
        { class: 'mono-copy-row' },
        h('code', { class: 'mono break-all' }, probe.fingerprint),
        copyButton(probe.fingerprint, t('复制指纹'), t('已复制指纹')),
      ),
      probe.kex ? h('dt', null, t('密钥交换')) : null,
      probe.kex ? h('dd', null, kexInfo(probe.kex)) : null,
    ),
    status !== 'match'
      ? h(
          'div',
          { class: 'callout' },
          h('div', { class: 'callout-label' }, t('在服务器上核对')),
          h(
            'div',
            { class: 'code-copy-box' },
            h('code', { class: 'mono' }, verifyCmd),
            copyButton(verifyCmd, t('复制命令'), t('已复制')),
          ),
        )
      : null,
    errBox,
    actions.length > 0 ? h('div', { class: 'row-actions' }, actions) : null,
  );
}

/**
 * 弹出“检查并登记主机公钥”模态框（供 412 处理、新建机器引导、终端、命令面板、测试连接、密钥安装与主机公钥页复用）
 */
export function openHostKeyModal(connection, { reason, onTrusted } = {}) {
  const content = h('div', { class: 'stack-md' });
  const closeBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-secondary',
      onClick: () => modal.close(),
    },
    t('关闭'),
  );
  const reprobeBtn = h(
    'button',
    {
      type: 'button',
      class: 'btn btn-secondary',
      onClick: () => runProbe(),
    },
    svgIcon('refresh', 14),
    t('重新探测'),
  );

  const modal = openModal({
    title: t('核对指纹 · {connection}', { connection }),
    body: content,
    footer: [reprobeBtn, closeBtn],
    size: 'md',
  });

  // 探测结果放在说明文字下面单独一块：重新探测时旧结果留着变淡，新结果直接换进去
  const panel = h('div', { class: 'stack-md' });
  if (reason) content.appendChild(h('div', { class: 'alert alert-info' }, reason));
  content.appendChild(panel);

  const runProbe = loadInto(panel, {
    load: () => probeHost(connection),
    render: (probe) =>
      renderProbePanel(probe, {
        connection,
        onTrusted: async (res, p) => {
          modal.close();
          if (typeof onTrusted === 'function') {
            await onTrusted(res, p);
          }
        },
        onNavigateKnownHosts: () => modal.close(),
      }),
    error: (err) => {
      const hop = err && err.status === 412 && err.data && err.data.hop ? err.data.hop : null;
      return [
        h(
          'div',
          { class: 'alert alert-error' },
          h('div', { class: 'alert-title' }, hop ? t('跳板 {hop} 的指纹未登记', { hop }) : t('探测失败')),
          h('div', { class: 'alert-body' }, err?.message || t('无法连接目标服务器')),
        ),
        hop
          ? h(
              'div',
              { class: 'row-actions' },
              h(
                'button',
                {
                  type: 'button',
                  class: 'btn btn-primary',
                  onClick: () => {
                    openHostKeyModal(hop, {
                      reason: err.message || t('跳板 {hop} 的主机公钥未登记，登记后自动重试', { hop }),
                      onTrusted: () => runProbe(),
                    });
                  },
                },
                t('先核对跳板 {hop}', { hop }),
              ),
            )
          : null,
      ];
    },
    loadingText: t('探测中'),
    lock: reprobeBtn,
    reserve: true,
  });

  runProbe();
  return modal;
}
