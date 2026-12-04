// 审计身份的显示。网关把经 Cloudflare Access 进来的身份接在名字后面：
// 「mac(fb7c….access)」「mac(fb7c….access)/mcp」「admin(alice@example.com)」。
// 页面上只显示名字（经 MCP 的带 /mcp），Access 身份缩成名字后面的浅色小标签，悬停看完整的。数据原样不动。
// 审计列表的标题行不带小标签（via: false），展开详情时才显示。
// 设置页配了用户名映射的 Access 身份（邮箱、服务令牌的 ID）显示成起的名字，见 aliases.js。
import { aliasOf } from './aliases.js';
import { h } from './dom.js';

const RE = /^(.+?)\(([^()]+)\)(\/mcp)?$/;

/** 拆成 { name, access }；没有 Access 身份时 access 为 null */
export function parseActor(actor) {
  const s = String(actor ?? '');
  const m = RE.exec(s);
  if (!m) return { name: s, access: null };
  return { name: m[1] + (m[3] || ''), access: m[2] };
}

/** 标签上的短写：服务令牌的 Client ID 只留前 4 位，邮箱原样（太长由样式截断） */
export function shortAccess(id) {
  const m = /^([0-9a-f]{4})[0-9a-f]*\.access$/i.exec(id);
  return m ? `${m[1]}…` : id;
}

/**
 * 名字加 Access 小标签。nameClass：名字的样式（各页面的等宽字体类名不同）；via: false 时只画名字，不带小标签。
 * 映射过的身份显示成起的名字，底下一条虚线，悬停看原来的身份
 */
export function actorLabel(actor, { nameClass = '', via = true } = {}) {
  const { name, access } = parseActor(actor);
  const alias = access ? null : aliasOf(name);
  const nameEl = alias
    ? h('span', { class: nameClass ? `${nameClass} actor-alias` : 'actor-alias', tabindex: '0', dataset: { tip: name } }, alias)
    : h('span', { class: nameClass || null }, name || '-');
  if (!access || !via) return nameEl;
  return h(
    'span',
    { class: 'actor' },
    nameEl,
    h('span', { class: 'actor-via', tabindex: '0', dataset: { tip: access } }, `Access ${aliasOf(access) || shortAccess(access)}`),
  );
}

/** 身份写成一行文字，给悬停提示用：映射过的带上起的名字，原来的身份照样写出来 */
export function actorText(actor) {
  const { name, access } = parseActor(actor);
  if (!access) {
    const alias = aliasOf(name);
    return alias ? `${alias} (${name})` : name || '-';
  }
  const alias = aliasOf(access);
  return `${name} (${alias ? `${alias}, ${access}` : access})`;
}
