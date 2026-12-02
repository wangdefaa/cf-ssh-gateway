// 用户名映射：经 Cloudflare Access 进来的身份（邮箱、服务令牌的 ID）在页面上显示成设置页里起的名字。
// 只管显示：筛选、导出、接口里的身份原样不动。登录时随 whoami 拿到，设置页保存后当场换掉。
//
// 本文件不能 import 用到 DOM 的模块：单元测试用 Node 直接加载。

let byIdentity = new Map();

/** 换成新的一份映射（[{ identity, name }]）。不是数组当成没有，不完整的项跳过 */
export function setActorAliases(list) {
  const next = new Map();
  for (const a of Array.isArray(list) ? list : []) {
    if (!a || typeof a.identity !== 'string' || typeof a.name !== 'string') continue;
    const identity = a.identity.trim().toLowerCase();
    const name = a.name.trim();
    if (identity && name) next.set(identity, name);
  }
  byIdentity = next;
}

/** 这个身份的显示名，没有映射返回 null。身份不分大小写 */
export function aliasOf(identity) {
  if (typeof identity !== 'string' || !identity) return null;
  return byIdentity.get(identity.trim().toLowerCase()) ?? null;
}
