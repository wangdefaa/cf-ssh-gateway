// Workers VPC 的网络绑定：机器可以不走公网，而是经 Cloudflare Tunnel 连到隧道那头的内网。
// 绑定写在 wrangler.jsonc 的 vpc_networks 里，绑定名以 VPC 开头（VPC、VPC_HOME、VPC_OFFICE…），
// 机器的 network 字段存的就是绑定名。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。

/** 绑定名：VPC，或者 VPC_ 后面跟大写字母、数字、下划线 */
export const NETWORK_NAME = /^VPC(?:_[A-Z0-9_]{1,60})?$/;

/** vpc_networks 绑定提供的接口（和 cloudflare:sockets 的 connect 一样返回 Socket） */
export interface NetworkBinding {
  connect(address: string, options?: SocketOptions): Socket | Promise<Socket>;
}

export function isNetworkName(v: unknown): v is string {
  return typeof v === 'string' && NETWORK_NAME.test(v);
}

/** 按名字取网络绑定；名字不合规、没有这个绑定、或者它不是能 connect 的绑定都返回 null */
export function networkBinding(env: object, name: string): NetworkBinding | null {
  if (!isNetworkName(name)) return null;
  const b = (env as Record<string, unknown>)[name];
  if (!b || (typeof b !== 'object' && typeof b !== 'function')) return null;
  return typeof (b as { connect?: unknown }).connect === 'function' ? (b as NetworkBinding) : null;
}

/** 已配置的网络绑定名，按字母排序 */
export function listNetworks(env: object): string[] {
  return Object.keys(env)
    .filter((k) => networkBinding(env, k))
    .sort();
}

/** connect() 用的地址：IPv6 要加方括号 */
export function networkAddress(host: string, port: number): string {
  return host.includes(':') && !host.startsWith('[') ? `[${host}]:${port}` : `${host}:${port}`;
}
