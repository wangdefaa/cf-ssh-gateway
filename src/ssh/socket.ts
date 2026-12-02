import { connect } from 'cloudflare:sockets';
import { Duplex } from 'node:stream';
import { Buffer } from 'node:buffer';
import { type NetworkBinding, networkAddress } from '../network';

/** 经 Workers VPC 网络连接时用：绑定本身，和「隧道那头连不上」时要抛的错误 */
export interface Via {
  binding: NetworkBinding;
  unreachable: () => Error;
}

/**
 * 打开到 host:port 的 TCP 连接，包装成 ssh2 可用的 Node Duplex。
 * 给了 via 就经 VPC 网络（Cloudflare Tunnel）连。绑单个隧道（tunnel_id）时 connect() 和 opened 总是成功的：
 * 隧道那头连不上目标（端口没人听、地址不通）只表现为流被关闭，所以收到第一个字节之前流就断了的，换成 via.unreachable()。
 * 绑整个账号网络（network_id）时连不上会直接抛错，也换成 via.unreachable()（超时除外）。
 */
export async function openTcp(host: string, port: number, timeoutMs: number, via?: Via): Promise<Duplex> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let timedOut = false;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      timedOut = true;
      reject(new Error(`TCP 连接超时: ${host}:${port}`));
    }, timeoutMs);
  });
  let sock: Socket | undefined;
  try {
    sock = via
      ? await Promise.race([Promise.resolve(via.binding.connect(networkAddress(host, port), { allowHalfOpen: false })), timeout])
      : connect({ hostname: host, port }, { allowHalfOpen: false });
    await Promise.race([sock.opened, timeout]);
  } catch (e) {
    sock?.close().catch(() => {});
    throw via && !timedOut ? via.unreachable() : e;
  } finally {
    clearTimeout(timer);
  }
  const s = sock;
  const writer = s.writable.getWriter();
  const reader = s.readable.getReader();
  let destroyed = false;
  let received = 0;
  // 经 VPC 时，对方一个字节都没发过流就断了，说明隧道那头没连上目标
  const explain = (e: unknown): Error => (via && received === 0 ? via.unreachable() : (e as Error));
  const duplex = new Duplex({
    allowHalfOpen: false,
    read() {},
    write(chunk: Buffer, _enc, cb) {
      writer.write(chunk).then(
        () => cb(),
        (e) => cb(explain(e)),
      );
    },
    final(cb) {
      writer.close().then(
        () => cb(),
        () => cb(),
      );
    },
    destroy(err, cb) {
      destroyed = true;
      reader.cancel().catch(() => {});
      s.close().catch(() => {});
      cb(err);
    },
  });
  (async () => {
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        received += value.byteLength;
        duplex.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
      }
      if (via && received === 0) {
        if (!destroyed) duplex.destroy(via.unreachable());
        return;
      }
      duplex.push(null);
    } catch (e) {
      if (!destroyed) duplex.destroy(explain(e));
    }
  })();
  return duplex;
}
