import { localize, type Lang } from './i18n';
import { DurableObject } from 'cloudflare:workers';
import { Buffer } from 'node:buffer';
import type { Duplex } from 'node:stream';
import { Client, type ClientChannel, type ConnectConfig, type SFTPWrapper } from 'ssh2';
import type { ConnRow, Env, Fail, Secret } from './env';
import { addKnownHost, auditFinish, getConn, getKey, getKnownHosts, insertShellCommands } from './db';
import { openKeySecret, openPrivSecret, openSecret, routeOf } from './crypto';
import { checkCommand, machinePolicy, shQuote, withDirectory } from './policy';
import { type TokenScope, fileAccessDenied, scopeDenied } from './scope';
import { redactCommand } from './redact';
import { SETTLE_MS, TermAuditor, type CmdRecord } from './termaudit';
import { fingerprintOf, hostKeyAlgorithms, isHostKeyType, keyTypeOf } from './hostkey';
import { type Via, openTcp } from './ssh/socket';
import { networkBinding } from './network';
import { KeyInputError, type KeyRequest, type PreparedKey, prepareKeySecret } from './keys';
import { loadExecOutput, recordExecOutput } from './execstore';
import type { Recorder } from './recording';
import { listRecording, loadRecordingChunk, recordingWanted, startRecording } from './recstore';
import {
  type PrivilegeError,
  type PrivilegeKind,
  type PrivilegeSpec,
  PrivilegeFilter,
  buildPrivilegedCommand,
  isValidUnixUser,
} from './privilege';
import {
  ChannelOpenError,
  GwError,
  closeHandle,
  joinRemote,
  lstat,
  mkdir,
  open,
  pipelinedReadStream,
  pipelinedWrite,
  readMeta,
  readSmallFile,
  readdir,
  remoteDirname,
  renameOver,
  sftpError,
  stat,
  tempPaths,
  unlink,
  writeMeta,
  writeWholeFile,
} from './sftp';

const DEFAULT_TTL = 180_000;
const MAX_TTL = 3_600_000;
/** 每路输出上限。JSON 转义最坏膨胀约 6 倍，2 MiB 时单个响应仍远低于 128 MB 内存上限 */
export const MAX_OUTPUT = 2 * 1024 * 1024;
const TCP_TIMEOUT = 10_000;
const READY_TIMEOUT = 20_000;
const MAX_CHANNELS = 8;
const MAX_WALK_ENTRIES = 50_000;
/** 每个连接同时打开的交互式终端上限（每个终端占一条独立的 SSH 连接） */
const MAX_SHELLS = 4;
/** 客户端每 25 秒发一次心跳，超过这个时间没收到任何消息就断开 */
const SHELL_CLIENT_IDLE = 90_000;
/** 单个终端会话最长时长 */
const SHELL_MAX_DURATION = 12 * 3600_000;
/** 单条输入消息上限，以及 shell 打开前缓冲的输入上限 */
const SHELL_MAX_INPUT = 64 * 1024;
/** 终端输出限速（字节/秒），防止 cat 大文件把 DO 内存撑爆 */
const SHELL_MAX_RATE = 4 * 1024 * 1024;
/** WebSocket 发送缓冲超过上限就暂停读取 SSH 输出，降到下限再恢复（客户端网络慢时的背压） */
const SHELL_BUFFER_HIGH = 8 * 1024 * 1024;
const SHELL_BUFFER_LOW = 1024 * 1024;
/** 非管理身份的上传登记：最后一个分块之后多久没动静就作废，最多记多少条 */
const UPLOAD_GRANT_TTL = 24 * 3600_000;
const UPLOAD_GRANT_MAX = 1000;

interface Live {
  client: Client;
  version: number;
  dead: boolean;
  uses: number;
  sftp?: Promise<SFTPWrapper>;
  /** 握手时校验通过的主机公钥 */
  hostKey?: { keyType: string; fingerprint: string };
}

export interface ExecOk {
  ok: true;
  exitCode: number | null;
  signal?: string;
  timedOut: boolean;
  /** 通道关闭但没收到退出状态（远端 shell 被杀等） */
  abnormal: boolean;
  truncated: boolean;
  stdout: string;
  stderr: string;
}

export interface CommonParams {
  connection: string;
  noCache?: boolean;
  cacheTtl?: number;
  /**
   * 调用方 token 的使用范围，null 表示不受限（管理员、Worker Secret 里的静态 token）。
   * 必填：只能由 Worker 按鉴权结果填，绝不能取自请求内容；漏填会编译不过，不会悄悄放行。
   */
  scope: TokenScope | null;
}

/**
 * 非管理身份上传时 Worker 带来的登记信息（按鉴权结果填，不取自请求内容）。
 * id 是令牌 id（静态 token 是 static:名字）；exhausted 表示鉴权时次数已经用完。
 */
export interface UploadGrant {
  id: string;
  exhausted: boolean;
}

/** 保存前测试的表单内容（Worker 校验过） */
export interface DraftParams {
  /** 表单里的机器名，只用于提示，可以为空 */
  name: string;
  host: string;
  port: number;
  username: string;
  jumpHosts: string[];
  /** 直连时经哪个 Workers VPC 网络，null 是公网 */
  network: string | null;
  /** 表单里新填的凭据 */
  secret?: Secret;
  keyId?: string;
  /** 编辑时：凭据没填就沿用这台机器保存的 */
  existing?: string;
}

/** 报错里标明是哪一跳：string 是跳板的机器名，null 是经跳板的目标机，undefined 是直连（不加字段） */
type HopTag = string | null | undefined;

function hopExtra(hop: HopTag, host: string, port: number): { hop?: string | null; host?: string; port?: number } {
  return hop === undefined ? {} : { hop, host, port };
}

function toFail(e: unknown): Fail {
  if (e instanceof GwError) return { ok: false, status: e.status, error: e.message, ...e.extra };
  const err = e as { message?: string; level?: string };
  const msg = err?.message ?? String(e);
  if (err?.level === 'client-authentication') return { ok: false, status: 502, error: 'SSH 认证失败（用户名或凭据被拒绝）' };
  if (err?.level === 'client-timeout') return { ok: false, status: 504, error: '等待 SSH 握手超时' };
  return { ok: false, status: 502, error: `SSH 错误: ${msg}` };
}

/**
 * 限定了机器范围的令牌，不该从报错里看到范围外跳板的名字、地址和指纹（和「探不出有哪些机器」一致）。
 * 目标机本身（hop 为 null）在范围内，照常返回。
 */
function hideOutOfScopeHop(f: Fail, scope: TokenScope | null | undefined): Fail {
  if (typeof f.hop !== 'string' || !scope?.connections || scope.connections.includes(f.hop)) return f;
  return { ok: false, status: f.status, error: '经跳板连接失败：出问题的那台跳板不在这个令牌的范围内，请管理员处理' };
}

/** 提权用的随机串：sudo 的提示和开始标记都带它，远端输出伪造不了 */
function privNonce(): string {
  const b = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(b, (x) => x.toString(36).padStart(2, '0')).join('').slice(0, 24);
}

class Collector {
  private parts: Buffer[] = [];
  private size = 0;
  truncated = false;
  push(b: Buffer) {
    if (this.size >= MAX_OUTPUT) {
      this.truncated = true;
      return;
    }
    const room = MAX_OUTPUT - this.size;
    const c = b.length > room ? b.subarray(0, room) : b;
    if (c.length < b.length) this.truncated = true;
    this.parts.push(Buffer.from(c));
    this.size += c.length;
  }
  text(): string {
    return Buffer.concat(this.parts).toString('utf8');
  }
}

/**
 * 配置了命令白名单的连接只允许执行白名单内的命令，文件接口一律禁用，避免绕过白名单改文件。
 * token 自己配置了白名单时同样禁用。
 */
function assertFileAccess(conn: ConnRow, scope: TokenScope | null) {
  const deny = fileAccessDenied(machinePolicy(conn), scope);
  if (deny) throw new GwError(403, deny);
}

/** token 范围外的机器：不查连接是否存在，直接拒绝（范围外的名字存在与否对调用方没有区别） */
function scopeFail(p: CommonParams): Fail | null {
  // 类型上 scope 必填；运行时真缺了（null 才是「不受限」）说明调用方没按约定传，拒绝而不是放行
  if (p.scope === undefined) return { ok: false, status: 500, error: '网关内部错误：调用缺少令牌范围' };
  const deny = scopeDenied(p.scope, p.connection);
  return deny ? { ok: false, status: 403, error: deny } : null;
}

/**
 * 每个连接名一个实例：缓存一条 SSH 连接，
 * 空闲超过 TTL 由 alarm 关闭。所有方法都通过 Workers RPC 调用。
 */
export class SshSession extends DurableObject<Env> {
  private live?: Live;
  private connecting?: { version: number; promise: Promise<Live> };
  private ttl = DEFAULT_TTL;
  private active = 0;
  private lastUsed = 0;
  private channels = 0;
  private waiters: (() => void)[] = [];
  private pathLocks = new Map<string, Promise<unknown>>();
  private shells = 0;
  /** 打开中的终端，删除连接或主机公钥记录时一并关闭 */
  private shellClosers = new Set<() => void>();
  /**
   * 非管理身份的上传登记，键是「令牌 id + 远端路径」。prepare（先写审计）后记下这次上传的文件标识，
   * 分块只认登记过的上传：免得先用 exec 预埋续传元数据，再跳过审计和计次往远端写文件。
   * 只放内存：实例重启后登记就没了，客户端按 409 重新 prepare（限次令牌再算一次）。
   */
  private uploadGrants = new Map<string, { fileId: string; size: number; mtime: number; at: number }>();
  /** 留存 exec 输出的后台任务排成一队：同一时刻只压缩、加密一份，几条大输出的命令同时结束时内存不会翻倍 */
  private outputQueue: Promise<void> = Promise.resolve();

  // ---------- 生命周期 ----------

  private begin(cacheTtl?: number) {
    this.active++;
    if (cacheTtl && Number.isInteger(cacheTtl) && cacheTtl > 0) this.ttl = Math.min(cacheTtl, MAX_TTL);
  }

  private async end() {
    this.active = Math.max(0, this.active - 1);
    this.lastUsed = Date.now();
    await this.ctx.storage.setAlarm(this.lastUsed + this.ttl);
  }

  async alarm() {
    if (!this.live) return;
    if (this.active > 0) {
      await this.ctx.storage.setAlarm(Date.now() + this.ttl);
      return;
    }
    const due = this.lastUsed + this.ttl;
    if (Date.now() < due - 500) {
      await this.ctx.storage.setAlarm(due);
      return;
    }
    this.closeLive();
  }

  private closeLive() {
    const l = this.live;
    this.live = undefined;
    if (l) {
      l.dead = true;
      try {
        l.client.end();
      } catch {}
    }
  }

  private async loadConn(name: string): Promise<ConnRow> {
    const c = await getConn(this.env, name);
    if (!c) throw new GwError(404, `连接不存在: ${name}`);
    return c;
  }

  /** 同一远端路径上的上传操作串行执行，避免两个上传交错写同一个临时文件 */
  private async withPathLock<T>(path: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.pathLocks.get(path) ?? Promise.resolve();
    const run = prev.catch(() => {}).then(fn);
    const tail = run.catch(() => {});
    this.pathLocks.set(path, tail);
    try {
      return await run;
    } finally {
      if (this.pathLocks.get(path) === tail) this.pathLocks.delete(path);
    }
  }

  // ---------- 建立连接 ----------

  /** 取连接的凭据：引用密钥库的从 ssh_keys 解密，否则解密连接自己的密文 */
  private async resolveSecret(
    conn: Pick<ConnRow, 'key_id' | 'name' | 'host' | 'port' | 'username' | 'network' | 'secret_iv' | 'secret_ct' | 'jump_hosts'>,
  ): Promise<Secret> {
    if (conn.key_id) {
      const key = await getKey(this.env, conn.key_id);
      if (!key) throw new GwError(500, `连接引用的密钥不存在: ${conn.key_id}`);
      try {
        return await openKeySecret(this.env, key.id, key.secret_iv, key.secret_ct);
      } catch {
        throw new GwError(500, '密钥解密失败（MASTER_KEY 变更，或密钥记录被改动过）');
      }
    }
    // 密文绑定了路线：跳板的地址变过，经它的机器保存的密码就解不开，要重新填写
    const route = routeOf(await this.loadJumps(conn));
    try {
      return await openSecret(
        this.env,
        { name: conn.name, host: conn.host, port: conn.port, username: conn.username, network: conn.network, route },
        conn.secret_iv,
        conn.secret_ct,
      );
    } catch {
      throw new GwError(
        500,
        `机器 ${conn.name} 的凭据解不开（MASTER_KEY 变了，或它的地址、跳板、跳板的地址被改过），请在机器设置里重新填写凭据`,
      );
    }
  }

  /** 机器的跳板，按顺序。跳板自己的 jump_hosts 不生效 */
  private async loadJumps(conn: Pick<ConnRow, 'jump_hosts'>): Promise<ConnRow[]> {
    const names = JSON.parse(conn.jump_hosts || '[]') as string[];
    return Promise.all(
      names.map(async (n) => {
        const j = await getConn(this.env, n);
        if (!j) throw new GwError(400, `跳板机器不存在: ${n}`);
        return j;
      }),
    );
  }

  /**
   * 到 host:port 的底层连接：第一跳走 TCP（network 非空时经这个 Workers VPC 网络），
   * 之后走上一跳 SSH 连接的 direct-tcpip 通道（network 不再起作用）
   */
  private async openStream(prev: Client | null, host: string, port: number, hop: HopTag, network?: string | null): Promise<Duplex> {
    if (!prev) {
      let via: Via | undefined;
      if (network) {
        const binding = networkBinding(this.env, network);
        if (!binding) {
          throw new GwError(502, `网络 ${network} 没有配置：wrangler.jsonc 的 vpc_networks 里没有这个绑定`, hopExtra(hop, host, port));
        }
        via = {
          binding,
          unreachable: () =>
            new GwError(
              502,
              `经网络 ${network} 连不上 ${host}:${port}：隧道那头连不上这个地址，或者隧道的连接器没在运行`,
              hopExtra(hop, host, port),
            ),
        };
      }
      return openTcp(host, port, TCP_TIMEOUT, via).catch((e: Error) => {
        if (e instanceof GwError) throw e;
        throw new GwError(
          502,
          network ? `经网络 ${network} 无法连接 ${host}:${port}: ${e.message}` : `无法连接 ${host}:${port}: ${e.message}`,
          hopExtra(hop, host, port),
        );
      });
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new GwError(504, `经跳板连接 ${host}:${port} 超时`, hopExtra(hop, host, port))),
        TCP_TIMEOUT,
      );
      try {
        prev.forwardOut('127.0.0.1', 0, host, port, (err, ch) => {
          clearTimeout(timer);
          if (err) {
            reject(new GwError(502, `跳板无法连接 ${host}:${port}: ${err.message}`, hopExtra(hop, host, port)));
          } else {
            resolve(ch as unknown as Duplex);
          }
        });
      } catch (e) {
        clearTimeout(timer);
        reject(new GwError(502, `跳板无法连接 ${host}:${port}: ${(e as Error).message}`, hopExtra(hop, host, port)));
      }
    });
  }

  /**
   * 在 sock 上握手并认证：主机公钥先和登记记录比对，通过之前不放出凭据。
   * hop 只影响报错：跳板写明是哪台，目标机为 null；直连（没有跳板）时为 undefined，报错不带这些字段。
   */
  private async handshake(
    sock: Duplex,
    conn: Pick<ConnRow, 'host' | 'port' | 'username'>,
    secret: Secret,
    hop: HopTag,
  ): Promise<{ client: Client; hostKey: { keyType: string; fingerprint: string } }> {
    let known: Awaited<ReturnType<typeof getKnownHosts>>;
    try {
      known = await getKnownHosts(this.env, conn.host, conn.port);
    } catch (e) {
      // 读登记记录失败时，调用方刚打开的流还没交给 ssh2，要在这里关掉
      sock.destroy();
      throw e;
    }
    const hp = conn.port === 22 ? conn.host : `[${conn.host}]:${conn.port}`;
    const extra = hopExtra(hop, conn.host, conn.port);
    const client = new Client();
    let problem: GwError | undefined;
    let hostKey: { keyType: string; fingerprint: string } | undefined;
    let authOffered = false;
    try {
      await new Promise<void>((resolve, reject) => {
        let settled = false;
        const settle = (err?: unknown) => {
          if (settled) return;
          settled = true;
          if (err) reject(problem ?? err);
          else resolve();
        };
        client.on('ready', () => settle());
        client.on('error', (err) => settle(err));
        client.on('close', () => settle(new Error('连接在握手完成前被关闭')));
        const cfg: ConnectConfig = {
          sock: sock as never,
          username: conn.username,
          readyTimeout: READY_TIMEOUT,
          keepaliveInterval: 15_000,
          keepaliveCountMax: 3,
          // 同步返回结果：ssh2 在处理服务端 NEWKEYS 之前就得到结论，认证不可能抢在校验前面
          hostVerifier: ((key: Buffer) => {
            const blob = new Uint8Array(key.buffer, key.byteOffset, key.byteLength);
            const type = keyTypeOf(blob);
            const fp = fingerprintOf(blob);
            const rec = known.find((k) => k.key_type === type);
            if (!rec) {
              problem = new GwError(
                412,
                typeof hop === 'string'
                  ? `跳板 ${hop}（${hp}） 的 ${type} 公钥尚未登记，收到的指纹: ${fp}。确认无误后执行 trust-host 登记`
                  : `主机 ${hp} 的 ${type} 公钥尚未登记，收到的指纹: ${fp}。确认无误后执行 trust-host 登记`,
                { fingerprint: fp, keyType: type, ...extra },
              );
              return false;
            }
            if (rec.fingerprint !== fp) {
              problem = new GwError(
                409,
                typeof hop === 'string'
                  ? `跳板 ${hop}（${hp}） 的 ${type} 公钥与登记记录不一致（登记: ${rec.fingerprint}，收到: ${fp}），可能是中间人攻击或服务器重装，已拒绝连接`
                  : `主机 ${hp} 的 ${type} 公钥与登记记录不一致（登记: ${rec.fingerprint}，收到: ${fp}），可能是中间人攻击或服务器重装，已拒绝连接`,
                { keyType: type, ...extra },
              );
              return false;
            }
            hostKey = { keyType: type, fingerprint: fp };
            return true;
          }) as never,
          // 第二道闸：主机校验通过之前不给出任何认证方式；每条连接只尝试一次自己的凭据
          authHandler: ((_methodsLeft: unknown, _partial: unknown, _cb: unknown) => {
            if (!hostKey) {
              problem ??= new GwError(502, '服务器在主机公钥校验完成前要求认证，已中止', extra);
              return false;
            }
            if (authOffered) return false;
            authOffered = true;
            return 'password' in secret ? 'password' : 'publickey';
          }) as never,
        };
        if (known.length) {
          cfg.algorithms = { serverHostKey: hostKeyAlgorithms(known.map((k) => k.key_type)) as never };
        }
        if ('password' in secret) cfg.password = secret.password;
        else {
          cfg.privateKey = secret.privateKey;
          if (secret.passphrase) cfg.passphrase = secret.passphrase;
        }
        try {
          client.connect(cfg);
        } catch (e) {
          settle(new GwError(400, `私钥无法解析: ${(e as Error).message}`, extra));
        }
      });
    } catch (e) {
      try {
        client.end();
      } catch {}
      sock.destroy();
      // 认证失败等 ssh2 原生错误：经跳板时补上是哪一跳
      if (!(e instanceof GwError) && hop !== undefined) {
        const f = toFail(e);
        throw new GwError(f.status, typeof hop === 'string' ? `跳板 ${hop}：${f.error}` : f.error, extra);
      }
      throw e;
    }
    client.removeAllListeners('ready');
    client.removeAllListeners('close');
    client.removeAllListeners('error');
    client.on('error', () => {});
    return { client, hostKey: hostKey! };
  }

  /**
   * 建立到机器的 SSH 连接：先依次登录各级跳板，再经最后一跳连目标机。
   * override：用指定凭据代替连接自己的（安装公钥后验证密钥登录、保存前测试时用）；
   * jumps：指定跳板（保存前测试时用），不传就按机器配置加载。
   */
  private async openSsh(
    conn: Pick<
      ConnRow,
      'name' | 'host' | 'port' | 'username' | 'network' | 'updated_at' | 'jump_hosts' | 'key_id' | 'secret_iv' | 'secret_ct'
    >,
    override?: Secret,
    jumps?: ConnRow[],
  ): Promise<Live> {
    const route = jumps ?? (await this.loadJumps(conn));
    const secret = override ?? (await this.resolveSecret(conn));
    const chain: Client[] = [];
    const endChain = () => {
      for (const c of chain.splice(0).reverse()) {
        try {
          c.end();
        } catch {}
      }
    };
    let final: { client: Client; hostKey: { keyType: string; fingerprint: string } };
    try {
      let prev: Client | null = null;
      for (const j of route) {
        // 先取凭据再开流：取凭据失败时不会留下没人关的 TCP 连接
        const hopSecret = await this.resolveSecret(j);
        const sock = await this.openStream(prev, j.host, j.port, j.name, j.network);
        const { client } = await this.handshake(sock, j, hopSecret, j.name);
        chain.push(client);
        prev = client;
      }
      const tag: HopTag = route.length ? null : undefined;
      const sock = await this.openStream(prev, conn.host, conn.port, tag, conn.network);
      final = await this.handshake(sock, conn, secret, tag);
    } catch (e) {
      endChain();
      throw e;
    }
    const live: Live = { client: final.client, version: conn.updated_at, dead: false, uses: 0, hostKey: final.hostKey };
    final.client.on('error', () => {
      live.dead = true;
    });
    final.client.on('close', () => {
      live.dead = true;
      if (this.live === live) this.live = undefined;
      endChain();
    });
    // 任何一级跳板断了，经过它的连接也就断了
    for (const c of chain) {
      c.on('close', () => {
        live.dead = true;
        try {
          final.client.end();
        } catch {}
      });
    }
    return live;
  }

  /** 取一条可用连接；fresh 时新建并在 release 时关闭（--no-cache，或重试时不打扰缓存连接） */
  private async acquire(conn: ConnRow, fresh: boolean): Promise<{ live: Live; reused: boolean; release: () => void }> {
    if (fresh) {
      const live = await this.openSsh(conn);
      return {
        live,
        reused: false,
        release: () => {
          try {
            live.client.end();
          } catch {}
        },
      };
    }
    // 缓存连接比本次读到的配置旧才换；比它新（本次请求读到了旧行）就继续用缓存的
    if (this.live && (this.live.dead || this.live.version < conn.updated_at)) this.closeLive();
    if (this.live) return { live: this.live, reused: this.live.uses > 0, release: () => {} };
    if (!this.connecting || this.connecting.version < conn.updated_at) {
      const promise = this.openSsh(conn);
      const entry = { version: conn.updated_at, promise };
      this.connecting = entry;
      promise.then(
        (l) => {
          if (this.connecting === entry) {
            this.connecting = undefined;
            this.closeLive();
            this.live = l;
          } else {
            l.client.end();
          }
        },
        () => {
          if (this.connecting === entry) this.connecting = undefined;
        },
      );
    }
    const live = await this.connecting.promise;
    return { live, reused: false, release: () => {} };
  }

  private async withChannel<T>(fn: () => Promise<T>): Promise<T> {
    while (this.channels >= MAX_CHANNELS) await new Promise<void>((r) => this.waiters.push(r));
    this.channels++;
    try {
      return await fn();
    } finally {
      this.channels--;
      this.waiters.shift()?.();
    }
  }

  /**
   * 在连接上执行 fn。复用的缓存连接打不开通道、且能确定远端没执行任何东西时，重试一次：
   * 缓存连接已断就重建；没断（比如 MaxSessions 满了）就用一条临时连接，不打断上面的其他命令。
   */
  private async withSession<T>(conn: ConnRow, noCache: boolean, fn: (live: Live) => Promise<T>): Promise<T> {
    let fresh = noCache;
    for (let attempt = 0; ; attempt++) {
      const { live, reused, release } = await this.acquire(conn, fresh);
      live.uses++;
      try {
        return await this.withChannel(() => fn(live));
      } catch (e) {
        if (e instanceof ChannelOpenError && e.safe && reused && attempt === 0) {
          if (live.dead) {
            if (this.live === live) this.closeLive();
          } else {
            fresh = true;
          }
          continue;
        }
        if (e instanceof ChannelOpenError) {
          throw new GwError(
            502,
            e.safe ? `打开 SSH 通道失败: ${e.message}` : `连接中断，无法确认命令是否已执行: ${e.message}`,
          );
        }
        throw e;
      } finally {
        release();
      }
    }
  }

  private sftpOf(live: Live): Promise<SFTPWrapper> {
    if (!live.sftp) {
      const p = new Promise<SFTPWrapper>((resolve, reject) => {
        try {
          live.client.sftp((err, sftp) => {
            if (err) return reject(new ChannelOpenError(err.message, true));
            const drop = () => {
              if (live.sftp === p) live.sftp = undefined;
            };
            sftp.on('close', drop);
            sftp.on('error', drop);
            resolve(sftp);
          });
        } catch (e) {
          reject(new ChannelOpenError((e as Error).message, true));
        }
      });
      live.sftp = p;
      p.catch(() => {
        if (live.sftp === p) live.sftp = undefined;
      });
    }
    return live.sftp;
  }

  /** 通用包装：检查 token 范围、计数、加载连接、错误转换、刷新空闲计时 */
  private async run<T>(p: CommonParams, fn: (conn: ConnRow) => Promise<T>): Promise<T | Fail> {
    const denied = scopeFail(p);
    if (denied) return denied;
    this.begin(p.cacheTtl);
    try {
      return await fn(await this.loadConn(p.connection));
    } catch (e) {
      return hideOutOfScopeHop(toFail(e), p.scope);
    } finally {
      await this.end();
    }
  }

  /** 文件类操作的包装：额外检查白名单 */
  private runFile<T>(p: CommonParams, fn: (conn: ConnRow) => Promise<T>): Promise<T | Fail> {
    return this.run(p, async (conn) => {
      assertFileAccess(conn, p.scope);
      return fn(conn);
    });
  }

  // ---------- exec ----------

  /**
   * 执行一条命令。带 priv 时执行的是 buildPrivilegedCommand(priv)（priv.command 就是 cmd、priv.pty 就是 pty），
   * 输出先经 PrivilegeFilter：它看到密码提示才让我们发密码，看到开始标记才放出命令的输出；没能开始执行时结果带 privilegeError。
   */
  private runExec(
    client: Client,
    cmd: string,
    pty: boolean,
    timeoutMs: number,
    priv?: PrivilegeSpec,
  ): Promise<ExecOk & { privilegeError?: PrivilegeError }> {
    return new Promise((resolve, reject) => {
      const opts = pty ? { pty: { term: 'xterm-256color', cols: 200, rows: 50 } } : {};
      try {
        client.exec(priv ? buildPrivilegedCommand(priv) : cmd, opts as never, (err, stream) => {
          // 只有服务端明确拒绝开通道（带 reason）时才能确定命令没发出去
          if (err) return reject(new ChannelOpenError(err.message, (err as { reason?: unknown }).reason !== undefined));
          const out = new Collector();
          const errOut = new Collector();
          let exitCode: number | null = null;
          let signal: string | undefined;
          let gotExit = false;
          let timedOut = false;
          let done = false;
          let privErr: PrivilegeError | undefined;
          let stdinEnded = false;
          // 不分配 PTY 时关闭 stdin，读 stdin 的命令能立即拿到 EOF
          const endStdin = () => {
            if (pty || stdinEnded) return;
            stdinEnded = true;
            try {
              stream.end();
            } catch {}
          };
          const filter = priv
            ? new PrivilegeFilter(priv, {
                // 密码只发一次，发完就关 stdin，之后再出提示也没有输入可读
                write: (d) => {
                  try {
                    stream.write(d);
                  } catch {}
                  endStdin();
                },
                started: endStdin,
                abort: (e) => {
                  privErr = e;
                  try {
                    stream.close();
                  } catch {}
                },
              })
            : null;
          const push = (c: Collector, u: Uint8Array) => {
            if (u.length) c.push(Buffer.from(u.buffer, u.byteOffset, u.byteLength));
          };
          const finish = () => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            clearTimeout(hardTimer);
            if (filter) {
              const rest = filter.finish(gotExit ? exitCode : null);
              push(out, rest.stdout);
              push(errOut, rest.stderr);
              privErr = rest.error ?? privErr;
            }
            resolve({
              ...(privErr ? { privilegeError: privErr } : {}),
              ok: true,
              exitCode,
              signal,
              timedOut,
              abnormal: !gotExit && !timedOut,
              truncated: out.truncated || errOut.truncated,
              stdout: out.text(),
              stderr: errOut.text(),
            });
          };
          const timer = setTimeout(() => {
            timedOut = true;
            try {
              stream.signal('KILL');
            } catch {}
            try {
              stream.close();
            } catch {}
          }, timeoutMs);
          // 远端不回应关闭时兜底
          const hardTimer = setTimeout(() => {
            timedOut = true;
            finish();
          }, timeoutMs + 5000);
          stream.on('data', (d: Buffer) => (filter ? push(out, filter.stdout(d)) : out.push(d)));
          stream.stderr.on('data', (d: Buffer) => (filter ? push(errOut, filter.stderr(d)) : errOut.push(d)));
          stream.on('exit', (code: number | null, sig?: string) => {
            gotExit = true;
            if (typeof code === 'number') exitCode = code;
            if (sig) signal = sig;
          });
          stream.on('close', finish);
          stream.on('error', () => {});
          // 提权且有密码时，等发完密码或确认命令已开始再关 stdin；其余情况立即关
          if (!priv || priv.password === null) endStdin();
        });
      } catch (e) {
        // 同步抛错（Not connected 等）时请求还没发出
        reject(new ChannelOpenError((e as Error).message, true));
      }
    });
  }

  /**
   * p.audit 是 Worker 执行前写下的那条审计记录（只由 Worker 按写入结果填，不取自请求内容）。
   * 带着它时，命令结束后在后台留存输出（设置页开了才存，见 execstore.ts）：不等它，也不影响返回的结果。
   */
  async exec(
    p: CommonParams & {
      command: string;
      directory?: string;
      timeoutMs?: number;
      pty?: boolean;
      privilege?: PrivilegeKind;
      audit?: { id: number; ts: number };
    },
  ): Promise<ExecOk | Fail> {
    const r = await this.runCommand(p);
    const audit = p.audit;
    if (r.ok && audit) {
      const job = this.outputQueue.then(() => recordExecOutput(this.env, p.connection, audit, r)).catch(() => {});
      this.outputQueue = job;
      this.ctx.waitUntil(job);
    }
    return r;
  }

  private runCommand(
    p: CommonParams & { command: string; directory?: string; timeoutMs?: number; pty?: boolean; privilege?: PrivilegeKind },
  ): Promise<ExecOk | Fail> {
    return this.run(p, async (conn) => {
      // 机器的名单和 token 的名单都要通过；提权时检查的也是用户写的命令本身
      const deny = checkCommand(conn, p.command, p.scope);
      if (deny) throw new GwError(403, deny);
      const cmd = withDirectory(p.directory, p.command);
      const pty = p.pty ?? conn.pty === 1;
      const timeout = Math.min(Math.max(p.timeoutMs ?? 30_000, 1), MAX_TTL);
      if (!p.privilege) {
        return this.withSession(conn, !!p.noCache, (live) => this.runExec(live.client, cmd, pty, timeout));
      }
      const who = await this.privilegeFor(conn, p.privilege);
      const once = (usePty: boolean) =>
        this.withSession(conn, !!p.noCache, (live) =>
          this.runExec(live.client, cmd, usePty, timeout, { ...who, command: cmd, pty: usePty, nonce: privNonce() }),
        );
      let r = await once(pty);
      // 远端要求终端（sudoers 的 requiretty 等）：分配 PTY 再试一次，这时密码经 PTY 输入
      if (r.privilegeError?.retryWithPty && !pty) r = await once(true);
      if (r.privilegeError) {
        const extra = { privilegeError: r.privilegeError.code };
        // 认不出的提示（二次验证等）会一直等到超时；连接断了也不是认证问题，分别报 504 / 502
        if (r.timedOut) throw new GwError(504, `提权阶段超时，没能开始执行命令：${r.privilegeError.message}`, extra);
        if (r.abnormal) throw new GwError(502, `提权阶段连接中断：${r.privilegeError.message}`, extra);
        throw new GwError(403, r.privilegeError.message, extra);
      }
      const { privilegeError: _, ...ok } = r;
      return ok;
    });
  }

  /** 提权的目标用户和要自动输入的密码 */
  private async privilegeFor(conn: ConnRow, kind: PrivilegeKind): Promise<Pick<PrivilegeSpec, 'kind' | 'user' | 'password'>> {
    if (conn.privilege_enabled !== 1) throw new GwError(403, '这台机器没有允许提权（sudo / su），请先在机器设置里打开');
    const user = (kind === 'sudo' ? conn.sudo_user : conn.su_user) ?? 'root';
    if (!isValidUnixUser(user)) throw new GwError(400, `提权目标用户名不合法: ${user}`);
    const saved =
      conn.priv_iv && conn.priv_ct
        ? await openPrivSecret(
            this.env,
            {
              name: conn.name,
              host: conn.host,
              port: conn.port,
              username: conn.username,
              network: conn.network,
              route: routeOf(await this.loadJumps(conn)),
            },
            conn.priv_iv,
            conn.priv_ct,
          ).catch(() => {
            throw new GwError(500, '保存的提权密码解不开（MASTER_KEY 变了，或地址、跳板、跳板的地址被改过），请在机器设置里重新填写');
          })
        : {};
    // 只用明确保存的提权密码，没有就是 sudo -n / 不输入。不拿登录密码顶替：
    // 输进 SSH 会话的密码，能在这台机器上执行命令的人都有办法截获（见 docs/security.md），登录密码不该这样暴露
    return { kind, user, password: (kind === 'sudo' ? saved.sudoPassword : saved.suPassword) ?? null };
  }

  // ---------- 主机公钥 ----------

  /**
   * 只做握手拿主机公钥，不向这台主机发送任何凭据。经跳板的机器先登录各级跳板（它们的指纹必须已登记），再读目标的。
   * jumps：显式给出前面的跳板（保存前登记某一级跳板时只走到它前一跳），默认按 conn.jump_hosts 加载。
   */
  private async probe(
    conn: Pick<ConnRow, 'host' | 'port' | 'username' | 'network' | 'jump_hosts'>,
    keyTypes?: string[],
    jumps?: ConnRow[],
  ): Promise<{ keyType: string; fingerprint: string }> {
    const algos = keyTypes?.length ? hostKeyAlgorithms(keyTypes) : undefined;
    if (keyTypes?.length && !algos?.length) throw new GwError(400, `不支持的公钥类型: ${keyTypes.join(', ')}`);
    const route = jumps ?? (await this.loadJumps(conn));
    const chain: Client[] = [];
    const endChain = () => {
      for (const c of chain.splice(0).reverse()) {
        try {
          c.end();
        } catch {}
      }
    };
    let sock: Duplex;
    try {
      let prev: Client | null = null;
      for (const j of route) {
        const hopSecret = await this.resolveSecret(j);
        const s = await this.openStream(prev, j.host, j.port, j.name, j.network);
        const { client } = await this.handshake(s, j, hopSecret, j.name);
        chain.push(client);
        prev = client;
      }
      sock = await this.openStream(prev, conn.host, conn.port, route.length ? null : undefined, conn.network);
    } catch (e) {
      endChain();
      throw e;
    }
    const client = new Client();
    return new Promise((resolve, reject) => {
      let got: { keyType: string; fingerprint: string } | undefined;
      let settled = false;
      const done = (err?: unknown) => {
        if (settled) return;
        settled = true;
        try {
          client.end();
        } catch {}
        sock.destroy();
        endChain();
        if (got) resolve(got);
        else reject(err ?? new GwError(502, '未收到主机公钥'));
      };
      client.on('error', done);
      client.on('close', () => done());
      client.on('ready', () => done());
      const cfg: ConnectConfig = {
        sock: sock as never,
        username: conn.username,
        readyTimeout: READY_TIMEOUT,
        hostVerifier: ((key: Buffer) => {
          const blob = new Uint8Array(key.buffer, key.byteOffset, key.byteLength);
          got = { keyType: keyTypeOf(blob), fingerprint: fingerprintOf(blob) };
          return false;
        }) as never,
        authHandler: (() => false) as never,
      };
      if (algos) cfg.algorithms = { serverHostKey: algos as never };
      try {
        client.connect(cfg);
      } catch (e) {
        done(new GwError(400, `握手参数错误: ${(e as Error).message}`));
      }
    });
  }

  async probeHostKey(p: CommonParams & { keyTypes?: string[] }) {
    return this.run(p, async (conn) => {
      const r = await this.probe(conn, p.keyTypes);
      const known = await getKnownHosts(this.env, conn.host, conn.port);
      const rec = known.find((k) => k.key_type === r.keyType);
      return {
        ok: true as const,
        host: conn.host,
        port: conn.port,
        ...r,
        registered: rec ? (rec.fingerprint === r.fingerprint ? 'match' : 'mismatch') : 'none',
      };
    });
  }

  /**
   * 登记主机公钥：指纹必须与握手公钥一致，已有记录不覆盖。
   * 额外限制：主机已经登记过公钥时，再登记别的类型必须用管理 token，
   * 防止中间人只出示一种未登记的类型、再借 API token 让助手“信任”它。
   */
  async trustHost(p: CommonParams & { fingerprint: string; keyType?: string; by: string; admin: boolean }) {
    return this.run(p, async (conn) => {
      if (p.keyType !== undefined && !isHostKeyType(p.keyType)) throw new GwError(400, `不支持的公钥类型: ${p.keyType}`);
      const r = await this.probe(conn, p.keyType ? [p.keyType] : undefined);
      if (r.fingerprint !== p.fingerprint) {
        // 不回显握手指纹：指纹只能从 412 报错或管理接口 probe 拿到，避免“报错拿指纹再提交”一步完成信任
        throw new GwError(400, '指纹与握手收到的主机公钥不一致，未登记');
      }
      const known = await getKnownHosts(this.env, conn.host, conn.port);
      const rec = known.find((k) => k.key_type === r.keyType);
      if (rec) {
        if (rec.fingerprint === r.fingerprint) return { ok: true as const, result: 'exists', ...r };
        throw new GwError(409, `已登记不同的 ${r.keyType} 公钥（${rec.fingerprint}），拒绝覆盖，请先调查`);
      }
      if (known.length > 0 && !p.admin) {
        throw new GwError(
          403,
          `该主机已登记 ${known.map((k) => k.key_type).join(', ')} 公钥，新增 ${r.keyType} 类型需要管理 token；如服务器换了密钥，请先由管理员核实`,
        );
      }
      const added = await addKnownHost(this.env, conn.host, conn.port, r.keyType, r.fingerprint, p.by);
      if (!added) {
        const again = (await getKnownHosts(this.env, conn.host, conn.port)).find((k) => k.key_type === r.keyType);
        if (again?.fingerprint !== r.fingerprint) throw new GwError(409, `并发登记冲突：已存在不同的 ${r.keyType} 公钥`);
        return { ok: true as const, result: 'exists', ...r };
      }
      return { ok: true as const, result: 'added', ...r };
    });
  }

  // ---------- 文件 ----------

  async fsStat(p: CommonParams & { path: string }) {
    return this.runFile(p, (conn) =>
      this.withSession(conn, !!p.noCache, async (live) => {
        const s = await this.sftpOf(live);
        const st = await lstat(s, p.path);
        if (!st) return { ok: true as const, type: 'missing' as const };
        const type = st.isSymbolicLink() ? 'symlink' : st.isDirectory() ? 'dir' : st.isFile() ? 'file' : 'other';
        return { ok: true as const, type, size: st.size, mtime: st.mtime };
      }),
    );
  }

  async fsMkdirp(p: CommonParams & { path: string }) {
    return this.runFile(p, (conn) =>
      this.withSession(conn, !!p.noCache, async (live) => {
        const s = await this.sftpOf(live);
        const parts = p.path.split('/').filter(Boolean);
        let cur = p.path.startsWith('/') ? '' : '.';
        for (const part of parts) {
          cur = cur === '' ? `/${part}` : `${cur}/${part}`;
          const st = await stat(s, cur);
          if (st && st.isDirectory()) continue;
          if (st) throw new GwError(400, `远端路径已存在且不是目录: ${cur}`);
          await mkdir(s, cur).catch(async (e) => {
            const again = await stat(s, cur);
            if (!again || !again.isDirectory()) throw e;
          });
        }
        return { ok: true as const };
      }),
    );
  }

  /** 递归列出目录：跳过符号链接，返回相对路径；拒绝含 / 或 NUL 的条目名（防止客户端被带出目标目录） */
  async fsWalk(p: CommonParams & { path: string }) {
    return this.runFile(p, (conn) =>
      this.withSession(conn, !!p.noCache, async (live) => {
        const s = await this.sftpOf(live);
        const root = await stat(s, p.path);
        if (!root) throw new GwError(404, `远端路径不存在: ${p.path}`);
        if (!root.isDirectory()) throw new GwError(400, `远端路径不是目录: ${p.path}`);
        const files: { path: string; size: number; mtime: number }[] = [];
        const dirs: string[] = [];
        const stack: string[] = [''];
        while (stack.length) {
          const rel = stack.pop()!;
          const abs = rel ? joinRemote(p.path, rel) : p.path;
          for (const ent of await readdir(s, abs)) {
            if (ent.filename === '.' || ent.filename === '..') continue;
            if (!ent.filename || ent.filename.includes('/') || ent.filename.includes('\0')) {
              throw new GwError(502, `远端返回了非法文件名: ${JSON.stringify(ent.filename)}`);
            }
            const childRel = rel ? `${rel}/${ent.filename}` : ent.filename;
            if (ent.attrs.isSymbolicLink()) continue;
            if (ent.attrs.isDirectory()) {
              dirs.push(childRel);
              stack.push(childRel);
            } else if (ent.attrs.isFile()) {
              files.push({ path: childRel, size: ent.attrs.size, mtime: ent.attrs.mtime });
            }
            if (files.length + dirs.length > MAX_WALK_ENTRIES) {
              throw new GwError(413, `目录条目超过 ${MAX_WALK_ENTRIES}，请缩小范围`);
            }
          }
        }
        return { ok: true as const, files, dirs };
      }),
    );
  }

  /**
   * 上传第一步：检查目标目录，按续传元数据决定从哪个偏移继续。
   * 临时文件是同目录下的 .<名字>.cfssh-part / .cfssh-meta；同一来源（fileId）才续传。
   */
  async uploadPrepare(p: CommonParams & { path: string; size: number; mtime: number; fileId: string; grant?: UploadGrant }) {
    const r = await this.runFile(p, (conn) =>
      this.withPathLock(p.path, () =>
        this.withSession(conn, !!p.noCache, async (live) => {
          const s = await this.sftpOf(live);
          const dir = remoteDirname(p.path);
          const dst = await stat(s, dir);
          if (!dst || !dst.isDirectory()) throw new GwError(400, `远端目录不存在或不可访问: ${dir}`);
          const target = await stat(s, p.path);
          if (target && target.isDirectory()) throw new GwError(400, `远端目标是目录: ${p.path}`);
          const { part, meta: metaPath } = tempPaths(p.path);
          const meta = await readMeta(s, metaPath);
          if (meta && meta.fileId === p.fileId && meta.size === p.size && meta.mtime === p.mtime) {
            const st = await lstat(s, part);
            if (st && st.isFile() && st.size >= meta.committed) {
              return { ok: true as const, offset: meta.committed, exists: !!target };
            }
          }
          await writeWholeFile(s, part, new Uint8Array(0));
          await writeMeta(s, metaPath, { v: 2, fileId: p.fileId, size: p.size, mtime: p.mtime, committed: 0 });
          return { ok: true as const, offset: 0, exists: !!target };
        }),
      ),
    );
    if (r.ok && p.grant) this.addUploadGrant(p.grant.id, p);
    return r;
  }

  private addUploadGrant(id: string, p: { path: string; fileId: string; size: number; mtime: number }) {
    const now = Date.now();
    for (const [k, g] of this.uploadGrants) if (now - g.at >= UPLOAD_GRANT_TTL) this.uploadGrants.delete(k);
    const key = `${id}\0${p.path}`;
    this.uploadGrants.delete(key);
    this.uploadGrants.set(key, { fileId: p.fileId, size: p.size, mtime: p.mtime, at: now });
    while (this.uploadGrants.size > UPLOAD_GRANT_MAX) this.uploadGrants.delete(this.uploadGrants.keys().next().value as string);
  }

  /** 分块属于这个令牌 prepare 过的上传就放行（顺便续期），否则按次数是否用完给 403 或 409 */
  private assertUploadGrant(grant: UploadGrant, p: { path: string; fileId: string; size: number; mtime: number }): void {
    const g = this.uploadGrants.get(`${grant.id}\0${p.path}`);
    const now = Date.now();
    if (g && g.fileId === p.fileId && g.size === p.size && g.mtime === p.mtime && now - g.at < UPLOAD_GRANT_TTL) {
      g.at = now;
      return;
    }
    if (grant.exhausted) throw new GwError(403, 'token 的使用次数已用完');
    throw new GwError(409, '这次上传没有登记（网关可能重启过），请重新 prepare', { expectedOffset: 0 });
  }

  /** 上传一个分块；final 时校验大小并原子替换目标文件 */
  async uploadChunk(
    p: CommonParams & { path: string; size: number; mtime: number; fileId: string; offset: number; final: boolean; grant?: UploadGrant },
    body: ReadableStream<Uint8Array> | null,
  ) {
    const r = await this.runFile(p, (conn) => {
      // 机器范围和文件接口的检查在 runFile 里先做（范围外照样 403），再看这次上传有没有登记
      if (p.grant) this.assertUploadGrant(p.grant, p);
      return this.withPathLock(p.path, () =>
        this.withSession(conn, !!p.noCache, async (live) => {
          const s = await this.sftpOf(live);
          const { part, meta: metaPath } = tempPaths(p.path);
          const meta = await readMeta(s, metaPath);
          if (!meta || meta.fileId !== p.fileId || meta.size !== p.size || meta.mtime !== p.mtime) {
            throw new GwError(409, '续传元数据不存在或已被其他上传替换，请重新 prepare', { expectedOffset: 0 });
          }
          if (meta.committed !== p.offset) {
            throw new GwError(409, `偏移不一致，应从 ${meta.committed} 继续`, { expectedOffset: meta.committed });
          }
          const pst = await lstat(s, part);
          if (!pst || !pst.isFile()) throw new GwError(409, '临时文件丢失，请重新 prepare', { expectedOffset: 0 });
          let pos = p.offset;
          if (body) {
            const h = await open(s, part, 'r+');
            try {
              pos = await pipelinedWrite(s, h, body, p.offset, p.size);
            } finally {
              await closeHandle(s, h).catch(() => {});
            }
          }
          if (pos !== meta.committed) await writeMeta(s, metaPath, { ...meta, committed: pos });
          if (p.final) {
            if (pos !== p.size) {
              throw new GwError(400, `上传未完成：已写入 ${pos}/${p.size} 字节`, { expectedOffset: pos });
            }
            const st = await lstat(s, part);
            if (!st || !st.isFile() || st.size !== p.size) {
              throw new GwError(
                500,
                st ? `临时文件大小校验失败：${st.size}/${p.size}` : `临时文件大小校验失败：不存在/${p.size}`,
              );
            }
            await renameOver(s, part, p.path);
            await unlink(s, metaPath).catch(() => {});
          }
          return { ok: true as const, offset: pos, done: p.final };
        }),
      );
    });
    if (r.ok && p.final && p.grant) this.uploadGrants.delete(`${p.grant.id}\0${p.path}`);
    return r;
  }

  /** 从 offset 开始下载；返回的流读完（或被取消）后才释放连接 */
  async download(p: CommonParams & { path: string; offset: number }) {
    const denied = scopeFail(p);
    if (denied) return denied;
    this.begin(p.cacheTtl);
    let handedOff = false;
    try {
      const conn = await this.loadConn(p.connection);
      assertFileAccess(conn, p.scope);
      let fresh = !!p.noCache;
      for (let attempt = 0; ; attempt++) {
        const { live, reused, release } = await this.acquire(conn, fresh);
        live.uses++;
        let s: SFTPWrapper;
        try {
          s = await this.sftpOf(live);
        } catch (e) {
          release();
          if (e instanceof ChannelOpenError && reused && attempt === 0) {
            if (live.dead) {
              if (this.live === live) this.closeLive();
            } else fresh = true;
            continue;
          }
          throw e instanceof ChannelOpenError ? new GwError(502, `打开 SFTP 失败: ${e.message}`) : e;
        }
        try {
          const st = await stat(s, p.path);
          if (!st) throw new GwError(404, `远端路径不存在: ${p.path}`);
          if (st.isDirectory()) throw new GwError(400, `远端路径是目录: ${p.path}，请用 --recursive`);
          if (!st.isFile()) throw new GwError(400, `远端路径不是普通文件: ${p.path}`);
          if (p.offset > st.size) throw new GwError(416, `续传偏移 ${p.offset} 超过文件大小 ${st.size}`);
          const h = await open(s, p.path, 'r');
          const body = pipelinedReadStream(s, h, p.offset, st.size, () => {
            release();
            this.end().catch(() => {});
          });
          handedOff = true;
          return { ok: true as const, size: st.size, mtime: st.mtime, body };
        } catch (e) {
          release();
          throw e;
        }
      }
    } catch (e) {
      return toFail(e);
    } finally {
      if (!handedOff) await this.end();
    }
  }

  /** MCP 用：读小文件 */
  async readFile(p: CommonParams & { path: string; maxBytes: number }) {
    return this.runFile(p, (conn) =>
      this.withSession(conn, !!p.noCache, async (live) => {
        const s = await this.sftpOf(live);
        const st = await stat(s, p.path);
        if (!st) throw new GwError(404, `远端路径不存在: ${p.path}`);
        if (!st.isFile()) throw new GwError(400, `远端路径不是普通文件: ${p.path}`);
        if (st.size > p.maxBytes) throw new GwError(413, `文件 ${st.size} 字节，超过上限 ${p.maxBytes}，请用 CLI 下载`);
        const data = await readSmallFile(s, p.path, st.size).catch((e) => {
          throw sftpError(e, p.path);
        });
        return { ok: true as const, size: st.size, data: new Uint8Array(data) };
      }),
    );
  }

  /** MCP 用：写小文件（排他创建随机名的临时文件，再原子替换） */
  async writeFile(p: CommonParams & { path: string; data: Uint8Array; overwrite: boolean }) {
    return this.runFile(p, (conn) =>
      this.withPathLock(p.path, () =>
        this.withSession(conn, !!p.noCache, async (live) => {
          const s = await this.sftpOf(live);
          const dir = remoteDirname(p.path);
          const dst = await stat(s, dir);
          if (!dst || !dst.isDirectory()) throw new GwError(400, `远端目录不存在或不可访问: ${dir}`);
          const target = await stat(s, p.path);
          if (target && target.isDirectory()) throw new GwError(400, `远端目标是目录: ${p.path}`);
          if (target && !p.overwrite) throw new GwError(409, `远端文件已存在: ${p.path}（需要 overwrite=true）`);
          const rand = [...crypto.getRandomValues(new Uint8Array(6))].map((b) => b.toString(16).padStart(2, '0')).join('');
          const tmp = `${tempPaths(p.path).part}.${rand}`;
          await writeWholeFile(s, tmp, p.data);
          try {
            await renameOver(s, tmp, p.path);
          } catch (e) {
            await unlink(s, tmp).catch(() => {});
            throw e;
          }
          return { ok: true as const, size: p.data.byteLength, overwritten: !!target };
        }),
      ),
    );
  }

  // ---------- 保存前测试 ----------

  /** 表单里的配置拼成一条临时连接，凭据按「新填的 → 密钥库 → 编辑中的机器保存的」顺序取。不写 D1 */
  private async draftRoute(p: DraftParams): Promise<{ conn: ConnRow; secret: Secret; jumps: ConnRow[] }> {
    if (p.jumpHosts.includes(p.existing ?? p.name)) throw new GwError(400, '跳板不能是这台机器自己');
    let secret: Secret;
    if (p.secret) secret = p.secret;
    else if (p.keyId) {
      if (!(await getKey(this.env, p.keyId))) throw new GwError(400, `密钥不存在: ${p.keyId}`);
      secret = await this.resolveSecret({
        key_id: p.keyId,
        name: '',
        host: '',
        port: 0,
        username: '',
        network: null,
        secret_iv: '',
        secret_ct: '',
        jump_hosts: '[]',
      });
    } else if (p.existing) {
      const row = await getConn(this.env, p.existing);
      if (!row) throw new GwError(404, `连接不存在: ${p.existing}`);
      // 沿用已存的密码或私钥时，目标和路线都必须和保存的一样，否则就是把凭据带去别处试
      if (
        !row.key_id &&
        (row.host !== p.host ||
          row.port !== p.port ||
          row.username !== p.username ||
          (row.network ?? null) !== p.network ||
          row.jump_hosts !== JSON.stringify(p.jumpHosts))
      ) {
        throw new GwError(400, '修改 host、port、username、网络或跳板时必须重新提供 password 或 privateKey');
      }
      secret = await this.resolveSecret(row);
    } else {
      throw new GwError(400, '新连接必须提供 password、privateKey 或 keyId');
    }
    const jumps = await this.loadJumps({ jump_hosts: JSON.stringify(p.jumpHosts) });
    const conn = {
      name: p.name,
      host: p.host,
      port: p.port,
      username: p.username,
      network: p.network,
      jump_hosts: JSON.stringify(p.jumpHosts),
      updated_at: 0,
      key_id: null,
      secret_iv: '',
      secret_ct: '',
    } as unknown as ConnRow;
    return { conn, secret, jumps };
  }

  /** 保存前测试登录：Worker 每次用 newUniqueId 开一个一次性实例来调，不缓存连接 */
  async testDraft(p: DraftParams) {
    try {
      const { conn, secret, jumps } = await this.draftRoute(p);
      const t0 = Date.now();
      const live = await this.openSsh(conn, secret, jumps);
      const latencyMs = Date.now() - t0;
      try {
        live.client.end();
      } catch {}
      return {
        ok: true as const,
        latencyMs,
        ...live.hostKey,
        route: [
          ...jumps.map((j) => ({ name: j.name, host: j.host, port: j.port })),
          { name: p.name || null, host: p.host, port: p.port },
        ],
      };
    } catch (e) {
      return toFail(e);
    }
  }

  /** 保存前登记路线上某一跳的主机公钥：沿路线重新握手，指纹必须一致，已有记录不覆盖 */
  async trustDraft(
    p: DraftParams & { trust: { host: string; port: number; fingerprint: string; keyType?: string }; by: string },
  ) {
    try {
      const { host, port, fingerprint, keyType } = p.trust;
      if (keyType !== undefined && !isHostKeyType(keyType)) throw new GwError(400, `不支持的公钥类型: ${keyType}`);
      const { conn, jumps } = await this.draftRoute(p);
      const route = [...jumps, conn];
      const idx = route.findIndex((r) => r.host === host && r.port === port);
      if (idx < 0) throw new GwError(400, `${host}:${port} 不在这条路线上`);
      const r = await this.probe(route[idx], keyType ? [keyType] : undefined, jumps.slice(0, idx));
      if (r.fingerprint !== fingerprint) throw new GwError(400, '指纹与握手收到的主机公钥不一致，未登记');
      const rec = (await getKnownHosts(this.env, host, port)).find((k) => k.key_type === r.keyType);
      if (rec) {
        if (rec.fingerprint === r.fingerprint) return { ok: true as const, result: 'exists', host, port, ...r };
        throw new GwError(409, `已登记不同的 ${r.keyType} 公钥（${rec.fingerprint}），拒绝覆盖，请先调查`);
      }
      if (!(await addKnownHost(this.env, host, port, r.keyType, r.fingerprint, p.by))) {
        const again = (await getKnownHosts(this.env, host, port)).find((k) => k.key_type === r.keyType);
        if (again?.fingerprint !== r.fingerprint) throw new GwError(409, `并发登记冲突：已存在不同的 ${r.keyType} 公钥`);
        return { ok: true as const, result: 'exists', host, port, ...r };
      }
      return { ok: true as const, result: 'added', host, port, ...r };
    } catch (e) {
      return toFail(e);
    }
  }

  // ---------- 密钥库 ----------

  /**
   * 生成或解析密钥库的私钥并加密。Worker 每次用 newUniqueId 开一个一次性实例来调，不碰连接状态，也不写存储。
   * 放在 DO 里是因为 RSA 生成、带口令私钥的 bcrypt 要几十到几百毫秒 CPU：
   * 免费版 Worker 每个请求只有 10ms，DO 有 30 秒。网关生成的私钥只以密文离开这里。
   */
  async prepareKey(id: string, req: KeyRequest): Promise<({ ok: true } & PreparedKey) | Fail> {
    try {
      return { ok: true, ...(await prepareKeySecret(this.env, id, req)) };
    } catch (e) {
      if (e instanceof KeyInputError) return { ok: false, status: 400, error: e.message };
      throw e;
    }
  }

  /**
   * 取出留存的 exec 输出：解密、解压、拼成 JSON 都在这里做，Worker 原样转交。
   * 和 prepareKey 一样由 Worker 用 newUniqueId 开一次性实例来调，不碰连接状态，也不写存储。
   */
  async readExecOutput(row: { id: number; ts: number; connection: string }): Promise<{ ok: true; body: Uint8Array } | Fail> {
    return loadExecOutput(this.env, row);
  }

  /**
   * 列出一段终端录像有几块、多大：只列 R2 里的对象，不读内容。同样由 Worker 开一次性实例来调。
   */
  async listRecording(row: { id: number; ts: number }): Promise<{ ok: true; chunks: number; bytes: number } | Fail> {
    return listRecording(this.env, row);
  }

  /**
   * 取出终端录像的一块：解密在这里做，不解压，返回 gzip 字节，Worker 原样转交给浏览器。
   */
  async readRecordingChunk(
    row: { id: number; ts: number; connection: string },
    seq: number,
  ): Promise<{ ok: true; body: Uint8Array } | Fail> {
    return loadRecordingChunk(this.env, row, seq);
  }

  // ---------- 测试连接 / 安装公钥 ----------

  /** 用一条临时连接完成握手和认证后立即断开，不执行命令 */
  async testConnection(p: CommonParams) {
    return this.run(p, async (conn) => {
      const t0 = Date.now();
      const live = await this.openSsh(conn);
      const latencyMs = Date.now() - t0;
      try {
        live.client.end();
      } catch {}
      return { ok: true as const, latencyMs, ...live.hostKey };
    });
  }

  /**
   * 用连接现有的凭据登录，把密钥库里的公钥追加到 ~/.ssh/authorized_keys（已有则跳过），
   * 再用这把密钥单独登录一次验证。只供管理接口调用，不受命令黑白名单限制。
   */
  async installKey(p: CommonParams & { keyId: string }) {
    return this.run(p, async (conn) => {
      const key = await getKey(this.env, p.keyId);
      if (!key) throw new GwError(404, `密钥不存在: ${p.keyId}`);
      const [type, b64] = key.public_key.split(' ');
      const script = [
        'umask 077',
        'mkdir -p "$HOME/.ssh" || exit 1',
        'f="$HOME/.ssh/authorized_keys"',
        // 注释掉的同一把公钥不算已安装
        `if [ -f "$f" ] && grep -v '^[[:space:]]*#' "$f" | grep -qF -- ${shQuote(`${type} ${b64}`)}; then echo exists; exit 0; fi`,
        `if [ -s "$f" ] && [ -n "$(tail -c 1 "$f")" ]; then printf '\\n' >> "$f" || exit 1; fi`,
        `printf '%s\\n' ${shQuote(key.public_key)} >> "$f" || exit 1`,
        'echo added',
      ].join('; ');
      // 用 sh 执行，不依赖用户的登录 shell 是不是 POSIX 兼容；写成一行，csh 也能正确传参
      const r = await this.withSession(conn, true, (live) =>
        this.runExec(live.client, `sh -c ${shQuote(script)}`, false, 30_000),
      );
      const result = r.stdout.trim().split('\n').pop();
      if (r.exitCode !== 0 || (result !== 'added' && result !== 'exists')) {
        const why = (r.stderr || r.stdout).trim().slice(0, 500) || (r.timedOut ? '超时' : '无输出');
        throw new GwError(
          502,
          r.exitCode !== null
            ? `写入 authorized_keys 失败（退出码 ${r.exitCode}）: ${why}`
            : `写入 authorized_keys 失败（退出码 无）: ${why}`,
        );
      }
      let secret: Secret;
      try {
        secret = await openKeySecret(this.env, key.id, key.secret_iv, key.secret_ct);
      } catch {
        throw new GwError(500, '密钥解密失败（MASTER_KEY 变更，或密钥记录被改动过）');
      }
      try {
        const v = await this.openSsh(conn, secret);
        try {
          v.client.end();
        } catch {}
      } catch (e) {
        const f = toFail(e);
        throw new GwError(
          502,
          result === 'added'
            ? `公钥已写入 authorized_keys（新增），但用这把密钥登录失败：${f.error}。登录方式未切换`
            : `公钥已写入 authorized_keys（原本就有），但用这把密钥登录失败：${f.error}。登录方式未切换`,
          { installed: result },
        );
      }
      return { ok: true as const, installed: result, verified: true as const };
    });
  }

  // ---------- 交互式终端（WebSocket） ----------

  /** 票据随机数只能用一次。DO 的存储操作期间不会处理其他事件，所以“查-写”是原子的 */
  private async consumeNonce(nonce: string, exp: number): Promise<boolean> {
    const key = `ticket:${nonce}`;
    const all = await this.ctx.storage.list<number>({ prefix: 'ticket:' });
    if (all.has(key)) return false;
    const now = Date.now();
    const stale = [...all].filter(([, e]) => e < now).map(([k]) => k);
    if (stale.length) await this.ctx.storage.delete(stale.slice(0, 128));
    await this.ctx.storage.put(key, exp);
    return true;
  }

  /** 只由 Worker 转发调用（DO 不能从外部直接访问），票据签名和有效期已在 Worker 校验过 */
  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname !== '/shell' || (req.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') {
      return new Response('Not Found', { status: 404 });
    }
    const h = req.headers;
    const name = h.get('x-cfssh-connection') || '';
    const nonce = h.get('x-cfssh-nonce') || '';
    const exp = Number(h.get('x-cfssh-exp'));
    const auditId = Number(h.get('x-cfssh-audit'));
    const auditTs = Number(h.get('x-cfssh-audit-ts'));
    let actor = 'unknown';
    try {
      actor = decodeURIComponent(h.get('x-cfssh-actor') || '') || actor;
    } catch {}
    const cols = Number(h.get('x-cfssh-cols')) || 80;
    const rows = Number(h.get('x-cfssh-rows')) || 24;
    const lang: Lang = h.get('x-cfssh-lang') === 'en' ? 'en' : 'zh';
    if (!nonce || !Number.isFinite(exp) || exp < Date.now()) return Response.json({ error: '票据已过期' }, { status: 401 });
    if (!(await this.consumeNonce(nonce, exp))) return Response.json({ error: '票据已使用过' }, { status: 401 });
    const conn = await getConn(this.env, name);
    if (!conn) return Response.json({ error: `连接不存在: ${name}` }, { status: 404 });
    if (this.shells >= MAX_SHELLS) {
      return Response.json({ error: `该连接已打开 ${MAX_SHELLS} 个终端，请先关闭一些` }, { status: 429 });
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();
    this.shells++;
    void this.runShell(server, conn, cols, rows, { id: auditId, ts: auditTs }, actor, lang);
    return new Response(null, { status: 101, webSocket: client });
  }

  private async runShell(
    ws: WebSocket,
    conn: ConnRow,
    cols: number,
    rows: number,
    shellAudit: { id: number; ts: number },
    actor: string,
    lang: Lang,
  ) {
    const auditId = shellAudit.id;
    const t0 = Date.now();
    let lastSeen = t0;
    let live: Live | undefined;
    let stream: ClientChannel | undefined;
    let exit: { code: number | null; signal: string | null } | undefined;
    let bytesIn = 0;
    let bytesOut = 0;
    let done = false;
    const pending: Buffer[] = [];
    let pendingBytes = 0;
    // 录像（设置页开了才有）：只录输出、窗口大小变化和退出。它出任何问题都只影响录像，终端照常：
    // 不走下面的 guard（那条路会断开终端），写 R2 也不等
    let rec: Recorder | undefined;
    const recorded = (fn: (r: Recorder) => void) => {
      if (!rec) return;
      try {
        fn(rec);
      } catch (err) {
        console.error('shell recording crashed', conn.name, (err as Error)?.message);
      }
    };

    // 命令审计：回车提交的每一行打码后写成 shell.cmd 子记录。写不进去就断开终端（fail-closed）
    const cmdQueue: CmdRecord[] = [];
    let cmdCount = 0;
    let flushing: Promise<void> | null = null;
    let flushTimer: ReturnType<typeof setTimeout> | undefined;
    let settleTimer: ReturnType<typeof setTimeout> | undefined;
    const inDec = new TextDecoder();
    const outDec = new TextDecoder();
    const flushCmds = async () => {
      while (cmdQueue.length) {
        const batch = cmdQueue.splice(0, 50);
        await insertShellCommands(
          this.env,
          auditId,
          actor,
          conn.name,
          batch.map((r) => ({ ts: r.ts, kind: r.kind, text: redactCommand(r.text) })),
        );
      }
    };
    const runFlush = () => {
      flushTimer = undefined;
      if (flushing || done) return;
      flushing = flushCmds()
        .catch((err) => {
          console.error('shell command audit failed', conn.name, (err as Error)?.message);
          sendJson({ t: 'error', status: 503, error: '命令审计写入失败，终端已断开' });
          const reason = '命令审计写入失败';
          finish(`error 503: ${reason}`, 1011, 'audit failed');
        })
        .finally(() => {
          flushing = null;
          if (cmdQueue.length && !done) flushTimer = setTimeout(runFlush, 500);
        });
    };
    const auditor = new TermAuditor((r) => {
      cmdQueue.push(r);
      cmdCount++;
      if (!flushTimer && !flushing && !done) flushTimer = setTimeout(runFlush, 500);
    });
    const armSettle = () => {
      if (settleTimer || !auditor.waiting) return;
      settleTimer = setTimeout(() => {
        settleTimer = undefined;
        guard(() => auditor.tick());
        armSettle();
      }, SETTLE_MS + 50);
    };
    /** 命令还原出错也按审计失败处理，断开终端 */
    const guard = (fn: () => void) => {
      if (done) return;
      try {
        fn();
      } catch (err) {
        console.error('shell command audit crashed', conn.name, (err as Error)?.stack);
        sendJson({ t: 'error', status: 500, error: '命令审计出错，终端已断开' });
        const reason = '命令审计出错';
        finish(`error 500: ${reason}`, 1011, 'audit failed');
      }
    };
    const finishAudit = async (outcome: string) => {
      clearTimeout(flushTimer);
      clearTimeout(settleTimer);
      let note = '';
      try {
        auditor.close();
        if (flushing) await flushing;
        await flushCmds();
      } catch (err) {
        note = ' cmd-audit-failed';
        console.error('shell command audit failed', conn.name, (err as Error)?.message);
      }
      await auditFinish(this.env, auditId, `${outcome} in=${bytesIn} out=${bytesOut} cmds=${cmdCount}${note}`, Date.now() - t0);
    };

    const sendJson = (m: Record<string, unknown>) => {
      if (typeof m.error === 'string') m = { ...m, error: localize(m.error, lang) };
      try {
        ws.send(JSON.stringify(m));
      } catch {}
    };
    const finish = (outcome: string, code = 1000, reason = '') => {
      if (done) return;
      done = true;
      this.shells = Math.max(0, this.shells - 1);
      this.shellClosers.delete(kill);
      clearInterval(watchdog);
      try {
        stream?.close();
      } catch {}
      try {
        live?.client.end();
      } catch {}
      try {
        ws.close(code, reason);
      } catch {}
      void finishAudit(outcome);
      // 录像收尾：记下退出码（没有就是空串），写完最后一块、标记好。不等它
      recorded((r) => this.ctx.waitUntil(r.end(exit ? (exit.code !== null ? String(exit.code) : (exit.signal ?? '')) : '')));
    };
    const exitOutcome = () => (exit ? `exit=${exit.code ?? exit.signal ?? '?'}` : '');
    const kill = () => {
      sendJson({ t: 'error', status: 410, error: '管理员修改或删除了这台机器的配置（或主机公钥记录），终端已断开' });
      finish('closed by admin', 1000, 'closed by admin');
    };
    this.shellClosers.add(kill);
    const watchdog = setInterval(() => {
      const now = Date.now();
      if (now - lastSeen > SHELL_CLIENT_IDLE) finish('client heartbeat timeout', 1001, 'heartbeat timeout');
      else if (now - t0 > SHELL_MAX_DURATION) {
        sendJson({ t: 'error', status: 408, error: '终端会话超过最长时长（12 小时），已断开' });
        finish('max duration', 1000, 'max duration');
      }
    }, 15_000);

    const write = (b: Buffer) => {
      if (!stream && pendingBytes + b.length > SHELL_MAX_INPUT) return;
      // 先记再发：还原命令时按发给远端的字节算，不区分 i 和 b 两种消息
      guard(() => auditor.input(inDec.decode(b, { stream: true })));
      if (done) return;
      armSettle();
      bytesIn += b.length;
      if (stream) stream.write(b);
      else {
        pending.push(b);
        pendingBytes += b.length;
      }
    };
    ws.addEventListener('message', (ev) => {
      lastSeen = Date.now();
      if (done || typeof ev.data !== 'string' || ev.data.length > SHELL_MAX_INPUT) return;
      let m: Record<string, unknown>;
      try {
        m = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (!m || typeof m !== 'object') return;
      if (m.t === 'i' && typeof m.d === 'string') write(Buffer.from(m.d, 'utf8'));
      else if (m.t === 'b' && typeof m.d === 'string') write(Buffer.from(m.d, 'latin1'));
      else if (m.t === 'r') {
        const c = Number(m.c);
        const r = Number(m.r);
        if (Number.isInteger(c) && Number.isInteger(r) && c >= 10 && c <= 500 && r >= 5 && r <= 200) {
          cols = c;
          rows = r;
          try {
            stream?.setWindow(rows, cols, 0, 0);
          } catch {}
          // 远端的窗口真的变了才记（shell 还没开时 setWindow 没有生效）
          if (stream) recorded((x) => x.resize(c, r));
        }
      } else if (m.t === 'p') sendJson({ t: 'p' });
    });
    ws.addEventListener('close', () => finish(exitOutcome() || 'closed by client'));
    ws.addEventListener('error', () => finish('websocket error', 1011));

    try {
      // 要不要录像只在这里问一次（连 SSH 的同时读设置，不耽误连接）。读不到就不录
      const wantRecording = recordingWanted(this.env);
      live = await this.openSsh(conn);
      if (done) {
        live.client.end();
        return;
      }
      const l = live;
      l.client.on('close', () => finish(exitOutcome() || 'ssh connection closed'));
      const recordingOn = await wantRecording;
      if (done) return;
      // 开 shell 时的窗口大小：录像的头里写它
      const opened = { cols, rows };
      stream = await new Promise<ClientChannel>((resolve, reject) => {
        try {
          // 和 OpenSSH 客户端的 SendEnv 一样传 UTF-8 区域设置（xterm.js 只认 UTF-8），服务端没有 AcceptEnv 时会忽略
          l.client.shell(
            { term: 'xterm-256color', ...opened },
            { env: { LANG: 'C.UTF-8', COLORTERM: 'truecolor' } },
            (err, s) => (err ? reject(err) : resolve(s)),
          );
        } catch (e) {
          reject(e);
        }
      });
      if (done) return;
      const s = stream;
      if (recordingOn) {
        try {
          rec = startRecording(this.env, {
            connection: conn.name,
            shell: shellAudit,
            ...opened,
            // 录像中途停了（超上限或写失败）：告诉网页，终端照常
            stopped: (reason) => {
              if (!done) sendJson({ t: 'rec', on: false, reason });
            },
          });
        } catch (err) {
          // 录制器起不来就不录，终端照常
          console.error('shell recording not started', conn.name, (err as Error)?.message);
        }
      }
      let windowStart = Date.now();
      let windowBytes = 0;
      let paused = false;
      const buffered = () => ws.bufferedAmount ?? 0;
      const resumeWhenDrained = () => {
        if (done) return;
        if (buffered() > SHELL_BUFFER_LOW) {
          setTimeout(resumeWhenDrained, 100);
          return;
        }
        paused = false;
        windowStart = Date.now();
        windowBytes = 0;
        s.resume();
        s.stderr.resume();
      };
      // 暂停读取后 SSH 窗口不再扩大，远端进程会被阻塞，直到恢复
      const pauseFor = (ms: number) => {
        if (paused) return;
        paused = true;
        s.pause();
        s.stderr.pause();
        setTimeout(resumeWhenDrained, ms);
      };
      const out = (d: Buffer) => {
        bytesOut += d.length;
        guard(() => auditor.output(outDec.decode(d, { stream: true })));
        try {
          ws.send(new Uint8Array(d));
        } catch {}
        recorded((r) => r.output(d));
        const now = Date.now();
        if (now - windowStart >= 1000) {
          windowStart = now;
          windowBytes = 0;
        }
        windowBytes += d.length;
        if (windowBytes >= SHELL_MAX_RATE) pauseFor(Math.max(50, 1000 - (now - windowStart)));
        else if (buffered() > SHELL_BUFFER_HIGH) pauseFor(100);
      };
      stream.on('data', out);
      stream.stderr.on('data', out);
      stream.on('exit', (code: number | null, signal?: string) => {
        exit = { code: typeof code === 'number' ? code : null, signal: signal ?? null };
      });
      stream.on('close', () => {
        sendJson({ t: 'exit', code: exit?.code ?? null, signal: exit?.signal ?? null });
        finish(exitOutcome() || 'shell closed');
      });
      stream.on('error', () => {});
      // 开着录像时先告诉网页，终端顶栏据此显示「录像中」
      if (rec) sendJson({ t: 'rec', on: true });
      sendJson({ t: 'ready' });
      for (const b of pending.splice(0)) stream.write(b);
    } catch (e) {
      const f = toFail(e);
      sendJson({ t: 'error', status: f.status, error: f.error, fingerprint: f.fingerprint, keyType: f.keyType });
      finish(`error ${f.status}: ${f.error}`, 1011, 'ssh error');
    }
  }

  /** 关闭缓存连接（相当于 stop-daemon）。shells 为真时连同打开中的交互式终端一起关闭 */
  async closeSession(p: { shells?: boolean } = {}) {
    const had = !!this.live;
    // 正在按旧配置建立的连接也作废：建好后不进缓存，直接断开（见 getLive 里 connecting !== entry 的分支）
    this.connecting = undefined;
    this.closeLive();
    if (p.shells) for (const kill of [...this.shellClosers]) kill();
    return { ok: true as const, closed: had };
  }
}
