import { localize, type Lang } from './i18n';
import { DurableObject } from 'cloudflare:workers';
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import type { Duplex } from 'node:stream';
import { Client, type ClientChannel, type ConnectConfig, type SFTPWrapper } from 'ssh2';
import type { ConnRow, Env, Fail, Secret } from './env';
import {
  addKnownHost,
  auditFinish,
  auditFinishStarted,
  auditFinishStrict,
  getConn,
  getKey,
  getKnownHosts,
  insertShellCommands,
  listHostCas,
  refreshRunOfStep,
  saveSysinfo,
} from './db';
import { b64decode, openKeySecret, openPrivSecret, openSecret, routeOf } from './crypto';
import { checkCommand, machinePolicy, shQuote, withDirectory } from './policy';
import { type TokenScope, fileAccessDenied, scopeDenied } from './scope';
import { redactCommand } from './redact';
import { baseActor } from './overview';
import { SETTLE_MS, TermAuditor, type CmdRecord } from './termaudit';
import { HOST_KEY_TYPES, fingerprintOf, hostKeyAlgorithms, isHostKeyType, keyTypeOf } from './hostkey';
import { KEX_ALGORITHMS, negotiatedKex } from './algorithms';
import {
  HOST_CERT_ALGORITHMS,
  type HostCa,
  type SshCert,
  casFor,
  certifiedKey,
  checkHostCert,
  isCertType,
  parseCert,
  signUserCert,
} from './sshcert';
import { type Via, openTcp } from './ssh/socket';
import { networkBinding } from './network';
import { KeyInputError, type KeyRequest, type PreparedKey, generateKey, prepareKeySecret } from './keys';
import { loadExecOutput, recordExecOutput } from './execstore';
import { JOB_READ_MAX, JOB_TIMEOUT_DEFAULT, JOB_TIMEOUT_MAX, type JobState, JobStream } from './jobbuf';
import { ARCH_COMMAND, OS_RELEASE_MAX, OS_RELEASE_PATHS, type OsInfo, type SysInfo, parseArch, parseOsRelease } from './sysinfo';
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
  chmod,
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
/** 读系统信息时 uname -m 最多等多久 */
const SYSINFO_TIMEOUT = 10_000;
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
  /** 握手时校验通过的主机公钥；hostCa 是凭主机证书认的（签发证书的主机 CA 名字） */
  hostKey?: HostKeySeen;
}

/** kex 是这次握手协商出的密钥交换算法 */
type HostKeySeen = { keyType: string; fingerprint: string; hostCa?: string; kex?: string };

/**
 * 登录用的凭据：保存的密码或私钥；或者用密钥库的密钥签好的短期证书
 * （certKey 是给 ssh2 的带证书私钥，见 sshcert.ts 的 certifiedKey）
 */
type AuthSecret = Secret | { certKey: unknown };

/** 用户证书的有效期：从签发前 1 分钟（容忍时钟偏差）到签发后 5 分钟。只在登录那一下核对，连接建好后不受影响 */
const USER_CERT_SKEW = 60;
const USER_CERT_TTL = 300;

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
  /** 用密钥库的密钥签发短期证书登录；undefined 是沿用编辑中的机器的设置 */
  keyCert?: boolean;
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

/**
 * 给远端命令发 KILL（RFC 4254 的 signal 请求，OpenSSH 对命令所在的进程组 killpg）。
 * ssh2 的 stream.signal() 在 stdin 关了（end）之后什么都不发，而不分配 PTY 的命令一开始就关了 stdin，
 * 所以直接用底层的 protocol.signal 发（ssh2 的私有接口，升级 ssh2 时要核对）。通道已经关了就不发
 */
function sendKill(stream: ClientChannel) {
  const ch = stream as unknown as {
    outgoing?: { id: number; state: string };
    _client?: { _protocol?: { signal(id: number, name: string): void } };
  };
  const state = ch.outgoing?.state;
  // eof：只是我们这边不再发数据（关了 stdin），通道还开着，照样能发请求
  if (ch.outgoing && (state === 'open' || state === 'eof')) ch._client?._protocol?.signal(ch.outgoing.id, 'KILL');
}

/** expectSha256 核对版本时最多读多大的远端文件 */
const VERSION_CHECK_MAX = 8 * 1024 * 1024;

function sha256Hex(data: Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

/** 一路输出收在哪：exec 用 Collector，后台命令用 JobStream */
interface Sink {
  push(b: Buffer): void;
  truncated: boolean;
  text(): string;
}

/** 后台命令接到 runExec 上的钩子 */
interface ExecHooks {
  out: Sink;
  err: Sink;
  /** 命令开始执行了：不提权时是通道打开的时候，提权时是看到开始标记的时候 */
  started(): void;
  /** 通道打开后给出停掉命令的办法 */
  onStream(kill: () => void): void;
}

/** 存储里的后台命令登记：审计记录的 id 和开始时间；命令结束了但结果没写进审计时，连结果一起记着 */
interface JobMark {
  id: number;
  ts: number;
  outcome?: string;
  durationMs?: number;
}

/** 一条后台命令（见 SshSession.startJob）。只放内存：实例重启后就没了 */
interface Job {
  id: string;
  /** 开这条命令的身份：取输出、停止只认它 */
  owner: string;
  connection: string;
  /** Worker 写下的 started 审计记录，命令结束时补上结果 */
  audit: { id: number; ts: number };
  out: JobStream;
  err: JobStream;
  startedAt: number;
  state: JobState;
  exitCode: number | null;
  signal?: string;
  endedAt?: number;
  stopRequested: boolean;
  /** 被网关收权停掉的：管理员改了机器配置、删了机器、撤了主机信任、强制断开，或者开它的令牌被吊销、改了范围 */
  revoked?: boolean;
  /** 结果没写进审计（D1 当时写不进去），登记还留着，等 recoverJobs 接着补 */
  auditLost?: boolean;
  kill?: () => void;
  /** 等新输出（长轮询）、等结束的 */
  waiters: Set<() => void>;
}

export interface JobView {
  ok: true;
  job: string;
  state: JobState;
  /** 正常退出时的退出码，其余情况是 null */
  exitCode: number | null;
  signal?: string;
  durationMs: number;
  stdout: string;
  stderr: string;
  /** 下次从这里接着取 */
  stdoutOffset: number;
  stderrOffset: number;
  /** 到现在一共输出了多少字节 */
  stdoutTotal: number;
  stderrTotal: number;
  /** 要的那一段有多少字节已经丢掉了（每路只留最近 1 MiB） */
  stdoutSkipped: number;
  stderrSkipped: number;
  /** 还有没取完的输出，马上再取一次 */
  more: boolean;
}

/** 一台机器上同时最多跑几条后台命令（每条占一个 SSH 通道，留几个给 exec） */
const JOB_MAX_RUNNING = 4;
/** 结束后结果还留多久，供最后一次取输出 */
const JOB_KEEP_MS = 10 * 60_000;
/** 结束了的最多留几条（每条每路还占着最近约 1 MiB 的输出），多了先丢最早结束的 */
const JOB_KEEP_MAX = 8;
/** 在跑的后台命令在存储里的登记，键是它加命令 id，值是那条审计记录（见 recoverJobs） */
const JOB_KEY = 'job:';
/** 提权阶段（等密码提示、等命令开始执行）最多等多久；整条命令的超时比它短时按短的算 */
const PRIV_START_TIMEOUT = 60_000;
/** 有后台命令时 alarm 每隔多久醒一次：Durable Object 70 秒左右没有请求或事件就会被回收 */
const JOB_TICK_MS = 30_000;

const NO_JOB: Fail = { ok: false, status: 404, error: '后台命令不存在或已过期，或者不是这个身份开的' };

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
  /** 后台命令，键是 id：在跑的，和结束不到 JOB_KEEP_MS 的 */
  private jobs = new Map<string, Job>();
  private jobsRecovered = false;
  /** 有后台命令的结果还没写进审计：alarm 隔一会儿醒来接着补，补完为止 */
  private auditBacklog = false;

  // ---------- 生命周期 ----------

  private begin(cacheTtl?: number) {
    this.active++;
    if (cacheTtl && Number.isInteger(cacheTtl) && cacheTtl > 0) this.ttl = Math.min(cacheTtl, MAX_TTL);
  }

  private async end() {
    this.active = Math.max(0, this.active - 1);
    this.lastUsed = Date.now();
    await this.ctx.storage.setAlarm(this.nextAlarm());
  }

  /**
   * 下次 alarm：缓存连接空闲到期的时候；有后台命令时最晚 JOB_TICK_MS 后就醒，免得实例空闲被回收。
   * 有结果没写进审计时也一样，醒来接着补
   */
  private nextAlarm(): number {
    const due = this.lastUsed + this.ttl;
    return this.jobs.size || this.auditBacklog ? Math.min(due, Date.now() + JOB_TICK_MS) : due;
  }

  async alarm() {
    await this.recoverJobs();
    // 还有审计没补上的：不管下面走哪条路，最晚 JOB_TICK_MS 后再醒一次
    const wake = (at: number) => this.ctx.storage.setAlarm(this.auditBacklog ? Math.min(at, Date.now() + JOB_TICK_MS) : at);
    if (this.jobs.size) {
      this.pruneJobs(Date.now());
      if (this.jobs.size) {
        // 后台命令在跑，或者刚结束、结果还要留一会儿：隔一会儿再醒。缓存连接照常按空闲关，有命令在跑时不关
        if (this.live && this.active === 0 && !this.runningJobs() && Date.now() >= this.lastUsed + this.ttl - 500) this.closeLive();
        await this.ctx.storage.setAlarm(Date.now() + JOB_TICK_MS);
        return;
      }
    }
    if (!this.live) {
      if (this.auditBacklog) await wake(Date.now() + JOB_TICK_MS);
      return;
    }
    if (this.active > 0) {
      await wake(Date.now() + this.ttl);
      return;
    }
    const due = this.lastUsed + this.ttl;
    if (Date.now() < due - 500) {
      await wake(due);
      return;
    }
    this.closeLive();
    if (this.auditBacklog) await wake(Date.now() + JOB_TICK_MS);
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

  /**
   * 登录要用的凭据。机器设了「用密钥库的密钥签发短期证书」时，签一张证书：
   * jump 为真（这台机器是别的机器的跳板）时证书带 permit-port-forwarding，不然经它转发不了
   */
  private async authSecret(
    conn: Pick<
      ConnRow,
      'key_id' | 'key_cert' | 'name' | 'host' | 'port' | 'username' | 'network' | 'secret_iv' | 'secret_ct' | 'jump_hosts'
    >,
    jump: boolean,
  ): Promise<AuthSecret> {
    const s = await this.resolveSecret(conn);
    if (!conn.key_id || conn.key_cert !== 1 || !('privateKey' in s)) return s;
    return this.userCertSecret(s, conn.name, conn.username, jump);
  }

  /**
   * 临时生成一把 P-384 密钥，用 ca（密钥库里那把私钥）给它签一张几分钟有效的用户证书。
   * 证书只写这台机器的用户名，Key ID 写机器名，目标机的 sshd 日志里能看到
   */
  private async userCertSecret(
    ca: { privateKey: string; passphrase?: string },
    name: string,
    username: string,
    jump: boolean,
  ): Promise<AuthSecret> {
    const eph = await generateKey('ecdsa-p384', 'cf-ssh-gateway');
    const userKey = b64decode(eph.publicKey.split(' ')[1]);
    const now = Math.floor(Date.now() / 1000);
    const serial = new DataView(crypto.getRandomValues(new Uint8Array(8)).buffer).getBigUint64(0) >> 1n;
    let cert: Uint8Array;
    try {
      cert = signUserCert(
        {
          userKey,
          principals: [username],
          keyId: `cf-ssh-gateway ${name}`,
          validAfter: now - USER_CERT_SKEW,
          validBefore: now + USER_CERT_TTL,
          extensions: jump ? ['permit-port-forwarding', 'permit-pty'] : ['permit-pty'],
          serial,
          nonce: crypto.getRandomValues(new Uint8Array(32)),
        },
        ca.privateKey,
        ca.passphrase,
      );
    } catch (e) {
      throw new GwError(500, `用密钥库的密钥签发登录证书失败: ${(e as Error).message}`);
    }
    return { certKey: certifiedKey(eph.privateKey, cert) };
  }

  /** 登记的主机 CA。读不出来就当没有：只会让没登记公钥的主机连不上，不会放宽 */
  private async hostCas(): Promise<HostCa[]> {
    const rows = await listHostCas(this.env);
    const out: HostCa[] = [];
    for (const r of rows) {
      try {
        out.push({ id: r.id, name: r.name, key: b64decode(r.public_key.split(' ')[1]), hosts: JSON.parse(r.hosts) as string[] });
      } catch {}
    }
    return out;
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
          throw new GwError(502, `网络 ${network} 没有配置：当前 Worker 没有这个 VPC 绑定`, hopExtra(hop, host, port));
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
    secret: AuthSecret,
    hop: HopTag,
  ): Promise<{ client: Client; hostKey: HostKeySeen }> {
    let known: Awaited<ReturnType<typeof getKnownHosts>>;
    let cas: HostCa[];
    try {
      [known, cas] = await Promise.all([getKnownHosts(this.env, conn.host, conn.port), this.hostCas()]);
    } catch (e) {
      // 读登记记录失败时，调用方刚打开的流还没交给 ssh2，要在这里关掉
      sock.destroy();
      throw e;
    }
    const hp = conn.port === 22 ? conn.host : `[${conn.host}]:${conn.port}`;
    const extra = hopExtra(hop, conn.host, conn.port);
    const client = new Client();
    let problem: GwError | undefined;
    let hostKey: HostKeySeen | undefined;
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
            let type = keyTypeOf(blob);
            let fp: string;
            // 主机证书：指纹按证书里那把公钥算，和登记普通公钥时一样
            let cert: SshCert | undefined;
            if (isCertType(type)) {
              try {
                cert = parseCert(blob);
              } catch (e) {
                problem = new GwError(
                  502,
                  typeof hop === 'string'
                    ? `跳板 ${hop}（${hp}） 出示的主机证书无法解析: ${(e as Error).message}`
                    : `主机 ${hp} 出示的主机证书无法解析: ${(e as Error).message}`,
                  extra,
                );
                return false;
              }
              type = cert.keyType;
              fp = fingerprintOf(cert.key);
            } else fp = fingerprintOf(blob);
            const rec = known.find((k) => k.key_type === type);
            if (!rec && cert) {
              const chk = checkHostCert(cert, conn.host, cas, Date.now());
              if (chk.ok) {
                hostKey = { keyType: type, fingerprint: fp, hostCa: chk.ca.name, kex: negotiatedKex(client) };
                return true;
              }
              problem = new GwError(
                412,
                typeof hop === 'string'
                  ? `跳板 ${hop}（${hp}） 的主机证书没通过校验（${chk.reason}），公钥也没有登记。收到的 ${type} 公钥指纹: ${fp}，确认无误后可以执行 trust-host 登记`
                  : `主机 ${hp} 的主机证书没通过校验（${chk.reason}），公钥也没有登记。收到的 ${type} 公钥指纹: ${fp}，确认无误后可以执行 trust-host 登记`,
                { fingerprint: fp, keyType: type, ...extra },
              );
              return false;
            }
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
            hostKey = { keyType: type, fingerprint: fp, kex: negotiatedKex(client) };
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
            if ('certKey' in secret) return { type: 'publickey', username: conn.username, key: secret.certKey };
            return 'password' in secret ? 'password' : 'publickey';
          }) as never,
        };
        // 登记过公钥：只协商登记过的类型（证书不起作用）。没登记、但有主机 CA 负责这个主机名：先请主机出示证书。
        // 都没有：按偏好协商，和 probe 一样，412 报出的指纹才对得上 trust-host 登记时看到的
        cfg.algorithms = {
          kex: KEX_ALGORITHMS,
          serverHostKey: known.length
            ? hostKeyAlgorithms(known.map((k) => k.key_type))
            : casFor(conn.host, cas).length
              ? [...HOST_CERT_ALGORITHMS, ...hostKeyAlgorithms(HOST_KEY_TYPES)]
              : hostKeyAlgorithms(HOST_KEY_TYPES),
        } as never;
        if ('password' in secret) cfg.password = secret.password;
        else if ('privateKey' in secret) {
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
      | 'name'
      | 'host'
      | 'port'
      | 'username'
      | 'network'
      | 'updated_at'
      | 'jump_hosts'
      | 'key_id'
      | 'key_cert'
      | 'secret_iv'
      | 'secret_ct'
    >,
    override?: AuthSecret,
    jumps?: ConnRow[],
  ): Promise<Live> {
    const route = jumps ?? (await this.loadJumps(conn));
    const secret = override ?? (await this.authSecret(conn, false));
    const chain: Client[] = [];
    const endChain = () => {
      for (const c of chain.splice(0).reverse()) {
        try {
          c.end();
        } catch {}
      }
    };
    let final: { client: Client; hostKey: HostKeySeen };
    try {
      let prev: Client | null = null;
      for (const j of route) {
        // 先取凭据再开流：取凭据失败时不会留下没人关的 TCP 连接
        const hopSecret = await this.authSecret(j, true);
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
   * 带 hooks 时是后台命令：输出写进 hooks 给的地方，开始执行时、通道打开时通知它
   */
  private runExec(
    client: Client,
    cmd: string,
    pty: boolean,
    timeoutMs: number,
    priv?: PrivilegeSpec,
    hooks?: ExecHooks,
  ): Promise<ExecOk & { privilegeError?: PrivilegeError }> {
    return new Promise((resolve, reject) => {
      const opts = pty ? { pty: { term: 'xterm-256color', cols: 200, rows: 50 } } : {};
      try {
        client.exec(priv ? buildPrivilegedCommand(priv) : cmd, opts as never, (err, stream) => {
          // 只有服务端明确拒绝开通道（带 reason）时才能确定命令没发出去
          if (err) return reject(new ChannelOpenError(err.message, (err as { reason?: unknown }).reason !== undefined));
          const out: Sink = hooks?.out ?? new Collector();
          const errOut: Sink = hooks?.err ?? new Collector();
          let exitCode: number | null = null;
          let signal: string | undefined;
          let gotExit = false;
          let timedOut = false;
          let done = false;
          let privErr: PrivilegeError | undefined;
          let stdinEnded = false;
          let privStarted = false;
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
                started: () => {
                  privStarted = true;
                  clearTimeout(privTimer);
                  endStdin();
                  hooks?.started();
                },
                abort: (e) => {
                  privErr = e;
                  try {
                    stream.close();
                  } catch {}
                },
              })
            : null;
          const push = (c: Sink, u: Uint8Array) => {
            if (u.length) c.push(Buffer.from(u.buffer, u.byteOffset, u.byteLength));
          };
          const finish = () => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            clearTimeout(hardTimer);
            clearTimeout(privTimer);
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
              sendKill(stream);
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
          // 提权阶段单独限时：远端出了认不出的提示（二次验证之类）时，不用等到整条命令的超时（后台命令最长 4 小时）
          const privTimer = priv
            ? setTimeout(
                () => {
                  if (privStarted || done) return;
                  timedOut = true;
                  try {
                    sendKill(stream);
                  } catch {}
                  try {
                    stream.close();
                  } catch {}
                  setTimeout(finish, 5000);
                },
                Math.min(timeoutMs, PRIV_START_TIMEOUT),
              )
            : undefined;
          stream.on('data', (d: Buffer) => (filter ? push(out, filter.stdout(d)) : out.push(d)));
          stream.stderr.on('data', (d: Buffer) => (filter ? push(errOut, filter.stderr(d)) : errOut.push(d)));
          stream.on('exit', (code: number | null, sig?: string) => {
            gotExit = true;
            if (typeof code === 'number') exitCode = code;
            if (sig) signal = sig;
          });
          stream.on('close', finish);
          stream.on('error', () => {});
          if (hooks) {
            // 停掉后台命令：和超时一样发 KILL 再关通道；远端不回应关闭时 5 秒后自己收尾
            hooks.onStream(() => {
              try {
                sendKill(stream);
              } catch {}
              try {
                stream.close();
              } catch {}
              setTimeout(finish, 5000);
            });
            if (!priv) hooks.started();
          }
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
      const once = (usePty: boolean, priv?: PrivilegeSpec) =>
        this.withSession(conn, !!p.noCache, (live) => this.runExec(live.client, cmd, usePty, timeout, priv));
      return p.privilege ? this.privileged(conn, p.privilege, cmd, pty, once) : once(pty);
    });
  }

  /**
   * 提权执行：once 按给的提权设置执行一次。远端要求终端（sudoers 的 requiretty 等）时分配 PTY 再试一次，
   * 这时密码经 PTY 输入；没能开始执行时按原因抛错
   */
  private async privileged(
    conn: ConnRow,
    kind: PrivilegeKind,
    cmd: string,
    pty: boolean,
    once: (usePty: boolean, priv: PrivilegeSpec) => Promise<ExecOk & { privilegeError?: PrivilegeError }>,
  ): Promise<ExecOk> {
    const who = await this.privilegeFor(conn, kind);
    const spec = (usePty: boolean): PrivilegeSpec => ({ ...who, command: cmd, pty: usePty, nonce: privNonce() });
    let r = await once(pty, spec(pty));
    if (r.privilegeError?.retryWithPty && !pty) r = await once(true, spec(true));
    if (r.privilegeError) {
      const extra = { privilegeError: r.privilegeError.code };
      // 认不出的提示（二次验证等）会一直等到超时；连接断了也不是认证问题，分别报 504 / 502
      if (r.timedOut) throw new GwError(504, `提权阶段超时，没能开始执行命令：${r.privilegeError.message}`, extra);
      if (r.abnormal) throw new GwError(502, `提权阶段连接中断：${r.privilegeError.message}`, extra);
      throw new GwError(403, r.privilegeError.message, extra);
    }
    const { privilegeError: _, ...ok } = r;
    return ok;
  }

  // ---------- 后台命令 ----------

  /**
   * 后台命令：和 exec 一样检查、执行，命令一开始执行就返回 id，之后用 pollJob 按偏移取输出、stopJob 停掉。
   * p.audit 是 Worker 写下的 started 记录（只由 Worker 按写入结果填），命令结束时由这里补上结果、按设置留存输出。
   * p.owner 是开命令的身份（只由 Worker 按鉴权结果填），取输出、停止只认它
   */
  async startJob(
    p: CommonParams & {
      command: string;
      directory?: string;
      timeoutMs?: number;
      pty?: boolean;
      privilege?: PrivilegeKind;
      owner: string;
      audit: { id: number; ts: number };
    },
  ): Promise<{ ok: true; job: string; timeoutMs: number } | Fail> {
    this.pruneJobs(Date.now());
    await this.recoverJobs();
    return this.run(p, async (conn) => {
      const deny = checkCommand(conn, p.command, p.scope);
      if (deny) throw new GwError(403, deny);
      if (this.runningJobs() >= JOB_MAX_RUNNING) {
        throw new GwError(429, `这台机器上已经有 ${JOB_MAX_RUNNING} 条后台命令在跑，等它们结束或停掉一条再开`);
      }
      const cmd = withDirectory(p.directory, p.command);
      const pty = p.pty ?? conn.pty === 1;
      const timeout = Math.min(Math.max(p.timeoutMs ?? JOB_TIMEOUT_DEFAULT, 1), JOB_TIMEOUT_MAX);
      const id = Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, '0')).join('');
      const wake = () => this.wakeJob(job);
      const job: Job = {
        id,
        owner: p.owner,
        connection: p.connection,
        audit: p.audit,
        out: new JobStream(MAX_OUTPUT, wake),
        err: new JobStream(MAX_OUTPUT, wake),
        startedAt: Date.now(),
        state: 'running',
        exitCode: null,
        stopRequested: false,
        waiters: new Set(),
      };
      // 命令真正开始执行（提权时过了密码那一步）才返回 id；在那之前失败的，照 exec 的样子报错，Worker 写进审计
      let launched = false;
      let onLaunch!: () => void;
      let onFail!: (e: unknown) => void;
      const launch = new Promise<void>((resolve, reject) => {
        onLaunch = () => {
          launched = true;
          resolve();
        };
        onFail = reject;
      });
      const hooks: ExecHooks = {
        out: job.out,
        err: job.err,
        started: () => onLaunch(),
        onStream: (kill) => {
          job.kill = kill;
          if (job.stopRequested || job.revoked) kill();
        },
      };
      const once = (usePty: boolean, priv?: PrivilegeSpec) =>
        this.withSession(conn, !!p.noCache, async (live) => {
          // 还在等连接或通道名额的时候被收权了：命令不再发出去（发出去再杀，远端已经执行了开头）
          if (job.revoked) throw new GwError(409, '后台命令还没开始执行就被管理员停掉了');
          return this.runExec(live.client, cmd, usePty, timeout, priv, hooks);
        });
      const whole = p.privilege ? this.privileged(conn, p.privilege, cmd, pty, once) : once(pty);
      this.jobs.set(id, job);
      // 留一条登记：实例重启后凭它给这条命令的审计收尾（见 recoverJobs）
      void this.ctx.storage.put(JOB_KEY + id, job.audit).catch(() => {});
      whole.then(
        (r) => {
          if (!launched) onLaunch();
          this.finishJob(job, r);
        },
        (e) => {
          if (launched) this.finishJob(job, toFail(e));
          else {
            this.jobs.delete(id);
            void this.ctx.storage.delete(JOB_KEY + id).catch(() => {});
            onFail(e);
          }
        },
      );
      await launch;
      return { ok: true as const, job: id, timeoutMs: timeout };
    });
  }

  /**
   * 取后台命令的输出：两路各从给的偏移开始，每路最多 JOB_READ_MAX 字节。
   * waitMs 大于 0 且命令还在跑、两路都没有新输出时，等到有新输出、命令结束或者时间到
   */
  async pollJob(p: {
    connection: string;
    scope: TokenScope | null;
    owner: string;
    ownerSince?: number;
    job: string;
    stdoutOffset: number;
    stderrOffset: number;
    waitMs: number;
  }): Promise<JobView | Fail> {
    const denied = scopeFail(p);
    if (denied) return denied;
    this.pruneJobs(Date.now());
    const job = this.ownedJob(p);
    if (!job) return NO_JOB;
    // 两路都取不到东西才等。只剩半个字符（要等后面的字节）也算取不到：不然客户端会拿着同一个偏移空转
    const quiet = () => !job.out.readable(p.stdoutOffset) && !job.err.readable(p.stderrOffset);
    if (job.state === 'running' && p.waitMs > 0 && quiet()) await this.waitJob(job, p.waitMs, () => !quiet());
    return this.jobView(job, p.stdoutOffset, p.stderrOffset);
  }

  /** 停掉后台命令（发 KILL，关通道），等它收尾最多 10 秒。已经结束的原样返回，stopped 是 false */
  async stopJob(p: {
    connection: string;
    scope: TokenScope | null;
    owner: string;
    ownerSince?: number;
    job: string;
  }): Promise<(JobView & { stopped: boolean }) | Fail> {
    const denied = scopeFail(p);
    if (denied) return denied;
    this.pruneJobs(Date.now());
    const job = this.ownedJob(p);
    if (!job) return NO_JOB;
    const stopped = job.state === 'running';
    if (stopped) {
      job.stopRequested = true;
      job.kill?.();
      await this.waitJob(job, 10_000, () => job.state !== 'running');
    }
    return { ...this.jobView(job, job.out.total, job.err.total), stopped };
  }

  /**
   * 这个身份开的后台命令。别人的、过期的都当不存在；ownerSince 是令牌的签发时间：
   * 比它还早开的命令是吊销前的同名令牌开的，也不算
   */
  private ownedJob(p: { job: string; owner: string; ownerSince?: number }): Job | undefined {
    const job = this.jobs.get(p.job);
    if (!job || job.owner !== p.owner) return undefined;
    if (p.ownerSince !== undefined && job.startedAt < p.ownerSince) return undefined;
    return job;
  }

  /** 等 job 有动静（新输出、结束）且 done() 成立，最多 ms 毫秒 */
  private async waitJob(job: Job, ms: number, done: () => boolean): Promise<void> {
    const deadline = Date.now() + ms;
    while (job.state === 'running' && Date.now() < deadline) {
      await new Promise<void>((resolve) => {
        const fire = () => {
          clearTimeout(timer);
          job.waiters.delete(fire);
          resolve();
        };
        const timer = setTimeout(fire, deadline - Date.now());
        job.waiters.add(fire);
      });
      if (done()) return;
    }
  }

  private wakeJob(job: Job) {
    for (const w of [...job.waiters]) w();
  }

  private runningJobs(): number {
    let n = 0;
    for (const j of this.jobs.values()) if (j.state === 'running') n++;
    return n;
  }

  /** 结束超过 JOB_KEEP_MS 的不再留；结束了的最多留 JOB_KEEP_MAX 条，多了先丢最早结束的 */
  private pruneJobs(now: number) {
    const ended: Job[] = [];
    for (const [id, j] of this.jobs) {
      if (j.endedAt === undefined) continue;
      if (now - j.endedAt > JOB_KEEP_MS) this.jobs.delete(id);
      else ended.push(j);
    }
    ended.sort((a, b) => (a.endedAt ?? 0) - (b.endedAt ?? 0));
    for (const j of ended.slice(0, Math.max(0, ended.length - JOB_KEEP_MAX))) this.jobs.delete(j.id);
  }

  /**
   * 给审计还停在 started 的后台命令收尾，按开命令时留在存储里的登记来：
   * - 实例重启前还在跑的：内存里的状态没了，命令也随连接断了，补成 abnormal；
   * - 命令结束时结果没写进审计的（D1 当时写不进去，见 settleJobAudit）：登记里记着结果，照它补。
   * 审计写成了（或者那一行早就不是 started 了）才撤掉登记；写不进去就留着，alarm 隔一会儿再来。
   * 没有欠账时每个实例只查一次
   */
  private async recoverJobs(): Promise<void> {
    if (this.jobsRecovered) return;
    this.jobsRecovered = true;
    try {
      const lost = await this.ctx.storage.list<JobMark>({ prefix: JOB_KEY });
      const now = Date.now();
      for (const [key, a] of lost) {
        // 内存里还有的：在跑的不动；刚结束、结果正在写的也不动（写不进去才会标 auditLost）
        const mem = this.jobs.get(key.slice(JOB_KEY.length));
        if (mem && !mem.auditLost) continue;
        if (a && Number.isInteger(a.id)) {
          const outcome = typeof a.outcome === 'string' ? a.outcome : 'abnormal';
          const took = typeof a.durationMs === 'number' ? a.durationMs : Math.max(0, now - a.ts);
          // 写不进去会抛错：登记留着，下面的 catch 记下欠账
          if (await auditFinishStarted(this.env, a.id, outcome, took)) await refreshRunOfStep(this.env, a.id);
        }
        await this.ctx.storage.delete(key);
        if (mem) mem.auditLost = false;
      }
      this.auditBacklog = false;
    } catch (err) {
      this.jobsRecovered = false;
      this.auditBacklog = true;
      console.error('job recovery failed', (err as Error)?.message);
      // 可能是从 startJob 进来的，那时不一定有 alarm：定一个，免得这笔欠账等到下次有人用这台机器才补
      await this.ctx.storage.setAlarm(Date.now() + JOB_TICK_MS).catch(() => {});
    }
  }

  /**
   * 后台命令结束：把结果写进审计，写成了才撤掉登记。
   * 写不进去时把结果记进登记（实例重启也不丢），标记欠账，由 alarm 里的 recoverJobs 接着补
   */
  private async settleJobAudit(job: Job, outcome: string, durationMs: number): Promise<void> {
    const key = JOB_KEY + job.id;
    try {
      await auditFinishStrict(this.env, job.audit.id, outcome, durationMs);
    } catch (err) {
      console.error('job audit finish failed', job.audit.id, (err as Error)?.message);
      job.auditLost = true;
      this.jobsRecovered = false;
      this.auditBacklog = true;
      const mark: JobMark = { ...job.audit, outcome, durationMs };
      await this.ctx.storage.put(key, mark).catch(() => {});
      await this.ctx.storage.setAlarm(Date.now() + JOB_TICK_MS).catch(() => {});
      return;
    }
    await this.ctx.storage.delete(key).catch(() => {});
    // 这条命令挂在任务下面、任务又已经结束了的，补完结果把任务的汇总重算一遍
    await refreshRunOfStep(this.env, job.audit.id);
  }

  private jobView(job: Job, stdoutOffset: number, stderrOffset: number): JobView {
    const final = job.state !== 'running';
    const o = job.out.read(stdoutOffset, JOB_READ_MAX, final);
    const e = job.err.read(stderrOffset, JOB_READ_MAX, final);
    // 还在跑时，被扣下的半个字符不算「没取完」
    const left = (s: JobStream, next: number) => (final ? next < s.total : s.readable(next));
    return {
      ok: true,
      job: job.id,
      state: job.state,
      exitCode: job.state === 'exited' ? job.exitCode : null,
      ...(job.signal ? { signal: job.signal } : {}),
      durationMs: (job.endedAt ?? Date.now()) - job.startedAt,
      stdout: o.text,
      stderr: e.text,
      stdoutOffset: o.next,
      stderrOffset: e.next,
      stdoutTotal: o.total,
      stderrTotal: e.total,
      stdoutSkipped: o.skipped,
      stderrSkipped: e.skipped,
      more: left(job.out, o.next) || left(job.err, e.next),
    };
  }

  /** 命令结束：Worker 只写了 started，这里补上结果和耗时；输出和 exec 一样按设置留存 */
  private finishJob(job: Job, r: ExecOk | Fail) {
    if (job.endedAt !== undefined) return;
    job.endedAt = Date.now();
    let outcome: string;
    if (!r.ok) {
      job.state = 'abnormal';
      outcome = `error ${r.status}: ${r.error}`;
    } else {
      job.exitCode = r.exitCode;
      job.signal = r.signal;
      job.state = job.stopRequested ? 'stopped' : job.revoked ? 'abnormal' : r.timedOut ? 'timeout' : r.abnormal ? 'abnormal' : 'exited';
      outcome = job.state === 'exited' ? `exit=${r.exitCode}` : job.state;
    }
    this.wakeJob(job);
    this.ctx.waitUntil(this.settleJobAudit(job, outcome, job.endedAt - job.audit.ts));
    // 开头那段已经在 r 里了（输出留存用的是它），不再占着；结束了的命令也只留最近几条
    job.out.release();
    job.err.release();
    this.pruneJobs(job.endedAt);
    if (r.ok) {
      const work = this.outputQueue.then(() => recordExecOutput(this.env, job.connection, job.audit, r)).catch(() => {});
      this.outputQueue = work;
      this.ctx.waitUntil(work);
    }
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
  ): Promise<{ keyType: string; fingerprint: string; kex?: string }> {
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
        const hopSecret = await this.authSecret(j, true);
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
      let got: { keyType: string; fingerprint: string; kex?: string } | undefined;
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
          got = { keyType: keyTypeOf(blob), fingerprint: fingerprintOf(blob), kex: negotiatedKex(client) };
          return false;
        }) as never,
        authHandler: (() => false) as never,
      };
      cfg.algorithms = { kex: KEX_ALGORITHMS, serverHostKey: algos ?? hostKeyAlgorithms(HOST_KEY_TYPES) } as never;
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
            // 覆盖已有文件时权限照旧：临时文件是按默认权限新建的，直接换上去会把只给属主读的文件变宽、让脚本丢执行位
            const old = await stat(s, p.path);
            if (old?.isFile()) await chmod(s, part, old.mode & 0o7777);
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
      return hideOutOfScopeHop(toFail(e), p.scope);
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
        return { ok: true as const, size: st.size, data: new Uint8Array(data), sha256: sha256Hex(data) };
      }),
    );
  }

  /**
   * MCP 用：写小文件（排他创建随机名的临时文件，再原子替换）。
   * 带 expectSha256 时只覆盖这个版本：写临时文件前、改名前各核对一次远端现在的内容，对不上就不写（409），
   * 免得「读出来改完写回去」时把别人中间的修改盖掉。两次核对之间远端还能被改，这一点 SFTP 做不到原子
   */
  async writeFile(p: CommonParams & { path: string; data: Uint8Array; overwrite: boolean; expectSha256?: string }) {
    return this.runFile(p, (conn) =>
      this.withPathLock(p.path, () =>
        this.withSession(conn, !!p.noCache, async (live) => {
          const s = await this.sftpOf(live);
          const dir = remoteDirname(p.path);
          const dst = await stat(s, dir);
          if (!dst || !dst.isDirectory()) throw new GwError(400, `远端目录不存在或不可访问: ${dir}`);
          const target = await stat(s, p.path);
          if (target && target.isDirectory()) throw new GwError(400, `远端目标是目录: ${p.path}`);
          const expect = p.expectSha256;
          if (expect) await this.assertVersion(s, p.path, expect);
          else if (target && !p.overwrite) throw new GwError(409, `远端文件已存在: ${p.path}（需要 overwrite=true）`);
          const rand = [...crypto.getRandomValues(new Uint8Array(6))].map((b) => b.toString(16).padStart(2, '0')).join('');
          const tmp = `${tempPaths(p.path).part}.${rand}`;
          // 覆盖已有文件时权限照旧：临时文件先只给属主读写，写完改成原文件的权限再换上去
          const keepMode = target ? target.mode & 0o7777 : undefined;
          await writeWholeFile(s, tmp, p.data, keepMode === undefined ? undefined : 0o600);
          try {
            if (expect) await this.assertVersion(s, p.path, expect);
            if (keepMode !== undefined) await chmod(s, tmp, keepMode);
            await renameOver(s, tmp, p.path);
          } catch (e) {
            await unlink(s, tmp).catch(() => {});
            throw e;
          }
          return { ok: true as const, size: p.data.byteLength, overwritten: !!target, sha256: sha256Hex(p.data) };
        }),
      ),
    );
  }

  /** 远端文件现在的内容是不是 expect 这个版本（sha256），不是就 409，报错里带上现在的版本 */
  private async assertVersion(s: SFTPWrapper, path: string, expect: string): Promise<void> {
    const st = await stat(s, path);
    if (!st) throw new GwError(409, `远端文件不存在了: ${path}（expectSha256 要求覆盖已有的文件）`);
    if (!st.isFile()) throw new GwError(400, `远端路径不是普通文件: ${path}`);
    if (st.size > VERSION_CHECK_MAX) {
      throw new GwError(413, `远端文件 ${st.size} 字节，超过核对版本的上限 ${VERSION_CHECK_MAX}，不能用 expectSha256`);
    }
    const data = await readSmallFile(s, path, st.size).catch((e) => {
      throw sftpError(e, path);
    });
    const now = sha256Hex(data);
    if (now !== expect) throw new GwError(409, `远端文件已经被改过（现在的 sha256 是 ${now}），请重新读取后再改`);
  }

  // ---------- 保存前测试 ----------

  /** 表单里的配置拼成一条临时连接，凭据按「新填的 → 密钥库 → 编辑中的机器保存的」顺序取。不写 D1 */
  private async draftRoute(p: DraftParams): Promise<{ conn: ConnRow; secret: AuthSecret; jumps: ConnRow[] }> {
    if (p.jumpHosts.includes(p.existing ?? p.name)) throw new GwError(400, '跳板不能是这台机器自己');
    let secret: AuthSecret;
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
      if (p.keyCert && 'privateKey' in secret) secret = await this.userCertSecret(secret, p.name || p.host, p.username, false);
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
      if (row.key_id && (p.keyCert ?? row.key_cert === 1) && 'privateKey' in secret) {
        secret = await this.userCertSecret(secret, p.name || row.name, p.username, false);
      }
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

  /**
   * 用一条临时连接完成握手和认证后立即断开。sysinfo 为真时（只有管理接口会传，审计先记了「读取系统信息」），
   * 断开前读一次系统和架构存进 D1：SFTP 读 os-release，执行 uname -m（机器的命令名单不允许就不执行）
   */
  async testConnection(p: CommonParams & { sysinfo?: boolean; audit?: { id: number; ts: number } }) {
    const r = await this.testOnce(p);
    // 带着审计记录来的（读系统信息的测试），结果在这里补，见 admin.ts 的 testWithSysinfo
    if (p.audit) {
      const outcome = r.ok ? `ok ${r.latencyMs}ms` : `error ${r.status}: ${r.error}`;
      await auditFinish(this.env, p.audit.id, outcome, Date.now() - p.audit.ts);
    }
    return r;
  }

  private testOnce(p: CommonParams & { sysinfo?: boolean }) {
    return this.run(p, async (conn) => {
      const t0 = Date.now();
      const live = await this.openSsh(conn);
      const latencyMs = Date.now() - t0;
      let sysinfo: SysInfo | undefined;
      try {
        if (p.sysinfo) {
          sysinfo = await this.readSysinfo(live, conn);
          await saveSysinfo(this.env, conn.name, conn.updated_at, sysinfo);
        }
      } finally {
        try {
          live.client.end();
        } catch {}
      }
      return { ok: true as const, latencyMs, ...live.hostKey, ...(sysinfo ? { sysinfo } : {}) };
    });
  }

  /** 读系统和架构。读不到的项留空，不报错：这只是显示用的信息 */
  private async readSysinfo(live: Live, conn: ConnRow): Promise<SysInfo> {
    const readOs = async (): Promise<OsInfo | null> => {
      const s = await this.sftpOf(live);
      for (const path of OS_RELEASE_PATHS) {
        const st = await stat(s, path).catch(() => null);
        if (!st || !st.isFile() || st.size > OS_RELEASE_MAX) continue;
        const found = parseOsRelease((await readSmallFile(s, path, st.size)).toString('utf8'));
        if (found) return found;
      }
      return null;
    };
    // SFTP 这几步自己没有超时：远端的 SFTP 子系统不回应时，到点就当读不到，不拖住已经通了的测试
    let os: OsInfo | null = null;
    let osTimer: ReturnType<typeof setTimeout> | undefined;
    try {
      os = await Promise.race([
        readOs(),
        new Promise<null>((resolve) => {
          osTimer = setTimeout(() => resolve(null), SYSINFO_TIMEOUT);
        }),
      ]);
    } catch {
    } finally {
      clearTimeout(osTimer);
    }
    if (checkCommand(conn, ARCH_COMMAND, null)) return { os, arch: null, archNote: 'denied', at: Date.now() };
    let arch: string | null = null;
    try {
      const r = await this.runExec(live.client, ARCH_COMMAND, false, SYSINFO_TIMEOUT);
      if (r.exitCode === 0) arch = parseArch(r.stdout);
    } catch {}
    return arch ? { os, arch, at: Date.now() } : { os, arch: null, archNote: 'failed', at: Date.now() };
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
        try {
          await insertShellCommands(
            this.env,
            auditId,
            actor,
            conn.name,
            batch.map((r) => ({ ts: r.ts, kind: r.kind, text: redactCommand(r.text) })),
          );
        } catch (err) {
          // 没写进去的这一批放回队首：终端断开、收尾时还会再写一次，库只是一时写不进的话不会丢
          cmdQueue.unshift(...batch);
          throw err;
        }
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

  /**
   * 收权时停掉在跑的后台命令，不动缓存连接和终端。返回停了几条。
   * 不给 token：这台机器上的全停（机器的命令名单或提权设置改了、管理员强制断开）；
   * 给了 token：只停这个令牌开的（令牌被吊销或改了范围），它的几种身份写法（经 Access 的、MCP 的）都算
   */
  async revokeJobs(p: { token?: string } = {}): Promise<{ ok: true; stopped: number }> {
    let stopped = 0;
    for (const j of this.jobs.values()) {
      if (j.state !== 'running') continue;
      if (p.token !== undefined && baseActor(j.owner) !== p.token) continue;
      j.revoked = true;
      j.kill?.();
      stopped++;
    }
    return { ok: true as const, stopped };
  }

  /**
   * 关闭缓存连接（相当于 stop-daemon）。
   * shells：管理员改了配置、删了机器或撤了主机信任，连同打开中的终端和在跑的后台命令一起关；
   * jobs：管理员强制断开，停掉在跑的后台命令再关缓存连接，终端不动。
   * 都不给时有后台命令在跑就不关，busy 是在跑的条数
   */
  async closeSession(p: { shells?: boolean; jobs?: boolean } = {}) {
    const had = !!this.live;
    let stopped = 0;
    if (p.shells || p.jobs) {
      // 不走缓存连接的后台命令，光关缓存连接停不掉
      stopped = (await this.revokeJobs()).stopped;
    } else {
      const busy = this.runningJobs();
      // 普通的断开谁都能调（范围内的令牌，次数用完的也行），不能让它把别人在跑的后台命令掐掉：
      // 缓存连接留着，命令跑完后照常按空闲关
      if (busy > 0) return { ok: true as const, closed: false, busy, stopped };
    }
    // 正在按旧配置建立的连接也作废：建好后不进缓存，直接断开（见 getLive 里 connecting !== entry 的分支）
    this.connecting = undefined;
    this.closeLive();
    if (p.shells) for (const kill of [...this.shellClosers]) kill();
    return { ok: true as const, closed: had, busy: 0, stopped };
  }
}
