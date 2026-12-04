import type { SshSession } from './session';
import type { AuditArchiver } from './archiver';

export interface Env {
  DB: D1Database;
  /** 管理网页的静态资源（public/） */
  ASSETS: Fetcher;
  SESSIONS: DurableObjectNamespace<SshSession>;
  ARCHIVER: DurableObjectNamespace<AuditArchiver>;
  /** 可选：审计归档的 R2 存储桶。未配置时定时清理直接删除旧审计记录 */
  ARCHIVE?: R2Bucket;
  /** base64 编码的 32 字节 AES-256-GCM 主密钥，用来加解密连接凭据 */
  MASTER_KEY: string;
  /** JSON 对象 {"名字": "token"}，可调用 list/exec/上传下载/trust-host/MCP */
  API_TOKENS: string;
  /** 管理 token：增删改连接、查审计，同时拥有 API 权限 */
  ADMIN_TOKEN: string;
  /** 可选：Cloudflare Access 团队域名，如 myteam.cloudflareaccess.com */
  ACCESS_TEAM_DOMAIN?: string;
  /** 可选：Cloudflare Access 应用的 AUD tag，两项都配置时强制校验 Access JWT */
  ACCESS_AUD?: string;
  /** 可选：逗号分隔的邮箱。配了 Access 后，这些人从管理网页登录不用再输管理 token */
  ACCESS_ADMIN_EMAILS?: string;
  /**
   * 可选（Secret）：Cloudflare API Token，在管理网页上改 VPC 网络绑定时用（见 vpcroute.ts）。
   * 权限只给编辑 Workers 脚本。只有这次请求经过了 Cloudflare Access、又是管理身份时才会用它；不进日志、报错和审计
   */
  CF_API_TOKEN?: string;
  /** 可选：Cloudflare 账号 id，和 CF_API_TOKEN 一起配 */
  CF_ACCOUNT_ID?: string;
  /** 可选：这个 Worker 的名字，默认 cf-ssh-gateway（wrangler.jsonc 的 name），改过名字、或者用 --env 部署（名字会变成 name-env）才要配 */
  CF_SCRIPT_NAME?: string;
  /**
   * 可选：当前版本的信息（wrangler.jsonc 的 version_metadata 绑定）。
   * 在网页上改 VPC 网络绑定前，用版本 id 确认 CF_SCRIPT_NAME 指向的就是当前这个 Worker
   */
  CF_VERSION_METADATA?: { id?: string; tag?: string; timestamp?: string };
  /**
   * 只给本地开发和 e2e 用（写在 .dev.vars 里）：一份 OAuth 客户端元数据文档的 JSON 原文，代替联网去 claude.ai 取。
   * 只在请求打到回环地址时生效，client_id 和回调地址的允许列表不因此放宽（见 oauthroute.ts）。线上不要配
   */
  OAUTH_CIMD_FIXTURE?: string;
}

/** 连接在 D1 中的一行 */
export interface ConnRow {
  name: string;
  host: string;
  port: number;
  username: string;
  auth_type: 'password' | 'key';
  secret_iv: string;
  secret_ct: string;
  grp: string | null;
  tags: string;
  pty: number | null;
  command_whitelist: string;
  command_blacklist: string;
  updated_at: number;
  /** 引用密钥库里的密钥时非空，此时 secret_iv / secret_ct 为空串 */
  key_id: string | null;
  /** JSON 数组：按顺序经过的跳板机器名，[] 是直连 */
  jump_hosts: string;
  /** 直连时经哪个 Workers VPC 网络（vpc_networks 的绑定名），NULL 是公网。经跳板时为 NULL */
  network: string | null;
  privilege_enabled: number;
  /** NULL 是 root */
  sudo_user: string | null;
  su_user: string | null;
  /** sudo / su 密码的密文，没有时为 NULL */
  priv_iv: string | null;
  priv_ct: string | null;
  /** 只用于显示：是否保存了 sudo / su 密码 */
  sudo_pw_set: number;
  su_pw_set: number;
  /** 1：key_id 的密钥当用户 CA，每次连接签一张短期证书登录（见 sshcert.ts） */
  key_cert: number;
  /** 测试连接时读到的系统和架构（JSON，见 sysinfo.ts），NULL 是还没读过 */
  sysinfo: string | null;
}

/** 提权密码（解密后） */
export interface PrivSecret {
  sudoPassword?: string;
  suPassword?: string;
}

/** 密钥库在 D1 中的一行 */
export interface KeyRow {
  id: string;
  name: string;
  key_type: string;
  fingerprint: string;
  public_key: string;
  comment: string;
  encrypted: number;
  secret_iv: string;
  secret_ct: string;
  created_at: number;
  created_by: string;
}

/** 解密后的凭据 */
export type Secret = { password: string } | { privateKey: string; passphrase?: string };

/** list 返回给调用方的公开字段 */
export interface ConnPublic {
  name: string;
  group: string | null;
  tags: string[];
  host: string;
  port: number;
  username: string;
  /** 经哪个 Workers VPC 网络连接，null 是公网（经跳板时看第一台跳板） */
  network: string | null;
  /** exec 能否带 privilege（sudo / su） */
  privilegeEnabled: boolean;
}

/** DO 方法的失败结果。RPC 会丢掉异常的自定义字段，所以用返回值表达错误 */
export interface Fail {
  ok: false;
  status: number;
  error: string;
  fingerprint?: string;
  keyType?: string;
  expectedOffset?: number;
  /** 安装公钥：公钥已写入但验证失败时说明写入结果 */
  installed?: string;
  /** 经跳板连接时，出问题的那一跳：跳板的机器名（目标机本身是 null）和地址 */
  hop?: string | null;
  host?: string;
  port?: number;
  /** 提权没能开始执行的原因：wrong_password、password_required、need_tty、not_allowed、auth_failed */
  privilegeError?: string;
}
