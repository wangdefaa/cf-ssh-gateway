import type { Env, Fail } from './env';
import { type Actor, actorSince } from './auth';
import type { JobView } from './session';
import { listConns } from './db';
import { normalizeFingerprint } from './hostkey';
import {
  HttpError,
  audited,
  connParam,
  dirParam,
  endRun,
  failOutcome,
  execAuditDetail,
  intParam,
  jobParam,
  openRun,
  optBool,
  optPrivilege,
  optInt,
  optStr,
  pathParam,
  readJson,
  runParam,
  runParent,
  scopeOf,
  strParam,
  stubFor,
} from './http';
import { filterByScope } from './scope';
import { b64decode, b64encode } from './crypto';
import { VERSION } from './version';
import { JOB_TIMEOUT_DEFAULT, JOB_TIMEOUT_MAX, JOB_WAIT_MAX } from './jobbuf';

/**
 * 无状态的 MCP Streamable HTTP 端点：只处理 POST 的单条 JSON-RPC 消息，
 * 直接以 application/json 返回，不开 SSE 流，也不维护会话。
 */

const PROTOCOLS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
const READ_DEFAULT = 256 * 1024;
const READ_MAX = 1024 * 1024;
const WRITE_MAX = 1024 * 1024;
/** MCP 结果是 JSON 套 JSON，每路输出再截短一些 */
const MCP_OUTPUT_MAX = 256 * 1024;

function clip(s: string): { text: string; clipped: boolean } {
  if (s.length <= MCP_OUTPUT_MAX) return { text: s, clipped: false };
  return { text: s.slice(0, MCP_OUTPUT_MAX), clipped: true };
}

const INSTRUCTIONS = `通过 Cloudflare 上的 SSH 网关操作远端服务器。
- 先用 ssh_list_connections 查看可用连接名。
- 删除/覆盖文件、重启或停止服务、杀进程、改权限或系统配置等危险操作，执行前必须向用户说明目标连接、命令和影响，并等待用户明确同意。
- 首次连接会因主机公钥未登记而失败并返回 SHA256 指纹；只有用户明确确认信任该指纹后，才能调用 ssh_trust_host。
- 主机已登记过公钥时，网关不允许用普通 token 追加别的公钥类型；遇到公钥不一致或握手失败，交给用户调查，不要尝试绕过。
- 配置了命令白名单的连接不能用文件读写工具。
- 改已有文件：先 ssh_read_file，改完用 ssh_write_file 写回时带上读到的 sha256（expectSha256）。报 409「已经被改过」时重新读取再改，不要改用 overwrite 硬写。
- 令牌可能只允许访问部分连接，或带有自己的命令黑白名单（和连接的名单同时生效）。被拒绝（403）时如实告诉用户，不要换写法绕过。
- 令牌可能有有效期和使用次数上限（每次执行命令、读写文件、登记指纹各算一次）。报「token 已过期」或「token 的使用次数已用完」时不要重试，告诉用户去管理网页换新令牌或调整上限。
- 命令末尾启动后台进程时要重定向输出（> /tmp/x.log 2>&1 < /dev/null &），否则会等到超时。
- 要跑很久的命令（编译、安装、备份，预计超过一分钟）用 ssh_job_start 放到后台，再用 ssh_job_poll 取输出，不要让 ssh_exec 一直等。
- 预计在同一台机器上做 3 步以上（执行命令、读写文件）时，先用 ssh_run_start 开一个任务、写明目的，之后每步带上返回的 runId，做完调用 ssh_run_end。审计里这些步骤折成一条。只做一两步时不用开。任务空闲 15 分钟或超过 4 小时自动结束，之后再带这个 runId 会被拒绝，重新开一个即可。
- 大文件请让用户用 cfssh upload/download。`;

const TOOLS = [
  {
    name: 'ssh_list_connections',
    title: '列出 SSH 连接',
    description: '列出当前令牌可以访问的 SSH 连接（名称、主机、端口、用户名、分组、标签）。',
    inputSchema: {
      type: 'object',
      properties: {
        group: { type: 'string', description: '按分组精确筛选' },
        tag: { type: 'string', description: '按标签精确筛选' },
      },
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'ssh_exec',
    title: '在远端执行命令',
    description:
      '在指定连接上执行 shell 命令，返回 exitCode/stdout/stderr。命令跑完就算调用成功：退出码不是 0（grep 没匹配、test 条件不成立、ls 的路径不存在等）也正常返回，exitCode 如实给出，由调用方判断；被信号终止时 exitCode 为 null，另带 signal。只有网关没能完成这次调用（连不上、认证失败、主机公钥未登记或不一致、被名单拒绝、令牌过期或次数用完、超时、连接异常断开、网关出错）才标记为错误，超时时带上已拿到的输出。受连接和令牌配置的命令黑白名单限制。危险操作执行前必须先征得用户同意。',
    inputSchema: {
      type: 'object',
      properties: {
        connection: { type: 'string', description: '连接名' },
        command: { type: 'string', description: '要执行的命令' },
        directory: { type: 'string', description: '远端工作目录' },
        timeoutMs: { type: 'integer', minimum: 1, maximum: 3600000, description: '超时毫秒，默认 30000' },
        pty: { type: 'boolean', description: '是否分配伪终端（stderr 会并入 stdout）' },
        privilege: {
          type: 'string',
          enum: ['sudo', 'su'],
          description: '用 sudo 或 su 提权执行（目标用户和密码在网关的机器设置里，要机器允许提权）。只支持非交互命令',
        },
        runId: { type: 'integer', minimum: 1, description: '挂进哪个任务（ssh_run_start 返回的 runId），可选' },
        failOnNonZeroExit: {
          type: 'boolean',
          description: '设为 true 时退出码不是 0 也把这次调用标记为错误，默认 false。只影响这次返回，审计和任务统计照旧',
        },
      },
      required: ['connection', 'command'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
  },
  {
    name: 'ssh_job_start',
    title: '在后台执行命令',
    description: `命令要跑很久（编译、安装、备份等，预计超过一分钟）时用：开起来马上返回 jobId，之后用 ssh_job_poll 取输出、看结束没有，用 ssh_job_stop 停掉。权限检查、计次、审计和 ssh_exec 一样。一台机器最多同时跑 4 条，结束后结果保留 10 分钟；网关重启会丢掉还在跑的命令。危险操作执行前必须先征得用户同意。`,
    inputSchema: {
      type: 'object',
      properties: {
        connection: { type: 'string', description: '连接名' },
        command: { type: 'string', description: '要执行的命令' },
        directory: { type: 'string', description: '远端工作目录' },
        timeoutMs: {
          type: 'integer',
          minimum: 1,
          maximum: JOB_TIMEOUT_MAX,
          description: `超时毫秒，默认 ${JOB_TIMEOUT_DEFAULT}（30 分钟），最长 ${JOB_TIMEOUT_MAX}（4 小时）`,
        },
        pty: { type: 'boolean', description: '是否分配伪终端（stderr 会并入 stdout）' },
        privilege: {
          type: 'string',
          enum: ['sudo', 'su'],
          description: '用 sudo 或 su 提权执行（目标用户和密码在网关的机器设置里，要机器允许提权）。只支持非交互命令',
        },
        runId: { type: 'integer', minimum: 1, description: '挂进哪个任务（ssh_run_start 返回的 runId），可选' },
      },
      required: ['connection', 'command'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
  },
  {
    name: 'ssh_job_poll',
    title: '取后台命令的输出',
    description: `取 ssh_job_start 开的命令的输出。第一次偏移不填，之后填上次返回的 stdoutOffset、stderrOffset。state 是 running 表示还在跑；more 为 true 表示还有没取完的输出，马上再取。waitMs 让网关等到有新输出或命令结束再返回（默认 10000，最长 ${JOB_WAIT_MAX}），不用频繁调用。每路只留最近 1 MiB，取得太慢时 stdoutSkipped / stderrSkipped 是跳过的字节数。命令结束时退出码不是 0 也正常返回（state 是 exited，exitCode 如实给出，由调用方判断）；只有超时（timeout）和连接异常断开（abnormal）标记为错误。`,
    inputSchema: {
      type: 'object',
      properties: {
        connection: { type: 'string', description: '连接名，和开命令时一样' },
        jobId: { type: 'string', pattern: '^[0-9a-f]{24}$', description: 'ssh_job_start 返回的 jobId' },
        stdoutOffset: { type: 'integer', minimum: 0, description: '从 stdout 的哪个字节开始取，默认 0' },
        stderrOffset: { type: 'integer', minimum: 0, description: '从 stderr 的哪个字节开始取，默认 0' },
        waitMs: { type: 'integer', minimum: 0, maximum: JOB_WAIT_MAX, description: '没有新输出时最多等多久，默认 10000' },
      },
      required: ['connection', 'jobId'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: 'ssh_job_stop',
    title: '停掉后台命令',
    description: '停掉 ssh_job_start 开的命令（发 KILL）。停之前要向用户说明。返回最后的状态；没取完的输出之后还能用 ssh_job_poll 取。',
    inputSchema: {
      type: 'object',
      properties: {
        connection: { type: 'string', description: '连接名，和开命令时一样' },
        jobId: { type: 'string', pattern: '^[0-9a-f]{24}$', description: 'ssh_job_start 返回的 jobId' },
      },
      required: ['connection', 'jobId'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
  },
  {
    name: 'ssh_read_file',
    title: '读取远端小文件',
    description: `通过 SFTP 读取远端文件（默认上限 ${READ_DEFAULT} 字节，最大 ${READ_MAX}）。UTF-8 文本原样返回，否则返回 base64。结果最后单独一段给出内容的 sha256，改完写回时填进 ssh_write_file 的 expectSha256。`,
    inputSchema: {
      type: 'object',
      properties: {
        connection: { type: 'string' },
        path: { type: 'string', description: '远端文件路径' },
        maxBytes: { type: 'integer', minimum: 1, maximum: READ_MAX },
        runId: { type: 'integer', minimum: 1, description: '挂进哪个任务（ssh_run_start 返回的 runId），可选' },
      },
      required: ['connection', 'path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: 'ssh_write_file',
    title: '写入远端小文件',
    description: `通过 SFTP 写入远端文件（最大 ${WRITE_MAX} 字节），先写 .part 再原子替换。目标已存在时必须 overwrite=true，且覆盖前要征得用户同意。目录必须已存在。改已有文件时建议带上读取时拿到的 expectSha256：文件在这期间被改过就拒绝写入（409），重新读取再改。`,
    inputSchema: {
      type: 'object',
      properties: {
        connection: { type: 'string' },
        path: { type: 'string', description: '远端目标路径' },
        content: { type: 'string', description: '文件内容' },
        encoding: { type: 'string', enum: ['utf8', 'base64'], description: 'content 的编码，默认 utf8' },
        overwrite: { type: 'boolean', description: '目标已存在时是否覆盖，默认 false' },
        expectSha256: {
          type: 'string',
          pattern: '^[0-9a-fA-F]{64}$',
          description: '只覆盖内容是这个 sha256 的版本（ssh_read_file 返回的）。带了它就不用 overwrite',
        },
        runId: { type: 'integer', minimum: 1, description: '挂进哪个任务（ssh_run_start 返回的 runId），可选' },
      },
      required: ['connection', 'path', 'content'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
  },
  {
    name: 'ssh_trust_host',
    title: '登记主机公钥',
    description:
      '把连接目标的主机公钥指纹登记为可信。只能在用户明确确认该 SHA256 指纹后调用；指纹必须与握手收到的一致，已有不同记录时拒绝覆盖；该主机已登记过其他类型公钥时需要管理员处理。',
    inputSchema: {
      type: 'object',
      properties: {
        connection: { type: 'string' },
        fingerprint: { type: 'string', description: '用户确认过的完整 SHA256:... 指纹' },
      },
      required: ['connection', 'fingerprint'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: 'ssh_run_start',
    title: '开一个任务',
    description:
      '在同一台机器上要做多步操作时先开一个任务，返回 runId；之后 ssh_exec、ssh_job_start、ssh_read_file、ssh_write_file 带上它，审计里这些步骤折成一条，能看到每一步。开任务本身不碰机器、不占使用次数，每一步照常计次、照常检查权限。',
    inputSchema: {
      type: 'object',
      properties: {
        connection: { type: 'string', description: '连接名，一个任务只用于这一台机器' },
        purpose: { type: 'string', description: '这次要做什么，一句话（最多 120 字），显示在审计里' },
      },
      required: ['connection'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: 'ssh_run_end',
    title: '结束任务',
    description:
      '做完后结束任务，返回步数（steps）、失败（failed，只数连不上、超时、网关出错这类没能完成的步骤）、被拒绝（denied），以及命令跑完但退出码不是 0 的步数（nonZeroExit，不算失败）。忘了调用也会在空闲 15 分钟后自动结束。',
    inputSchema: {
      type: 'object',
      properties: {
        runId: { type: 'integer', minimum: 1, description: 'ssh_run_start 返回的 runId' },
      },
      required: ['runId'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
];

type Json = Record<string, unknown>;

function rpcResult(id: unknown, result: unknown): Response {
  return Response.json({ jsonrpc: '2.0', id, result });
}

function rpcError(id: unknown, code: number, message: string, status = 200): Response {
  return Response.json({ jsonrpc: '2.0', id: id ?? null, error: { code, message } }, { status });
}

function text(t: string, isError = false) {
  return { content: [{ type: 'text', text: t }], isError };
}

/**
 * 后台命令的状态和这一段输出。超时、连接异常断开（命令没跑完、输出不完整）时标 isError；
 * 正常结束的不管退出码是几都不标，由调用方看 exitCode
 */
function jobText(r: JobView & { stopped?: boolean }) {
  const { ok: _, job, ...rest } = r;
  const failed = r.state === 'timeout' || r.state === 'abnormal';
  return text(JSON.stringify({ jobId: job, ...rest }, null, 2), failed);
}

function failText(f: Fail) {
  const extra = f.fingerprint ? `\n指纹: ${f.fingerprint}${f.keyType ? `（${f.keyType}）` : ''}` : '';
  return text(`错误 ${f.status}: ${f.error}${extra}`, true);
}

async function callTool(name: string, args: Json, env: Env, ctx: ExecutionContext, actor: Actor) {
  const who: Actor = { ...actor, name: `${actor.name}/mcp` };
  // token 的使用范围只取自鉴权结果，不读工具参数；范围和命令名单的检查在 Durable Object 里做
  const scope = scopeOf(actor);

  switch (name) {
    case 'ssh_list_connections': {
      const list = await listConns(env, optStr(args.group, 'group'), optStr(args.tag, 'tag'));
      return text(JSON.stringify(filterByScope(scope, list), null, 2));
    }
    case 'ssh_exec': {
      const p = {
        connection: connParam(args.connection),
        command: strParam(args.command, 'command'),
        directory: dirParam(args.directory),
        timeoutMs: optInt(args.timeoutMs, 'timeoutMs', 1, 3_600_000),
        pty: optBool(args.pty, 'pty'),
        privilege: optPrivilege(args.privilege),
        scope,
      };
      const failOnNonZero = optBool(args.failOnNonZeroExit, 'failOnNonZeroExit') ?? false;
      const e = { action: 'exec', connection: p.connection, detail: await execAuditDetail(env, p) };
      const parentId = await runParent(env, ctx, who, runParam(args.runId), e);
      const r = await audited(
        env,
        ctx,
        who,
        { ...e, parentId },
        async (started) => await stubFor(env, p.connection).exec({ ...p, audit: started }),
        (r) => (r.ok ? (r.timedOut ? 'timeout' : r.abnormal ? 'abnormal' : `exit=${r.exitCode}`) : failOutcome(r)),
      );
      if (!r.ok) return failText(r);
      const out = clip(r.stdout);
      const err = clip(r.stderr);
      const body: Json = { exitCode: r.exitCode, stdout: out.text, stderr: err.text };
      if (r.signal) body.signal = r.signal;
      if (r.timedOut) body.error = `命令执行超时（${p.timeoutMs ?? 30000}ms）`;
      if (r.abnormal) body.error = '[remote] 会话异常终止（无退出状态）';
      if (r.truncated || out.clipped || err.clipped) {
        body.truncated = `输出超过 ${MCP_OUTPUT_MAX} 字符已截断，完整内容请重定向到文件后用 cfssh download 取回`;
      }
      // 命令跑完拿到退出码（或被信号终止）就是调用成功，退出码交给调用方判断；
      // 超时、异常断开时命令没跑完、输出不完整，才算这次调用失败（已拿到的输出照样带上）
      const failed = r.timedOut || r.abnormal || (failOnNonZero && r.exitCode !== 0);
      return text(JSON.stringify(body, null, 2), failed);
    }
    case 'ssh_job_start': {
      const p = {
        connection: connParam(args.connection),
        command: strParam(args.command, 'command'),
        directory: dirParam(args.directory),
        timeoutMs: optInt(args.timeoutMs, 'timeoutMs', 1, JOB_TIMEOUT_MAX),
        pty: optBool(args.pty, 'pty'),
        privilege: optPrivilege(args.privilege),
        scope,
      };
      const e = { action: 'exec', connection: p.connection, detail: await execAuditDetail(env, p) };
      const parentId = await runParent(env, ctx, who, runParam(args.runId), e);
      const r = await audited(
        env,
        ctx,
        who,
        { ...e, parentId },
        async (started) => await stubFor(env, p.connection).startJob({ ...p, owner: who.name, audit: started }),
        (r) => (r.ok ? null : failOutcome(r)),
      );
      if (!r.ok) return failText(r);
      return text(JSON.stringify({ jobId: r.job, timeoutMs: r.timeoutMs }, null, 2));
    }
    case 'ssh_job_poll': {
      const p = {
        connection: connParam(args.connection),
        scope,
        owner: who.name,
        ownerSince: actorSince(who),
        job: jobParam(args.jobId),
        stdoutOffset: optInt(args.stdoutOffset, 'stdoutOffset', 0, Number.MAX_SAFE_INTEGER) ?? 0,
        stderrOffset: optInt(args.stderrOffset, 'stderrOffset', 0, Number.MAX_SAFE_INTEGER) ?? 0,
        waitMs: optInt(args.waitMs, 'waitMs', 0, JOB_WAIT_MAX) ?? 10_000,
      };
      const r = await stubFor(env, p.connection).pollJob(p);
      if (!r.ok) return failText(r);
      return jobText(r);
    }
    case 'ssh_job_stop': {
      const p = {
        connection: connParam(args.connection),
        scope,
        owner: who.name,
        ownerSince: actorSince(who),
        job: jobParam(args.jobId),
      };
      const r = await stubFor(env, p.connection).stopJob(p);
      if (!r.ok) return failText(r);
      return jobText(r);
    }
    case 'ssh_read_file': {
      const p = {
        connection: connParam(args.connection),
        path: pathParam(args.path),
        maxBytes: optInt(args.maxBytes, 'maxBytes', 1, READ_MAX) ?? READ_DEFAULT,
        scope,
      };
      const e = { action: 'read-file', connection: p.connection, detail: p.path };
      const parentId = await runParent(env, ctx, who, runParam(args.runId), e);
      const r = await audited(
        env,
        ctx,
        who,
        { ...e, parentId },
        async () => await stubFor(env, p.connection).readFile(p),
        (r) => (r.ok ? `ok size=${r.size}` : failOutcome(r)),
      );
      if (!r.ok) return failText(r);
      let body: string;
      try {
        body = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(r.data);
      } catch {
        body = `（二进制文件，${r.size} 字节，base64）\n${b64encode(r.data)}`;
      }
      // 版本单独一段，不混进文件内容
      return { content: [{ type: 'text', text: body }, { type: 'text', text: `sha256: ${r.sha256}` }], isError: false };
    }
    case 'ssh_write_file': {
      const encoding = optStr(args.encoding, 'encoding') ?? 'utf8';
      if (encoding !== 'utf8' && encoding !== 'base64') throw new HttpError(400, 'encoding 只能是 utf8 或 base64');
      if (typeof args.content !== 'string') throw new HttpError(400, 'content 必须是字符串');
      const data = encoding === 'base64' ? b64decode(args.content) : new TextEncoder().encode(args.content);
      if (data.byteLength > WRITE_MAX) throw new HttpError(413, `内容超过 ${WRITE_MAX} 字节，请用 cfssh upload`);
      const expect = optStr(args.expectSha256, 'expectSha256');
      if (expect !== undefined && !/^[0-9a-f]{64}$/i.test(expect)) throw new HttpError(400, 'expectSha256 必须是 64 位十六进制的 sha256');
      const p = {
        connection: connParam(args.connection),
        path: pathParam(args.path),
        data,
        overwrite: optBool(args.overwrite, 'overwrite') ?? false,
        expectSha256: expect?.toLowerCase(),
        scope,
      };
      const mode = p.expectSha256 ? `, if sha256=${p.expectSha256.slice(0, 12)}…` : p.overwrite ? ', overwrite' : '';
      const e = {
        action: 'write-file',
        connection: p.connection,
        detail: `${p.path} (${data.byteLength} bytes${mode})`,
      };
      const parentId = await runParent(env, ctx, who, runParam(args.runId), e);
      const r = await audited(
        env,
        ctx,
        who,
        { ...e, parentId },
        async () => await stubFor(env, p.connection).writeFile(p),
        (r) => (r.ok ? (r.overwritten ? 'overwritten' : 'created') : failOutcome(r)),
      );
      if (!r.ok) return failText(r);
      return text(`已写入 ${p.path}（${r.size} 字节${r.overwritten ? '，覆盖了原文件' : ''}）\nsha256: ${r.sha256}`);
    }
    case 'ssh_trust_host': {
      const fp = normalizeFingerprint(strParam(args.fingerprint, 'fingerprint'));
      if (!fp) throw new HttpError(400, 'fingerprint 必须是完整的 SHA256:... 指纹');
      const p = { connection: connParam(args.connection), fingerprint: fp, by: who.name, admin: actor.admin, scope };
      const r = await audited(
        env,
        ctx,
        who,
        { action: 'trust-host', connection: p.connection, detail: fp },
        async () => await stubFor(env, p.connection).trustHost(p),
        (r) => (r.ok ? r.result : failOutcome(r)),
      );
      if (!r.ok) return failText(r);
      return text(r.result === 'added' ? `已登记 ${r.keyType} ${r.fingerprint}` : `该公钥已登记过（${r.keyType} ${r.fingerprint}）`);
    }
    case 'ssh_run_start': {
      const r = await openRun(env, ctx, who, connParam(args.connection), optStr(args.purpose, 'purpose'));
      return text(
        JSON.stringify(
          { runId: r.run, idleTimeoutMs: r.idleTimeoutMs, maxDurationMs: r.maxDurationMs, maxSteps: r.maxSteps },
          null,
          2,
        ),
      );
    }
    case 'ssh_run_end': {
      const r = await endRun(env, who, intParam(args.runId, 'runId', 1, Number.MAX_SAFE_INTEGER));
      return text(
        JSON.stringify(
          { runId: r.run, steps: r.steps, failed: r.failed, denied: r.denied, nonZeroExit: r.nonZeroExit, reason: r.reason },
          null,
          2,
        ),
      );
    }
  }
  return null;
}

export async function handleMcp(req: Request, env: Env, ctx: ExecutionContext, actor: Actor): Promise<Response> {
  if (req.method !== 'POST') {
    return new Response('Method Not Allowed', { status: 405, headers: { Allow: 'POST' } });
  }
  let msg: Json;
  try {
    msg = await readJson(req, 4 * 1024 * 1024);
  } catch {
    return rpcError(null, -32700, 'Parse error', 400);
  }
  const id = msg.id;
  const method = msg.method;
  if (msg.jsonrpc !== '2.0' || typeof method !== 'string') {
    // 客户端发来的 JSON-RPC 响应（本服务器不发请求）或非法消息
    if (id !== undefined && method === undefined) return new Response(null, { status: 202 });
    return rpcError(id, -32600, 'Invalid Request', 400);
  }
  // 通知没有 id，不需要响应
  if (id === undefined || id === null) return new Response(null, { status: 202 });

  const params = (msg.params && typeof msg.params === 'object' ? msg.params : {}) as Json;
  switch (method) {
    case 'initialize': {
      const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
      return rpcResult(id, {
        protocolVersion: PROTOCOLS.includes(requested) ? requested : PROTOCOLS[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'cf-ssh-gateway', title: 'Cloudflare SSH 网关', version: VERSION },
        instructions: INSTRUCTIONS,
      });
    }
    case 'ping':
      return rpcResult(id, {});
    case 'tools/list':
      return rpcResult(id, { tools: TOOLS });
    case 'tools/call': {
      const name = params.name;
      const args = (params.arguments && typeof params.arguments === 'object' ? params.arguments : {}) as Json;
      if (typeof name !== 'string') return rpcError(id, -32602, '缺少工具名');
      try {
        const r = await callTool(name, args, env, ctx, actor);
        if (!r) return rpcError(id, -32602, `未知工具: ${name}`);
        return rpcResult(id, r);
      } catch (e) {
        if (e instanceof HttpError) return rpcResult(id, text(`错误 ${e.status}: ${e.message}`, true));
        console.error('mcp tool error', (e as Error)?.stack || e);
        return rpcResult(id, text('网关内部错误', true));
      }
    }
    case 'resources/list':
      return rpcResult(id, { resources: [] });
    case 'prompts/list':
      return rpcResult(id, { prompts: [] });
  }
  return rpcError(id, -32601, `Method not found: ${method}`);
}
