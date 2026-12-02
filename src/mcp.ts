import type { Env, Fail } from './env';
import type { Actor } from './auth';
import { listConns } from './db';
import { normalizeFingerprint } from './hostkey';
import {
  HttpError,
  audited,
  connParam,
  failOutcome,
  execAuditDetail,
  optBool,
  optPrivilege,
  optInt,
  optStr,
  pathParam,
  readJson,
  scopeOf,
  strParam,
  stubFor,
} from './http';
import { filterByScope } from './scope';
import { b64decode, b64encode } from './crypto';
import { VERSION } from './version';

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
- 令牌可能只允许访问部分连接，或带有自己的命令黑白名单（和连接的名单同时生效）。被拒绝（403）时如实告诉用户，不要换写法绕过。
- 令牌可能有有效期和使用次数上限（每次执行命令、读写文件、登记指纹各算一次）。报「token 已过期」或「token 的使用次数已用完」时不要重试，告诉用户去管理网页换新令牌或调整上限。
- 命令末尾启动后台进程时要重定向输出（> /tmp/x.log 2>&1 < /dev/null &），否则会等到超时。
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
      '在指定连接上执行 shell 命令，返回 exitCode/stdout/stderr。受连接和令牌配置的命令黑白名单限制。危险操作执行前必须先征得用户同意。',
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
      },
      required: ['connection', 'command'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
  },
  {
    name: 'ssh_read_file',
    title: '读取远端小文件',
    description: `通过 SFTP 读取远端文件（默认上限 ${READ_DEFAULT} 字节，最大 ${READ_MAX}）。UTF-8 文本原样返回，否则返回 base64。`,
    inputSchema: {
      type: 'object',
      properties: {
        connection: { type: 'string' },
        path: { type: 'string', description: '远端文件路径' },
        maxBytes: { type: 'integer', minimum: 1, maximum: READ_MAX },
      },
      required: ['connection', 'path'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: 'ssh_write_file',
    title: '写入远端小文件',
    description: `通过 SFTP 写入远端文件（最大 ${WRITE_MAX} 字节），先写 .part 再原子替换。目标已存在时必须 overwrite=true，且覆盖前要征得用户同意。目录必须已存在。`,
    inputSchema: {
      type: 'object',
      properties: {
        connection: { type: 'string' },
        path: { type: 'string', description: '远端目标路径' },
        content: { type: 'string', description: '文件内容' },
        encoding: { type: 'string', enum: ['utf8', 'base64'], description: 'content 的编码，默认 utf8' },
        overwrite: { type: 'boolean', description: '目标已存在时是否覆盖，默认 false' },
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
        directory: optStr(args.directory, 'directory'),
        timeoutMs: optInt(args.timeoutMs, 'timeoutMs', 1, 3_600_000),
        pty: optBool(args.pty, 'pty'),
        privilege: optPrivilege(args.privilege),
        scope,
      };
      const r = await audited(
        env,
        ctx,
        who,
        { action: 'exec', connection: p.connection, detail: await execAuditDetail(env, p) },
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
      return text(JSON.stringify(body, null, 2), r.exitCode !== 0 || r.timedOut || r.abnormal);
    }
    case 'ssh_read_file': {
      const p = {
        connection: connParam(args.connection),
        path: pathParam(args.path),
        maxBytes: optInt(args.maxBytes, 'maxBytes', 1, READ_MAX) ?? READ_DEFAULT,
        scope,
      };
      const r = await audited(
        env,
        ctx,
        who,
        { action: 'read-file', connection: p.connection, detail: p.path },
        async () => await stubFor(env, p.connection).readFile(p),
        (r) => (r.ok ? `ok size=${r.size}` : failOutcome(r)),
      );
      if (!r.ok) return failText(r);
      try {
        return text(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(r.data));
      } catch {
        return text(`（二进制文件，${r.size} 字节，base64）\n${b64encode(r.data)}`);
      }
    }
    case 'ssh_write_file': {
      const encoding = optStr(args.encoding, 'encoding') ?? 'utf8';
      if (encoding !== 'utf8' && encoding !== 'base64') throw new HttpError(400, 'encoding 只能是 utf8 或 base64');
      if (typeof args.content !== 'string') throw new HttpError(400, 'content 必须是字符串');
      const data = encoding === 'base64' ? b64decode(args.content) : new TextEncoder().encode(args.content);
      if (data.byteLength > WRITE_MAX) throw new HttpError(413, `内容超过 ${WRITE_MAX} 字节，请用 cfssh upload`);
      const p = {
        connection: connParam(args.connection),
        path: pathParam(args.path),
        data,
        overwrite: optBool(args.overwrite, 'overwrite') ?? false,
        scope,
      };
      const r = await audited(
        env,
        ctx,
        who,
        { action: 'write-file', connection: p.connection, detail: `${p.path} (${data.byteLength} bytes${p.overwrite ? ', overwrite' : ''})` },
        async () => await stubFor(env, p.connection).writeFile(p),
        (r) => (r.ok ? (r.overwritten ? 'overwritten' : 'created') : failOutcome(r)),
      );
      if (!r.ok) return failText(r);
      return text(`已写入 ${p.path}（${r.size} 字节${r.overwritten ? '，覆盖了原文件' : ''}）`);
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
