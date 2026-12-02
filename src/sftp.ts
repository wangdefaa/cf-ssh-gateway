import { Buffer } from 'node:buffer';
import type { SFTPWrapper, Stats } from 'ssh2';

/** SFTP 状态码 */
const NO_SUCH_FILE = 2;
const PERMISSION_DENIED = 3;

/** 网关内部错误：status 是返回给调用方的 HTTP 状态码 */
export class GwError extends Error {
  constructor(
    public status: number,
    message: string,
    public extra: {
      fingerprint?: string;
      keyType?: string;
      expectedOffset?: number;
      installed?: string;
      hop?: string | null;
      host?: string;
      port?: number;
      privilegeError?: string;
    } = {},
  ) {
    super(message);
  }
}

/**
 * SSH 通道打不开。safe=true 表示可以确定远端什么都没执行（服务端明确拒绝开通道、连接已断开、
 * 或只是打开 SFTP 子系统），调用方可以换连接重试；safe=false 时命令可能已经发出，不能重试。
 */
export class ChannelOpenError extends Error {
  constructor(
    message: string,
    public safe: boolean,
  ) {
    super(message);
  }
}

export function sftpError(e: unknown, path: string): GwError {
  const code = (e as { code?: number })?.code;
  if (code === NO_SUCH_FILE) return new GwError(404, `远端路径不存在: ${path}`);
  if (code === PERMISSION_DENIED) return new GwError(403, `远端权限不足: ${path}`);
  if (e instanceof GwError) return e;
  return new GwError(502, `SFTP 操作失败（${path}）: ${(e as Error)?.message ?? e}`);
}

export const SFTP_CHUNK = 32 * 1024;
export const SFTP_DEPTH = 32;

export function remoteDirname(p: string): string {
  const trimmed = p.length > 1 ? p.replace(/\/+$/, '') : p;
  const i = trimmed.lastIndexOf('/');
  if (i < 0) return '.';
  if (i === 0) return '/';
  return trimmed.slice(0, i);
}

export function remoteBasename(p: string): string {
  const trimmed = p.length > 1 ? p.replace(/\/+$/, '') : p;
  return trimmed.slice(trimmed.lastIndexOf('/') + 1);
}

/** 临时文件放在目标同目录（保证 rename 在同一文件系统），用隐藏名和专用后缀避免撞上无关文件 */
export function tempPaths(p: string): { part: string; meta: string } {
  const dir = remoteDirname(p);
  const base = remoteBasename(p);
  const prefix = dir === '.' ? '' : dir === '/' ? '/' : `${dir}/`;
  return { part: `${prefix}.${base}.cfssh-part`, meta: `${prefix}.${base}.cfssh-meta` };
}

export function joinRemote(a: string, b: string): string {
  return a.endsWith('/') ? a + b : `${a}/${b}`;
}

export function stat(s: SFTPWrapper, path: string): Promise<Stats | null> {
  return new Promise((resolve, reject) =>
    s.stat(path, (err, st) => {
      if (err) return (err as { code?: number }).code === NO_SUCH_FILE ? resolve(null) : reject(sftpError(err, path));
      resolve(st);
    }),
  );
}

export function lstat(s: SFTPWrapper, path: string): Promise<Stats | null> {
  return new Promise((resolve, reject) =>
    s.lstat(path, (err, st) => {
      if (err) return (err as { code?: number }).code === NO_SUCH_FILE ? resolve(null) : reject(sftpError(err, path));
      resolve(st);
    }),
  );
}

/** mode：新建文件时的权限（不传按服务端默认） */
export function open(s: SFTPWrapper, path: string, flags: string, mode?: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const done = (err: Error | null | undefined, h: Buffer) => (err ? reject(sftpError(err, path)) : resolve(h));
    if (mode === undefined) s.open(path, flags as never, done);
    else s.open(path, flags as never, { mode }, done);
  });
}

export function chmod(s: SFTPWrapper, path: string, mode: number): Promise<void> {
  return new Promise((resolve, reject) => s.chmod(path, mode, (err) => (err ? reject(sftpError(err, path)) : resolve())));
}

export function closeHandle(s: SFTPWrapper, h: Buffer): Promise<void> {
  return new Promise((resolve, reject) => s.close(h, (err) => (err ? reject(err) : resolve())));
}

function writeAt(s: SFTPWrapper, h: Buffer, buf: Buffer, pos: number): Promise<void> {
  return new Promise((resolve, reject) =>
    s.write(h, buf, 0, buf.length, pos, (err) => (err ? reject(err) : resolve())),
  );
}

function readAt(s: SFTPWrapper, h: Buffer, len: number, pos: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const buf = Buffer.alloc(len);
    s.read(h, buf, 0, len, pos, (err, n) => {
      // 读到文件末尾时 ssh2 返回 EOF 错误（code 1）
      if (err) return (err as { code?: number }).code === 1 ? resolve(buf.subarray(0, 0)) : reject(err);
      resolve(buf.subarray(0, n));
    });
  });
}

/** 读满 len 字节（短读时继续读），遇到 EOF 提前返回 */
async function readFull(s: SFTPWrapper, h: Buffer, len: number, pos: number): Promise<Buffer> {
  const parts: Buffer[] = [];
  let got = 0;
  while (got < len) {
    const b = await readAt(s, h, len - got, pos + got);
    if (b.length === 0) break;
    parts.push(b);
    got += b.length;
  }
  return parts.length === 1 ? parts[0] : Buffer.concat(parts);
}

export function readdir(s: SFTPWrapper, path: string): Promise<{ filename: string; attrs: Stats }[]> {
  return new Promise((resolve, reject) =>
    s.readdir(path, (err, list) => (err ? reject(sftpError(err, path)) : resolve(list as never))),
  );
}

export function mkdir(s: SFTPWrapper, path: string): Promise<void> {
  return new Promise((resolve, reject) => s.mkdir(path, (err) => (err ? reject(sftpError(err, path)) : resolve())));
}

export function unlink(s: SFTPWrapper, path: string): Promise<void> {
  return new Promise((resolve, reject) => s.unlink(path, (err) => (err ? reject(sftpError(err, path)) : resolve())));
}

function rename(s: SFTPWrapper, from: string, to: string): Promise<void> {
  return new Promise((resolve, reject) => s.rename(from, to, (err) => (err ? reject(sftpError(err, to)) : resolve())));
}

/**
 * 原子替换：优先用 posix-rename@openssh.com。不支持时做不到原子：先把原文件挪到一边，新文件就位后再删掉它；
 * 就位失败就把原文件挪回去，不会落得原文件和新文件都没了
 */
export async function renameOver(s: SFTPWrapper, from: string, to: string): Promise<void> {
  let supported = true;
  try {
    await new Promise<void>((resolve, reject) => {
      try {
        s.ext_openssh_rename(from, to, (err) => (err ? reject(sftpError(err, to)) : resolve()));
      } catch (e) {
        supported = false;
        reject(e);
      }
    });
    return;
  } catch (e) {
    if (supported) throw e;
  }
  if (!(await stat(s, to))) return rename(s, from, to);
  const rand = [...crypto.getRandomValues(new Uint8Array(6))].map((b) => b.toString(16).padStart(2, '0')).join('');
  const backup = `${to}.cfssh-old.${rand}`;
  await rename(s, to, backup);
  try {
    await rename(s, from, to);
  } catch (e) {
    await rename(s, backup, to).catch(() => {});
    throw e;
  }
  await unlink(s, backup).catch(() => {});
}

export async function readSmallFile(s: SFTPWrapper, path: string, size: number): Promise<Buffer> {
  const h = await open(s, path, 'r');
  try {
    const parts: Promise<Buffer>[] = [];
    for (let pos = 0; pos < size; pos += SFTP_CHUNK) parts.push(readFull(s, h, Math.min(SFTP_CHUNK, size - pos), pos));
    return Buffer.concat(await Promise.all(parts));
  } finally {
    await closeHandle(s, h).catch(() => {});
  }
}

/**
 * 只用于网关自己的临时文件：先删掉同名项（如果是符号链接，删的是链接本身），再排他创建（O_EXCL），
 * 不会顺着别人预先放好的符号链接写到其他文件上。mode：创建时的权限（不传按服务端默认）
 */
export async function writeWholeFile(s: SFTPWrapper, path: string, data: Uint8Array, mode?: number): Promise<void> {
  const existing = await lstat(s, path);
  if (existing?.isDirectory()) throw new GwError(400, `临时文件路径被目录占用: ${path}`);
  if (existing) await unlink(s, path);
  const h = await open(s, path, 'wx', mode);
  try {
    const buf = Buffer.from(data.buffer, data.byteOffset, data.byteLength);
    const jobs: Promise<void>[] = [];
    for (let pos = 0; pos < buf.length; pos += SFTP_CHUNK) {
      jobs.push(writeAt(s, h, buf.subarray(pos, Math.min(pos + SFTP_CHUNK, buf.length)), pos));
      if (jobs.length >= SFTP_DEPTH) await Promise.all(jobs.splice(0));
    }
    await Promise.all(jobs);
  } catch (e) {
    throw sftpError(e, path);
  } finally {
    await closeHandle(s, h).catch(() => {});
  }
}

/**
 * 把请求体按 32KB 分片并发写入（最多 SFTP_DEPTH 个在途），返回写完后的偏移。
 * 高延迟线路上比逐块等待确认快一个数量级。
 */
export async function pipelinedWrite(
  s: SFTPWrapper,
  h: Buffer,
  body: ReadableStream<Uint8Array>,
  start: number,
  limit: number,
): Promise<number> {
  const reader = body.getReader();
  const inflight = new Set<Promise<void>>();
  let firstErr: unknown;
  let pos = start;
  const issue = (buf: Buffer, at: number) => {
    const p: Promise<void> = writeAt(s, h, buf, at)
      .catch((e) => {
        firstErr ??= e;
      })
      .finally(() => inflight.delete(p));
    inflight.add(p);
  };
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (firstErr) throw firstErr;
      if (pos + value.byteLength > limit) throw new GwError(400, '上传数据超过声明的文件大小');
      const buf = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
      for (let i = 0; i < buf.length; i += SFTP_CHUNK) {
        const piece = buf.subarray(i, Math.min(i + SFTP_CHUNK, buf.length));
        while (inflight.size >= SFTP_DEPTH) await Promise.race(inflight);
        if (firstErr) throw firstErr;
        issue(piece, pos);
        pos += piece.length;
      }
    }
  } catch (e) {
    reader.cancel().catch(() => {});
    await Promise.allSettled([...inflight]);
    throw e instanceof GwError ? e : sftpError(e, '上传');
  }
  await Promise.allSettled([...inflight]);
  if (firstErr) throw sftpError(firstErr, '上传');
  return pos;
}

/** 从 start 读到 end，按顺序输出；保持 SFTP_DEPTH 个读请求在途 */
export function pipelinedReadStream(
  s: SFTPWrapper,
  h: Buffer,
  start: number,
  end: number,
  onDone: () => void,
): ReadableStream<Uint8Array> {
  let next = start;
  const queue: Promise<Buffer>[] = [];
  let finished = false;
  const finish = () => {
    if (finished) return;
    finished = true;
    closeHandle(s, h).catch(() => {});
    onDone();
  };
  const fill = () => {
    while (queue.length < SFTP_DEPTH && next < end) {
      const len = Math.min(SFTP_CHUNK, end - next);
      const p = readFull(s, h, len, next);
      p.catch(() => {});
      queue.push(p);
      next += len;
    }
  };
  const source: UnderlyingByteSource = {
    type: 'bytes',
    async pull(c) {
      try {
        fill();
        const p = queue.shift();
        if (!p) {
          finish();
          c.close();
          return;
        }
        const b = await p;
        if (b.length === 0) throw new Error('远端文件在下载过程中变短');
        c.enqueue(new Uint8Array(b.buffer, b.byteOffset, b.byteLength));
        fill();
        if (queue.length === 0 && next >= end) {
          finish();
          c.close();
        }
      } catch (e) {
        finish();
        c.error(e);
      }
    },
    cancel() {
      finish();
    },
  };
  return new ReadableStream(source) as ReadableStream<Uint8Array>;
}

export interface UploadMeta {
  v: 2;
  /** 客户端给出的源文件标识（主机、路径、大小、mtime、inode 的哈希），不同来源的上传不会互相续传 */
  fileId: string;
  size: number;
  mtime: number;
  committed: number;
}

export async function readMeta(s: SFTPWrapper, path: string): Promise<UploadMeta | null> {
  const st = await lstat(s, path);
  if (!st || !st.isFile() || st.size > 4096) return null;
  try {
    const m = JSON.parse((await readSmallFile(s, path, st.size)).toString('utf8')) as UploadMeta;
    if (m.v !== 2 || typeof m.fileId !== 'string' || !Number.isInteger(m.size) || !Number.isInteger(m.committed)) return null;
    return m;
  } catch {
    return null;
  }
}

export async function writeMeta(s: SFTPWrapper, path: string, m: UploadMeta): Promise<void> {
  await writeWholeFile(s, path, new TextEncoder().encode(JSON.stringify(m)));
}
