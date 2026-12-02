// sudo / su 提权的命令构造与输出状态机（纯逻辑模块，无外部运行时依赖，Node 可直接擦除类型加载）。

export type PrivilegeKind = 'sudo' | 'su';

export interface PrivilegeSpec {
  kind: PrivilegeKind;
  /** 目标用户，调用方已经用 isValidUnixUser 校验过 */
  user: string;
  /** 要自动输入的密码；null 表示没有可用密码 */
  password: string | null;
  /** 远端要执行的命令（已经过命令策略检查，可能带 `cd 目录 && ` 前缀），原样作为 shell 脚本执行 */
  command: string;
  /** 这次执行是否分配了 PTY。PTY 下 stdout 和 stderr 合在一起，都从 stdout 来 */
  pty: boolean;
  /** 每次执行随机生成，只含 [a-z0-9]，长度 >= 16；测试里可以固定 */
  nonce: string;
}

export type PrivilegeErrorCode =
  | 'wrong_password' // 发过密码后又被要求输入，或提权程序明确报认证失败
  | 'password_required' // 需要密码但 password 为 null（含 sudo -n 报 a password is required）
  | 'need_tty' // 提权程序要求终端
  | 'not_allowed' // 不在 sudoers 里、不允许执行
  | 'auth_failed'; // 其他「没能开始执行」的情况

export interface PrivilegeError {
  code: PrivilegeErrorCode;
  /** 给用户看的中文说明，可以附带远端原话（去掉密码） */
  message: string;
  /** 只有 need_tty 且这次 spec.pty 为 false 时为 true：调用方可以分配 PTY 重试一次 */
  retryWithPty?: boolean;
}

export interface PrivilegeActions {
  /** 往远端标准输入写数据（发密码时调用，参数是 password + '\n'） */
  write(data: string): void;
  /** 确认目标命令开始执行时调用一次。调用方据此关闭远端标准输入（非 PTY 时） */
  started(): void;
  /** 中止：调用方关闭通道，把 error 返回给用户。整个生命周期最多调用一次 */
  abort(error: PrivilegeError): void;
}

/** 提权阶段单个流缓存上限（64 KiB） */
const MAX_PRIV_BUFFER = 64 * 1024;

const EMPTY = new Uint8Array(0);
const enc = new TextEncoder();
const dec = new TextDecoder();

const UNIX_USER_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/;
const SU_PROMPT_KEYWORD_RE = /password|passwort|mot de passe|contraseña|senha|密码|密碼|パスワード/iu;

const NOT_ALLOWED_PATTERNS = [
  'is not in the sudoers file',
  'is not allowed to execute',
  'is not allowed to run sudo',
  'may not run sudo',
];

const NEED_TTY_PATTERNS = [
  'must be run from a terminal',
  'standard in must be a tty',
  'no tty present',
  'you must have a tty',
  'a terminal is required',
];

const PASSWORD_REQUIRED_PATTERNS = ['a password is required'];

const AUTH_FAIL_PATTERNS = ['authentication failure', 'incorrect password', 'sorry, try again'];

interface SuPromptSpan {
  /** 该提示所在段（上一个 \n 之后）的字符起点 */
  start: number;
  /** 提示结尾冒号（: 或 ：）在解码文本中的字符下标 */
  colon: number;
  /** 提示结尾（含冒号后的水平空白）在解码文本中的字符终点 */
  end: number;
}

/** 用户名校验：以字母或 _ 开头，后面是字母、数字、_、.、-，总长 1–32 */
export function isValidUnixUser(u: string): boolean {
  return typeof u === 'string' && UNIX_USER_RE.test(u);
}

/** POSIX shell 单引号转义：'abc' → 'abc'，带单引号的用 '\'' 拼接 */
export function shQuote(s: string): string {
  return `'${s.split("'").join("'\\''")}'`;
}

/** sudo 的密码提示串，测试和调用方用来识别：`[cfssh-sudo-${nonce}]` */
export function sudoPrompt(nonce: string): string {
  return `[cfssh-sudo-${nonce}]`;
}

/** 命令开始执行的标记：`cfssh-start-${nonce}` */
export function startMarker(nonce: string): string {
  return `cfssh-start-${nonce}`;
}

/**
 * 整条远端命令，交给 ssh2 的 exec。
 * 内层 sh 先把 stdin 接到 /dev/null、另起一行打印开始标记，再用 `exec sh -c "$1"` 执行用户命令：
 * 用户命令作为参数传入，标记打印之前不会被解析，命令有语法错误也是命令自己的错误（退出码 2），不会被当成提权失败。
 * 外层用 `env LC_ALL=C`，csh / tcsh 登录 shell 也能解析。
 */
export function buildPrivilegedCommand(spec: PrivilegeSpec): string {
  const S = startMarker(spec.nonce);
  const inner = `unset LC_ALL; exec </dev/null; printf '\\n%s\\n' ${shQuote(S)}; exec sh -c "$1"`;
  const run = `sh -c ${shQuote(inner)} cfssh ${shQuote(spec.command)}`;
  if (spec.kind === 'sudo') {
    if (spec.password !== null) {
      const P = sudoPrompt(spec.nonce);
      return `env LC_ALL=C sudo -S -p ${shQuote(P)} -u ${shQuote(spec.user)} -- ${run}`;
    }
    return `env LC_ALL=C sudo -n -u ${shQuote(spec.user)} -- ${run}`;
  }
  return `env LC_ALL=C su -c ${shQuote(run)} ${shQuote(spec.user)}`;
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length === 0) return b.length === 0 ? EMPTY : new Uint8Array(b);
  if (b.length === 0) return new Uint8Array(a);
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function indexOfBytes(haystack: Uint8Array, needle: Uint8Array, fromIndex: number): number {
  const limit = haystack.length - needle.length;
  if (needle.length === 0 || fromIndex > limit) return -1;
  const first = needle[0];
  outer: for (let i = Math.max(0, fromIndex); i <= limit; i++) {
    if (haystack[i] !== first) continue;
    for (let j = 1; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

function countOccurrences(text: string, sub: string): number {
  if (!sub) return 0;
  let count = 0;
  let pos = 0;
  while ((pos = text.indexOf(sub, pos)) !== -1) {
    count++;
    pos += sub.length;
  }
  return count;
}

/**
 * 判断一段不含 \n 的文字是否匹配 su 密码提示。
 * 若匹配，返回结尾冒号在 seg 内的下标及去除了结尾空白后的冒号位置；否则返回 -1。
 */
function matchSuPromptColon(seg: string): number {
  let end = seg.length;
  while (end > 0) {
    const c = seg.charCodeAt(end - 1);
    if (c === 0x20 || c === 0x09 || c === 0x0d) end--;
    else break;
  }
  if (end === 0) return -1;
  const colon = seg[end - 1];
  if (colon !== ':' && colon !== '：') return -1; // i18n-skip
  if (!SU_PROMPT_KEYWORD_RE.test(seg.slice(0, end))) return -1;
  return end - 1;
}

function stripPasswordAll(text: string, password: string | null): string {
  if (password === null || password.length === 0) return text;
  let out = text;
  while (out.includes(password)) {
    out = out.split(password).join('');
  }
  return out;
}

function stripSuPromptLines(text: string): string {
  const lines = text.split('\n');
  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (matchSuPromptColon(lines[i]) !== -1) {
      if (i === lines.length - 1) out.push('');
      continue;
    }
    out.push(lines[i]);
  }
  return out.join('\n');
}

/** 去掉首尾多余的空行；若只剩空白则返回空串，否则保留原有的行尾换行形态 */
function stripEdgeBlankLines(s: string): string {
  if (!/\S/.test(s)) return '';
  const lines = s.split('\n');
  let first = 0;
  while (first < lines.length && !/\S/.test(lines[first])) first++;
  let last = lines.length - 1;
  while (last > first && !/\S/.test(lines[last])) last--;
  let out = lines.slice(first, last + 1).join('\n');
  if (last < lines.length - 1) out += '\n';
  return out;
}

function clipDetail(s: string, maxChars = 500): string {
  const trimmed = s.trim();
  if (!trimmed) return '';
  const chars = Array.from(trimmed);
  return chars.length > maxChars ? `${chars.slice(0, maxChars).join('')}…` : trimmed;
}

function includesAny(lower: string, patterns: readonly string[]): boolean {
  for (const p of patterns) {
    if (lower.includes(p)) return true;
  }
  return false;
}

export class PrivilegeFilter {
  private readonly spec: PrivilegeSpec;
  private readonly actions: PrivilegeActions;
  private readonly promptStr: string;
  private readonly markerBytes: Uint8Array;

  private isStarted = false;
  private abortedError: PrivilegeError | null = null;
  private passwordSent = false;

  private stdoutBuf: Uint8Array = EMPTY;
  private stderrBuf: Uint8Array = EMPTY;
  private pendingStderr: Uint8Array = EMPTY;

  private readonly stdoutSuSpans: SuPromptSpan[] = [];
  private readonly stderrSuSpans: SuPromptSpan[] = [];

  constructor(spec: PrivilegeSpec, actions: PrivilegeActions) {
    this.spec = spec;
    this.actions = actions;
    this.promptStr = sudoPrompt(spec.nonce);
    this.markerBytes = enc.encode(startMarker(spec.nonce));
  }

  /** 已确认目标命令开始执行 */
  get started(): boolean {
    return this.isStarted;
  }

  /** 喂入一块 stdout 数据，返回应该放进结果 stdout 的部分（可能为空） */
  stdout(chunk: Uint8Array): Uint8Array {
    if (this.abortedError !== null) return EMPTY;
    if (this.isStarted) {
      return chunk.length === 0 ? EMPTY : new Uint8Array(chunk);
    }

    const room = MAX_PRIV_BUFFER - this.stdoutBuf.length;
    const head = chunk.length > room ? chunk.subarray(0, room) : chunk;
    const tail = chunk.length > room ? chunk.subarray(room) : EMPTY;
    const combined = concatBytes(this.stdoutBuf, head);

    const marker = this.findStartMarker(combined);
    if (marker !== null) {
      // 标记和它前面的内容在同一块里到达：提权程序没有等输入，前面像提示的文字不是真提示，
      // 不做提示识别（否则会在命令已经开始后才发密码），直接进入执行阶段
      const preBytes = combined.subarray(0, marker.start);
      this.stdoutBuf = preBytes;

      this.isStarted = true;
      if (!this.spec.pty) {
        const cleanedErr = this.cleanStreamBytes(this.stderrBuf, this.stderrSuSpans);
        const cleanedOut = this.cleanStreamBytes(this.stdoutBuf, this.stdoutSuSpans);
        const merged = this.joinCleanedStreams(cleanedErr, cleanedOut);
        this.pendingStderr = merged ? enc.encode(merged) : EMPTY;
      }
      this.stdoutBuf = EMPTY;
      this.stderrBuf = EMPTY;

      const postBytes = concatBytes(combined.subarray(marker.end), tail);
      this.actions.started();
      return postBytes;
    }

    this.stdoutBuf = combined;
    if (tail.length > 0) {
      this.abortOverLimit();
      return EMPTY;
    }

    this.checkPrivilegeStage();
    return EMPTY;
  }

  /** 喂入一块 stderr 数据（PTY 模式不会调用），返回应该放进结果 stderr 的部分 */
  stderr(chunk: Uint8Array): Uint8Array {
    if (this.abortedError !== null) return EMPTY;
    if (this.isStarted) {
      if (this.pendingStderr.length > 0) {
        const pending = this.pendingStderr;
        this.pendingStderr = EMPTY;
        return concatBytes(pending, chunk);
      }
      return chunk.length === 0 ? EMPTY : new Uint8Array(chunk);
    }

    const room = MAX_PRIV_BUFFER - this.stderrBuf.length;
    if (chunk.length > room) {
      this.stderrBuf = concatBytes(this.stderrBuf, chunk.subarray(0, room));
      this.abortOverLimit();
      return EMPTY;
    }

    this.stderrBuf = concatBytes(this.stderrBuf, chunk);
    this.checkPrivilegeStage();
    return EMPTY;
  }

  /**
   * 通道关闭时调用一次。返回还没交出去、应补到结果末尾的数据，以及最终错误：
   * 没有开始执行就结束时必须给出 error（之前已经 abort 过的，返回同一个 error）。
   */
  finish(exitCode: number | null): { stdout: Uint8Array; stderr: Uint8Array; error?: PrivilegeError } {
    if (this.isStarted) {
      const stderr = this.pendingStderr;
      this.pendingStderr = EMPTY;
      return { stdout: EMPTY, stderr };
    }

    // 没能开始执行时交出的 stderr 和报错里附带的原话同一个规则（见 errorDetail）
    const detail = this.errorDetail();
    const stderrBytes = detail ? enc.encode(detail.endsWith('\n') ? detail : `${detail}\n`) : EMPTY;

    if (this.abortedError !== null) {
      return { stdout: EMPTY, stderr: stderrBytes, error: this.abortedError };
    }

    const detected = this.detectErrorFromTexts(dec.decode(this.stdoutBuf), dec.decode(this.stderrBuf));
    if (detected !== null) {
      return { stdout: EMPTY, stderr: stderrBytes, error: detected };
    }

    const d = clipDetail(detail);
    const message =
      exitCode !== null
        ? d
          ? `没能确认命令开始执行（退出码 ${exitCode}）: ${d}`
          : `没能确认命令开始执行（退出码 ${exitCode}）`
        : d
          ? `没能确认命令开始执行: ${d}`
          : '没能确认命令开始执行';
    return {
      stdout: EMPTY,
      stderr: stderrBytes,
      error: { code: 'auth_failed', message },
    };
  }

  /** 在 stdout 字节缓冲中查找第一处完整的一行开始标记 S */
  private findStartMarker(buf: Uint8Array): { start: number; end: number } | null {
    const mLen = this.markerBytes.length;
    let searchFrom = 0;
    while (searchFrom <= buf.length - mLen - 1) {
      const pos = indexOfBytes(buf, this.markerBytes, searchFrom);
      if (pos === -1) return null;

      let markerEnd = -1;
      const after = pos + mLen;
      if (after < buf.length && buf[after] === 0x0a) {
        markerEnd = after + 1;
      } else if (this.spec.pty && after + 1 < buf.length && buf[after] === 0x0d && buf[after + 1] === 0x0a) {
        markerEnd = after + 2;
      }

      if (markerEnd !== -1 && this.isValidMarkerLineStart(buf, pos)) {
        return { start: pos, end: markerEnd };
      }
      searchFrom = pos + 1;
    }
    return null;
  }

  /**
   * 标记必须位于行首（流开头、\n 之后、PTY 下的 \r 之后），
   * 或紧跟在同一行无换行的密码提示（及可选回显密码）之后。
   */
  private isValidMarkerLineStart(buf: Uint8Array, pos: number): boolean {
    if (pos === 0) return true;
    const prev = buf[pos - 1];
    if (prev === 0x0a) return true;
    if (this.spec.pty && prev === 0x0d) return true;

    let lineStart = pos - 1;
    while (lineStart > 0 && buf[lineStart - 1] !== 0x0a) {
      lineStart--;
    }
    const rawPrefix = dec.decode(buf.subarray(lineStart, pos));
    if (this.spec.kind === 'sudo') {
      const withoutPrompt = rawPrefix.split(this.promptStr).join('');
      if (withoutPrompt.length === rawPrefix.length) return false;
      const rest = stripPasswordAll(withoutPrompt, this.spec.password);
      return /^[ \t\r]*$/.test(rest);
    }
    if (matchSuPromptColon(rawPrefix) !== -1) return true;
    if (this.spec.password !== null && this.spec.password.length > 0) {
      return matchSuPromptColon(stripPasswordAll(rawPrefix, this.spec.password)) !== -1;
    }
    return false;
  }

  /** 提权阶段的提示识别与报错识别 */
  private checkPrivilegeStage(): void {
    if (this.abortedError !== null || this.isStarted) return;

    const stdoutText = dec.decode(this.stdoutBuf);
    const stderrText = this.spec.pty ? '' : dec.decode(this.stderrBuf);

    if (this.spec.kind === 'sudo') {
      const total =
        countOccurrences(stdoutText, this.promptStr) +
        (this.spec.pty ? 0 : countOccurrences(stderrText, this.promptStr));
      if (total >= 1 && !this.passwordSent) {
        if (this.spec.password === null) {
          const d = clipDetail(this.errorDetail());
          this.abortWithError({
            code: 'password_required',
            message: d ? `sudo 需要密码，但未配置提权密码: ${d}` : 'sudo 需要密码，但未配置提权密码',
          });
          return;
        }
        this.passwordSent = true;
        this.actions.write(`${this.spec.password}\n`);
        if (this.abortedError !== null || this.isStarted) return;
      }
      if (total >= 2) {
        this.abortWithError({ code: 'wrong_password', message: 'sudo 提权密码错误' });
        return;
      }
    } else {
      this.scanSuPrompt(stdoutText, this.stdoutSuSpans);
      if (this.abortedError !== null || this.isStarted) return;
      if (!this.spec.pty) {
        this.scanSuPrompt(stderrText, this.stderrSuSpans);
        if (this.abortedError !== null || this.isStarted) return;
      }
    }

    const err = this.detectErrorFromTexts(stdoutText, stderrText);
    if (err !== null) {
      this.abortWithError(err);
    }
  }

  /** 检查单个流末尾（不以 \n 结束的最后一段）是否出现新的 su 密码提示 */
  private scanSuPrompt(text: string, spans: SuPromptSpan[]): void {
    if (!text || text.endsWith('\n')) return;
    const lastNl = text.lastIndexOf('\n');
    const segStart = lastNl + 1;
    const seg = text.slice(segStart);
    if (!seg) return;

    // 若本段已有识别过的提示，先把该提示末尾新追加的水平空白纳入 span.end，并只在其后继续找新提示
    let subOffset = 0;
    const prev = spans.length > 0 ? spans[spans.length - 1] : undefined;
    if (prev !== undefined && prev.start === segStart) {
      let ext = prev.end;
      while (ext < text.length) {
        const ch = text.charCodeAt(ext);
        if (ch === 0x20 || ch === 0x09) ext++;
        else break;
      }
      prev.end = ext;
      subOffset = prev.colon + 1 - segStart;
    }

    if (subOffset >= seg.length) return;
    const subSeg = seg.slice(subOffset);
    const relColon = matchSuPromptColon(subSeg);
    if (relColon === -1) return;

    const absColon = segStart + subOffset + relColon;
    if (prev !== undefined && prev.colon === absColon) return;

    let promptEnd = absColon + 1;
    while (promptEnd < text.length) {
      const ch = text.charCodeAt(promptEnd);
      if (ch === 0x20 || ch === 0x09) promptEnd++;
      else break;
    }
    spans.push({
      start: segStart + subOffset,
      colon: absColon,
      end: promptEnd,
    });

    if (!this.passwordSent) {
      if (this.spec.password === null) {
        const d = clipDetail(this.errorDetail());
        this.abortWithError({
          code: 'password_required',
          message: d ? `su 需要密码，但未配置提权密码: ${d}` : 'su 需要密码，但未配置提权密码',
        });
        return;
      }
      this.passwordSent = true;
      this.actions.write(`${this.spec.password}\n`);
      return;
    }

    this.abortWithError({ code: 'wrong_password', message: 'su 提权密码错误' });
  }

  private detectErrorFromTexts(stdoutText: string, stderrText: string): PrivilegeError | null {
    const outLower = stdoutText.toLowerCase();
    const errLower = stderrText.toLowerCase();
    const matchAny = (patterns: readonly string[]) =>
      includesAny(errLower, patterns) || includesAny(outLower, patterns);

    const d = clipDetail(this.errorDetail());
    const kind = this.spec.kind;

    if (matchAny(NOT_ALLOWED_PATTERNS)) {
      return {
        code: 'not_allowed',
        message: d ? `当前用户无权通过 ${kind} 提权执行: ${d}` : `当前用户无权通过 ${kind} 提权执行`,
      };
    }
    if (matchAny(NEED_TTY_PATTERNS)) {
      return {
        code: 'need_tty',
        message: d ? `${kind} 要求分配终端（TTY）: ${d}` : `${kind} 要求分配终端（TTY）`,
        // 已经发过密码就不再重试：PTY 重试会再发一次密码，违反「每次执行最多发一次」
        retryWithPty: !this.spec.pty && !this.passwordSent,
      };
    }
    if (matchAny(PASSWORD_REQUIRED_PATTERNS)) {
      return {
        code: 'password_required',
        message: d ? `${kind} 需要密码: ${d}` : `${kind} 需要密码`,
      };
    }
    if (matchAny(AUTH_FAIL_PATTERNS)) {
      if (this.passwordSent) {
        return { code: 'wrong_password', message: `${kind} 提权密码错误` };
      }
      return {
        code: 'auth_failed',
        message: d ? `${kind} 认证失败: ${d}` : `${kind} 认证失败`,
      };
    }
    return null;
  }

  private abortOverLimit(): void {
    const d = clipDetail(this.errorDetail());
    this.abortWithError({
      code: 'auth_failed',
      message: d ? `提权阶段输出过多（超过 64 KiB）: ${d}` : '提权阶段输出过多（超过 64 KiB）',
    });
  }

  private abortWithError(error: PrivilegeError): void {
    if (this.abortedError !== null || this.isStarted) return;
    this.abortedError = error;
    this.actions.abort(error);
  }

  private cleanStreamBytes(bytes: Uint8Array, suSpans: readonly SuPromptSpan[], stripPassword = true): string {
    if (bytes.length === 0) return '';
    let text = dec.decode(bytes);

    if (this.spec.kind === 'su' && suSpans.length > 0) {
      for (let i = suSpans.length - 1; i >= 0; i--) {
        const sp = suSpans[i];
        if (sp.start >= 0 && sp.end <= text.length && sp.start < sp.end) {
          let end = sp.end;
          while (end < text.length && (text.charCodeAt(end) === 0x20 || text.charCodeAt(end) === 0x09)) {
            end++;
          }
          if (sp.start === 0 || text[sp.start - 1] === '\n') {
            if (text[end] === '\r' && text[end + 1] === '\n') end += 2;
            else if (text[end] === '\n') end += 1;
          }
          text = text.slice(0, sp.start) + text.slice(end);
        }
      }
    }

    const removePrompts = (s: string): string => {
      if (this.spec.kind === 'sudo') {
        return s.split(this.promptStr).join('');
      }
      return stripSuPromptLines(s);
    };

    if (!stripPassword) return stripEdgeBlankLines(removePrompts(text));
    text = removePrompts(text);
    text = stripPasswordAll(text, this.spec.password);
    text = removePrompts(text);
    text = stripPasswordAll(text, this.spec.password);
    return stripEdgeBlankLines(text);
  }

  private joinCleanedStreams(first: string, second: string): string {
    if (!first) return second;
    if (!second) return first;
    const sep = first.endsWith('\n') ? '' : '\n';
    const joined = `${first}${sep}${second}`;
    return stripEdgeBlankLines(stripPasswordAll(joined, this.spec.password));
  }

  /**
   * 报错里附带的远端原话。发过密码后不附带：远端可能回显用户可控的文本（比如 sudo 回显整条命令），
   * 再「删掉密码」就成了判断密码的线索。没发过密码时只去掉提示，不做删除，远端也不可能回显没收到的密码。
   */
  private errorDetail(): string {
    if (this.passwordSent) return '';
    const err = this.cleanStreamBytes(this.stderrBuf, this.stderrSuSpans, false);
    const out = this.cleanStreamBytes(this.stdoutBuf, this.stdoutSuSpans, false);
    if (!err) return out;
    if (!out) return err;
    return `${err}${err.endsWith('\n') ? '' : '\n'}${out}`;
  }

  private collectCleanedPrivilegeText(): string {
    const cleanedErr = this.cleanStreamBytes(this.stderrBuf, this.stderrSuSpans);
    const cleanedOut = this.cleanStreamBytes(this.stdoutBuf, this.stdoutSuSpans);
    return this.joinCleanedStreams(cleanedErr, cleanedOut);
  }
}
