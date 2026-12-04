#!/usr/bin/env python3
# cfssh：cf-ssh-gateway 的命令行客户端，随 cf-ssh-gateway 技能一起分发（技能目录下的 scripts/cfssh.py）。
# 只依赖 Python 3.8+ 标准库。
import sys

if sys.version_info < (3, 8):
    _msg = 'cfssh 需要 Python 3.8 或更高版本（当前 %d.%d）\n' % (
        sys.version_info[0],
        sys.version_info[1],
    )
    _buf = getattr(sys.stderr, 'buffer', None)
    if _buf is not None:
        _buf.write(_msg.encode('utf-8', errors='replace'))
        _buf.flush()
    else:
        sys.stderr.write(_msg)
        sys.stderr.flush()
    sys.exit(1)

import base64
import datetime
import getpass
import hashlib
import http.client
import json
import math
import os
import re
import socket
import ssl
import stat
import time
import urllib.error
import urllib.parse
import urllib.request

VERSION = '0.5.0'
CHUNK = 32 * 1024 * 1024  # 每个上传请求 32 MiB，低于 Cloudflare 100 MB 请求体上限
RETRIES = 3

_UNDEF = object()
_CERT_VERIFY_ERR = getattr(ssl, 'SSLCertVerificationError', None)
_CERT_HINT = '（证书校验失败。如果是 python.org 安装包装的 Python，先运行一次它自带的「Install Certificates.command」）'


class CliError(Exception):
    def __init__(self, message, extra=None):
        super().__init__(message)
        self.message = message
        self.extra = extra if extra is not None else {}


def _err_msg(exc):
    if isinstance(exc, CliError):
        return exc.message
    msg = str(exc)
    return msg if msg else type(exc).__name__


# 令牌过期或次数用完：重试没用，提示去管理网页处理
_TOKEN_LIMIT_HINTS = {
    (401, 'token 已过期'): '令牌已过期：请在管理网页的「令牌」页延长有效期，或签发新令牌后用 cfssh init --force 写入。重试没有用',
    (403, 'token 的使用次数已用完'): '令牌的使用次数已用完：请在管理网页的「令牌」页调高次数上限，或签发新令牌。重试没有用',
}


def token_limit_hint(exc):
    if not isinstance(exc, CliError):
        return None
    return _TOKEN_LIMIT_HINTS.get((exc.extra.get('status'), exc.message))


# ---------------- 值转换与格式化 ----------------


def _js_str(v):
    if v is True:
        return 'true'
    if v is False:
        return 'false'
    if v is None:
        return 'null'
    if isinstance(v, float) and math.isfinite(v) and v.is_integer() and abs(v) < 1e21:
        return str(int(v))
    return str(v)


def _js_number(s):
    if isinstance(s, bool):
        return 1 if s else 0
    if isinstance(s, (int, float)):
        return s
    t = str(s).strip()
    if not t:
        return 0
    if '_' in t:
        return math.nan
    if len(t) > 2 and t[0] == '0' and t[1] in 'xXbBoO':
        base = {'x': 16, 'b': 2, 'o': 8}[t[1].lower()]
        try:
            return int(t[2:], base)
        except ValueError:
            return math.nan
    if t in ('Infinity', '+Infinity'):
        return math.inf
    if t == '-Infinity':
        return -math.inf
    if t.lower() in ('inf', '+inf', '-inf', 'infinity', '+infinity', '-infinity', 'nan', '+nan', '-nan'):
        return math.nan
    try:
        v = float(t)
    except ValueError:
        return math.nan
    if not math.isfinite(v):
        return math.nan
    if v == 0.0:
        return 0
    if v.is_integer() and abs(v) < 1e21:
        return int(v)
    return v


def _js_number_for_json(s):
    n = _js_number(s)
    if isinstance(n, float) and not math.isfinite(n):
        return None
    return n


def _strip_undef(d):
    return {k: v for k, v in d.items() if v is not _UNDEF}


def _encode_uri_component(s):
    return urllib.parse.quote(str(s), safe="!*'()")


def _format_iso_ms(ts):
    sec, ms = divmod(int(ts), 1000)
    dt = datetime.datetime.fromtimestamp(sec, tz=datetime.timezone.utc)
    return '%04d-%02d-%02dT%02d:%02d:%02d.%03dZ' % (
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, ms
    )


def _is_local_host(hostname):
    return hostname in ('localhost', '127.0.0.1', '::1')


# ---------------- 配置与 HTTP ----------------


def default_config_path():
    return os.environ.get('CFSSH_CONFIG') or os.path.join(os.path.expanduser('~'), '.cf-ssh-gateway', 'client.json')


def load_client_config(config_path=None):
    cfg = {}
    p = config_path or default_config_path()
    if os.path.exists(p):
        try:
            with open(p, 'r', encoding='utf-8') as f:
                loaded = json.load(f)
            if isinstance(loaded, dict):
                cfg = loaded
        except Exception as e:
            raise CliError('读取客户端配置失败: %s，%s' % (p, _err_msg(e)))
    elif config_path:
        raise CliError('客户端配置不存在: %s' % p)
    url = os.environ.get('CFSSH_URL') or cfg.get('url')
    token = os.environ.get('CFSSH_TOKEN') or cfg.get('token')
    if not url or not token:
        raise CliError(
            '缺少网关地址或 token。请运行 cfssh init --url <网关地址> --token-stdin，'
            '或设置 CFSSH_URL / CFSSH_TOKEN（配置文件: %s）' % p
        )
    try:
        parsed = urllib.parse.urlparse(url)
        # 触发端口合法性校验
        port = parsed.port
    except ValueError:
        raise CliError('网关地址无效: %s' % url)
    if (
        not parsed.scheme
        or not parsed.hostname
        or any(ch.isspace() or ord(ch) < 32 for ch in parsed.netloc)
        or (port is not None and not (0 <= port <= 65535))
    ):
        raise CliError('网关地址无效: %s' % url)
    local = _is_local_host(parsed.hostname)
    if parsed.scheme != 'https' and not (parsed.scheme == 'http' and local):
        raise CliError('网关地址必须是 https（本机地址除外）: %s' % url)
    return {
        'path': p,
        'url': url.rstrip('/'),
        'local': local,
        'token': token,
        'adminToken': os.environ.get('CFSSH_ADMIN_TOKEN') or cfg.get('adminToken'),
        'accessClientId': os.environ.get('CFSSH_ACCESS_CLIENT_ID') or cfg.get('accessClientId'),
        'accessClientSecret': os.environ.get('CFSSH_ACCESS_CLIENT_SECRET') or cfg.get('accessClientSecret'),
    }


def headers(cfg, admin, extra=None):
    token = cfg.get('adminToken') if admin else cfg.get('token')
    if not token:
        raise CliError('该操作需要管理 token：设置 CFSSH_ADMIN_TOKEN 或在客户端配置里写 adminToken')
    h = {
        'Authorization': 'Bearer %s' % token,
        'User-Agent': 'cfssh/%s' % VERSION,
    }
    if extra:
        h.update(extra)
    if cfg.get('accessClientId') and cfg.get('accessClientSecret'):
        h['CF-Access-Client-Id'] = cfg['accessClientId']
        h['CF-Access-Client-Secret'] = cfg['accessClientSecret']
    return h


class _RedirectRejected(Exception):
    pass


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def _reject(self, fp):
        try:
            fp.close()
        except Exception:
            pass
        raise _RedirectRejected()

    def redirect_request(self, req, fp, code, msg, headers_obj, newurl):
        self._reject(fp)

    def http_error_301(self, req, fp, code, msg, headers_obj):
        self._reject(fp)

    def http_error_302(self, req, fp, code, msg, headers_obj):
        self._reject(fp)

    def http_error_303(self, req, fp, code, msg, headers_obj):
        self._reject(fp)

    def http_error_307(self, req, fp, code, msg, headers_obj):
        self._reject(fp)

    def http_error_308(self, req, fp, code, msg, headers_obj):
        self._reject(fp)


def _build_opener(is_local):
    opener_handlers = [_NoRedirectHandler()]
    if is_local:
        # 本机地址一律不走代理（跳过环境变量与 macOS 系统代理）
        opener_handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*opener_handlers)
    opener.addheaders = []
    return opener


def _is_cert_verify_error(exc):
    if _CERT_VERIFY_ERR is None:
        return False
    seen = set()
    cur = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if isinstance(cur, _CERT_VERIFY_ERR):
            return True
        nxt = getattr(cur, 'reason', None)
        if isinstance(nxt, BaseException):
            cur = nxt
            continue
        cur = getattr(cur, '__cause__', None) or getattr(cur, '__context__', None)
    return False


def _set_resp_timeout(resp, sec):
    # urllib 的 HTTPResponse 底层把真实 socket 放在 fp.raw._sock
    fp = getattr(resp, 'fp', None)
    if fp is None:
        fp = getattr(resp, 'file', None)
    raw_fp = getattr(fp, 'raw', None)
    sock = getattr(raw_fp, '_sock', None)
    if sock is None:
        inner_fp = getattr(fp, 'fp', None)
        inner_raw = getattr(inner_fp, 'raw', None)
        sock = getattr(inner_raw, '_sock', None)
    if sock is not None and hasattr(sock, 'settimeout'):
        try:
            sock.settimeout(max(0.001, sec))
        except OSError:
            pass


def _read_chunk(resp, size=65536):
    # 用 read1 避免 BufferedReader.read 循环阻塞读满 64 KiB 而绕过总截止时间
    r1 = getattr(resp, 'read1', None)
    if r1 is not None:
        return r1(size)
    inner = getattr(resp, 'fp', None)
    if inner is not None and hasattr(inner, 'read1'):
        return inner.read1(size)
    return resp.read(size)


def _remaining_content_length(resp):
    obj = resp if hasattr(resp, 'length') else getattr(resp, 'fp', None)
    return getattr(obj, 'length', None)


def _read_all_with_deadline(resp, deadline):
    chunks = []
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError('timed out')
        _set_resp_timeout(resp, rem)
        chunk = _read_chunk(resp, 65536)
        if time.monotonic() > deadline:
            raise TimeoutError('timed out')
        if not chunk:
            left = _remaining_content_length(resp)
            if left is not None and left > 0:
                raise http.client.IncompleteRead(b'', left)
            break
        chunks.append(chunk)
    return b''.join(chunks)


def _network_error(exc):
    if isinstance(exc, urllib.error.URLError) and exc.reason:
        reason = str(exc.reason)
    else:
        reason = str(exc) or type(exc).__name__
    if _is_cert_verify_error(exc):
        return CliError('请求网关失败: %s%s' % (reason, _CERT_HINT), {'network': True})
    return CliError('请求网关失败: %s' % reason, {'network': True})


def request(cfg, method, url_path, body=None, json_body=_UNDEF, admin=False, timeout_ms=120000, raw=False):
    extra_headers = {}
    data = None
    if json_body is not _UNDEF:
        extra_headers['Content-Type'] = 'application/json'
        data = json.dumps(json_body, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
        extra_headers['Content-Length'] = str(len(data))
    elif body is not None:
        extra_headers['Content-Type'] = 'application/octet-stream'
        data = body
        extra_headers['Content-Length'] = str(len(data))
    h = headers(cfg, admin, extra_headers)
    full_url = cfg['url'] + url_path
    req = urllib.request.Request(full_url, data=data, headers=h, method=method)
    opener = _build_opener(cfg.get('local', False))
    req_deadline = time.monotonic() + (timeout_ms / 1000.0)
    try:
        rem = req_deadline - time.monotonic()
        if rem <= 0:
            raise TimeoutError('timed out')
        resp = opener.open(req, timeout=max(0.001, rem))
    except _RedirectRejected:
        # 不跟随重定向：避免 token 和 Access 凭据被带到别的域名
        raise CliError('请求网关失败: 网关返回了重定向，已拒绝跟随', {'network': True})
    except urllib.error.HTTPError as e:
        status = e.code
        if 300 <= status < 400:
            try:
                e.close()
            except Exception:
                pass
            raise CliError('请求网关失败: 网关返回了重定向，已拒绝跟随', {'network': True})
        try:
            raw_bytes = _read_all_with_deadline(e, req_deadline)
        except Exception as read_err:
            try:
                e.close()
            except Exception:
                pass
            raise _network_error(read_err)
        finally:
            try:
                e.close()
            except Exception:
                pass
        text = raw_bytes.decode('utf-8', errors='replace')
        err_data = None
        if not text:
            err_data = {}
        else:
            try:
                parsed_err = json.loads(text)
                if isinstance(parsed_err, dict):
                    err_data = parsed_err
            except Exception:
                pass
        if err_data is None:
            err_data = {'error': text[:500] or ('HTTP %d' % status)}
        if status == 403 and not err_data.get('error'):
            err_data['error'] = '被 Cloudflare Access 拒绝'
        extra = dict(err_data)
        extra['status'] = status
        err_message = err_data.get('error')
        if not err_message:
            err_message = 'HTTP %d' % status
        elif not isinstance(err_message, str):
            err_message = _js_str(err_message)
        raise CliError(err_message, extra)
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, socket.timeout, OSError) as e:
        raise _network_error(e)

    if raw:
        return resp, req_deadline
    try:
        raw_bytes = _read_all_with_deadline(resp, req_deadline)
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError, socket.timeout, OSError) as e:
        raise _network_error(e)
    finally:
        try:
            resp.close()
        except Exception:
            pass
    text = raw_bytes.decode('utf-8', errors='replace')
    if not text:
        return {}
    try:
        return json.loads(text)
    except Exception:
        return {'error': text[:500] or ('HTTP %d' % getattr(resp, 'status', 200))}


def qs(obj):
    pairs = []
    for k, v in obj.items():
        if v is not None and v is not _UNDEF:
            pairs.append((k, _js_str(v)))
    return urllib.parse.urlencode(pairs)


# ---------------- 参数解析 ----------------


def parse_args(argv, spec, alias=None):
    """选项必须写在连接名（第一个位置参数）之前；第一个位置参数之后的内容全部当位置参数。"""
    if alias is None:
        alias = {}
    opts = {}
    i = 0
    n = len(argv)
    while i < n:
        a = argv[i]
        if a == '--':
            i += 1
            break
        if not a.startswith('-') or a == '-':
            break
        value = _UNDEF
        eq = a.find('=')
        if a.startswith('--') and eq > 0:
            value = a[eq + 1:]
            a = a[:eq]
        name = alias.get(a) or re.sub(r'^--?', '', a)
        kind = spec.get(name)
        if not kind:
            raise CliError('不支持的参数: %s' % a)
        if name in opts:
            raise CliError('参数重复: %s' % a)
        if kind == 'flag':
            if value is not _UNDEF:
                raise CliError('参数 %s 不接受值' % a)
            opts[name] = True
        else:
            if value is _UNDEF:
                i += 1
                if i >= n:
                    raise CliError('参数 %s 缺少值' % a)
                value = argv[i]
            opts[name] = value
        i += 1
    pos = list(argv[i:])
    return opts, pos


def positive_int(v, name):
    if v is _UNDEF or v is None:
        return _UNDEF
    n = _js_number(v)
    if isinstance(n, bool):
        raise CliError('%s 必须是正整数毫秒值' % name)
    if isinstance(n, int):
        if n <= 0:
            raise CliError('%s 必须是正整数毫秒值' % name)
        return n
    if isinstance(n, float) and math.isfinite(n) and n.is_integer() and n > 0:
        return int(n)
    raise CliError('%s 必须是正整数毫秒值' % name)


def cache_opts(opts):
    if opts.get('no-cache') and opts.get('cache-ttl'):
        raise CliError('--no-cache 和 --cache-ttl 不能同时使用')
    return {
        'noCache': True if opts.get('no-cache') else _UNDEF,
        'cacheTtl': positive_int(opts.get('cache-ttl', _UNDEF), '--cache-ttl'),
    }


def run_id(v):
    """--run 的任务 id（cfssh run start 返回的正整数），没给时返回 _UNDEF"""
    if v is _UNDEF or v is None:
        return _UNDEF
    s = str(v).strip()
    if not re.fullmatch(r'[1-9][0-9]{0,15}', s):
        raise CliError('任务 id 必须是 cfssh run start 返回的正整数: %s' % v)
    return int(s)


def pick(named, positional, label):
    if named is not _UNDEF and positional is not _UNDEF:
        raise CliError('%s 不能同时用命名参数和位置参数' % label)
    return named if named is not _UNDEF else positional


def expand_home(p):
    if p and p.startswith('~/'):
        return os.path.join(os.path.expanduser('~'), p[2:])
    return p


# ---------------- 输出 ----------------


def write_stdout(s):
    if not s:
        return
    data = s.encode('utf-8', errors='replace')
    buf = getattr(sys.stdout, 'buffer', None)
    if buf is not None:
        buf.write(data)
        buf.flush()
    else:
        sys.stdout.write(s)
        sys.stdout.flush()


def write_stderr(s):
    if not s:
        return
    data = s.encode('utf-8', errors='replace')
    buf = getattr(sys.stderr, 'buffer', None)
    if buf is not None:
        buf.write(data)
        buf.flush()
    else:
        sys.stderr.write(s)
        sys.stderr.flush()


def out(s):
    if s:
        write_stdout(s if s.endswith('\n') else s + '\n')


def print_json(v):
    write_stdout(json.dumps(v, indent=2, ensure_ascii=False) + '\n')


# ---------------- 子命令 ----------------


def cmd_list(argv, cfg):
    opts, pos = parse_args(argv, {'json': 'flag', 'group': 'value', 'tag': 'value'})
    if pos:
        raise CliError('list 不接受位置参数')
    query = qs({'group': opts.get('group', _UNDEF), 'tag': opts.get('tag', _UNDEF)})
    print_json(request(cfg, 'GET', '/v1/connections?' + query))
    return 0


# exec 和 job start 共用的选项
COMMAND_OPTS = {
    'no-cache': 'flag', 'cache-ttl': 'value', 'timeout': 'value',
    'pty': 'flag', 'no-pty': 'flag', 'connection': 'value', 'command': 'value',
    'command-file': 'value', 'directory': 'value', 'sudo': 'flag', 'su': 'flag', 'run': 'value',
}
COMMAND_ALIASES = {'-c': 'connection', '-t': 'timeout', '-d': 'directory'}


def command_body(opts, pos, default_timeout):
    """exec 和 job start 的请求体：连接名、命令（位置参数、--command 或 --command-file）和执行选项"""
    if opts.get('sudo') and opts.get('su'):
        raise CliError('--sudo 和 --su 不能同时使用')
    if opts.get('pty') and opts.get('no-pty'):
        raise CliError('--pty 和 --no-pty 不能同时使用')
    opt_conn = opts.get('connection', _UNDEF)
    pos0 = pos[0] if pos else _UNDEF
    connection = pick(opt_conn, pos0, '连接名')
    rest_cmd = pos if opt_conn is not _UNDEF else pos[1:]
    command = ' '.join(rest_cmd) if rest_cmd else _UNDEF
    opt_cmd = opts.get('command', _UNDEF)
    opt_cmd_file = opts.get('command-file', _UNDEF)
    if sum(1 for v in (opt_cmd, opt_cmd_file, command) if v is not _UNDEF) > 1:
        raise CliError('--command、--command-file 和位置参数命令只能用一种')
    command = opt_cmd if opt_cmd is not _UNDEF else command
    if opt_cmd_file is not _UNDEF and opt_cmd_file:
        with open(expand_home(opt_cmd_file), 'r', encoding='utf-8', newline='') as f:
            command = f.read()
        if '\r\n' in command:
            raise CliError('--command-file 必须使用 LF 换行，检测到 CRLF')
    if connection is _UNDEF or not connection:
        raise CliError('缺少连接名')
    if command is _UNDEF or not command:
        raise CliError('缺少命令')
    timeout_opt = positive_int(opts.get('timeout', _UNDEF), '--timeout')
    return _strip_undef({
        'connection': connection,
        'command': command,
        'directory': opts.get('directory', _UNDEF),
        'timeoutMs': default_timeout if timeout_opt is _UNDEF else timeout_opt,
        'pty': True if opts.get('pty') else (False if opts.get('no-pty') else _UNDEF),
        'privilege': 'sudo' if opts.get('sudo') else ('su' if opts.get('su') else _UNDEF),
        'run': run_id(opts.get('run', _UNDEF)),
        **cache_opts(opts),
    })


def cmd_exec(argv, cfg):
    opts, pos = parse_args(argv, {**COMMAND_OPTS, 'json': 'flag'}, COMMAND_ALIASES)
    body = command_body(opts, pos, 30000)
    timeout_ms = body['timeoutMs']
    try:
        r = request(cfg, 'POST', '/v1/exec', json_body=body, timeout_ms=timeout_ms + 60000)
    except BrokenPipeError:
        raise
    except Exception as e:
        if opts.get('json'):
            j = {'exitCode': 1, 'stdout': '', 'stderr': _err_msg(e)}
            hint = token_limit_hint(e)
            if hint:
                j['hint'] = hint
            extra = e.extra if isinstance(e, CliError) else {}
            if extra.get('fingerprint'):
                j['fingerprint'] = extra['fingerprint']
            # 经跳板时指明是哪一跳：跳板的机器名（目标机本身是 null）
            if 'hop' in extra:
                j['hop'] = extra['hop']
                if 'host' in extra:
                    j['host'] = extra['host']
                if 'port' in extra:
                    j['port'] = extra['port']
            print_json(j)
            return 1
        raise
    error = None
    if r.get('timedOut'):
        error = '命令执行超时（%dms）' % timeout_ms
    elif r.get('abnormal'):
        error = '[remote] 会话异常终止（无退出状态）'
    elif r.get('signal'):
        error = '[remote] 命令被信号终止: %s' % _js_str(r['signal'])
    exit_code = r.get('exitCode')
    if opts.get('json'):
        j = {'exitCode': 1 if exit_code is None else exit_code}
        if 'stdout' in r:
            j['stdout'] = r['stdout']
        if 'stderr' in r:
            j['stderr'] = r['stderr']
        if error:
            j['error'] = error
        if r.get('truncated'):
            j['truncated'] = True
        print_json(j)
        return 0 if (exit_code == 0 and not isinstance(exit_code, bool) and not error) else 1
    if r.get('stdout'):
        write_stdout(r['stdout'])
    if r.get('stderr'):
        write_stderr(r['stderr'])
    if r.get('truncated'):
        write_stderr('[cfssh] 每路输出超过 2 MiB，已截断\n')
    if error:
        write_stderr(error + '\n')
        return 1
    if exit_code != 0 or isinstance(exit_code, bool):
        write_stderr('[remote] 命令退出码 %s\n' % ('undefined' if 'exitCode' not in r else _js_str(exit_code)))
        return 1
    return 0


# ---------- 上传 ----------


def upload_file(cfg, common, local, remote, deadline):
    try:
        st = os.stat(local)
    except OSError:
        st = None
    if st is None or not stat.S_ISREG(st.st_mode):
        raise CliError('本地文件不存在或不是普通文件: %s' % local)
    size = st.st_size
    mtime = st.st_mtime_ns // 1000000
    # 源文件标识：同一台机器上的同一个文件（同大小、同 mtime、同 inode）才会续传，别人的半截上传不会被接着写
    id_src = '\0'.join([
        socket.gethostname(),
        os.path.realpath(local),
        str(size),
        str(mtime),
        str(st.st_ino),
    ]).encode('utf-8')
    file_id = base64.urlsafe_b64encode(hashlib.sha256(id_src).digest()).decode('ascii').rstrip('=')[:32]
    id_fields = {'path': remote, 'size': size, 'mtime': mtime, 'fileId': file_id}

    def calc_timeout():
        if deadline is not None:
            return max(1000, int((deadline - time.monotonic()) * 1000))
        return 3600000

    prep_body = _strip_undef({**common, **id_fields})
    offset = request(cfg, 'POST', '/v1/upload/prepare', json_body=prep_body, timeout_ms=calc_timeout())['offset']
    with open(local, 'rb') as fh:
        failures = 0
        while True:
            length = min(CHUNK, size - offset)
            if length < 0:
                length = 0
            fh.seek(offset)
            chunks = []
            read_bytes = 0
            while read_bytes < length:
                data = fh.read(length - read_bytes)
                if not data:
                    raise CliError('本地文件在上传过程中变短')
                chunks.append(data)
                read_bytes += len(data)
            buf = chunks[0] if len(chunks) == 1 else b''.join(chunks)
            final = (offset + length == size)
            try:
                query = qs({**common, **id_fields, 'offset': offset, 'final': 1 if final else 0})
                r = request(cfg, 'PUT', '/v1/upload?' + query, body=buf, timeout_ms=calc_timeout())
                offset = r['offset']
                failures = 0
                if final:
                    return
            except CliError as e:
                if deadline is not None and time.monotonic() > deadline:
                    raise CliError('上传超时')
                status = e.extra.get('status')
                exp_off = e.extra.get('expectedOffset')
                if (
                    status == 409
                    and isinstance(exp_off, (int, float))
                    and not isinstance(exp_off, bool)
                    and failures < RETRIES
                ):
                    failures += 1
                    if exp_off == 0:
                        offset = request(
                            cfg, 'POST', '/v1/upload/prepare', json_body=prep_body, timeout_ms=calc_timeout()
                        )['offset']
                    else:
                        offset = int(exp_off)
                    continue
                if (e.extra.get('network') or (isinstance(status, int) and status >= 500)) and failures < RETRIES:
                    failures += 1
                    time.sleep(failures)
                    offset = request(
                        cfg, 'POST', '/v1/upload/prepare', json_body=prep_body, timeout_ms=calc_timeout()
                    )['offset']
                    continue
                raise


def walk_local(root):
    files = []
    dirs = []

    def walk(rel):
        abs_dir = os.path.join(root, *rel.split('/')) if rel else root
        with os.scandir(abs_dir) as it:
            entries = sorted(it, key=lambda e: e.name)
        for ent in entries:
            child_rel = (rel + '/' + ent.name) if rel else ent.name
            child_abs = os.path.join(abs_dir, ent.name)
            if ent.is_symlink():
                try:
                    target = os.stat(child_abs)
                except OSError:
                    target = None
                if target is not None and stat.S_ISREG(target.st_mode):
                    files.append(child_rel)  # 指向文件的链接上传其内容；指向目录的跳过（防循环）
                continue
            if ent.is_dir(follow_symlinks=False):
                dirs.append(child_rel)
                walk(child_rel)
            elif ent.is_file(follow_symlinks=False):
                files.append(child_rel)

    walk('')
    return files, dirs


def cmd_upload(argv, cfg):
    opts, pos = parse_args(
        argv,
        {
            'json': 'flag', 'no-cache': 'flag', 'cache-ttl': 'value', 'timeout': 'value',
            'recursive': 'flag', 'connection': 'value', 'local': 'value', 'remote': 'value', 'run': 'value',
        },
        {'-c': 'connection', '-l': 'local', '-r': 'remote'},
    )
    rest = list(pos)
    opt_conn = opts.get('connection', _UNDEF)
    connection = pick(opt_conn, rest[0] if (opt_conn is _UNDEF and rest) else _UNDEF, '连接名')
    if opt_conn is _UNDEF:
        rest = rest[1:]
    opt_local = opts.get('local', _UNDEF)
    local = pick(opt_local, rest[0] if (opt_local is _UNDEF and rest) else _UNDEF, '本地路径')
    if opt_local is _UNDEF:
        rest = rest[1:]
    opt_remote = opts.get('remote', _UNDEF)
    remote = pick(opt_remote, rest[0] if (opt_remote is _UNDEF and rest) else _UNDEF, '远端路径')
    if opt_remote is _UNDEF:
        rest = rest[1:]
    if rest:
        raise CliError('多余的参数: %s' % ' '.join(rest))
    if connection is _UNDEF or not connection or local is _UNDEF or not local or remote is _UNDEF or not remote:
        raise CliError('用法: cfssh upload <连接名> <本地路径> <远端路径>')
    timeout_ms = positive_int(opts.get('timeout', _UNDEF), '--timeout')
    deadline = (time.monotonic() + timeout_ms / 1000.0) if timeout_ms is not _UNDEF else None
    # 带了任务时每个请求都带上（建目录、准备上传、分块、下载），网关把审计挂进任务
    common = {'connection': connection, 'run': run_id(opts.get('run', _UNDEF)), **cache_opts(opts)}
    local_path = expand_home(local)

    def run():
        if opts.get('recursive'):
            try:
                st = os.stat(local_path)
            except OSError:
                st = None
            if st is None or not stat.S_ISDIR(st.st_mode):
                raise CliError('本地路径不是目录: %s' % local)
            files, dirs = walk_local(local_path)
            request(cfg, 'POST', '/v1/fs/mkdirp', json_body=_strip_undef({**common, 'path': remote}))
            remote_base = remote.rstrip('/')
            for d in dirs:
                request(cfg, 'POST', '/v1/fs/mkdirp', json_body=_strip_undef({**common, 'path': remote_base + '/' + d}))
            for f in files:
                upload_file(cfg, common, os.path.join(local_path, *f.split('/')), remote_base + '/' + f, deadline)
            return 'Directory uploaded successfully (%d files)' % len(files)
        upload_file(cfg, common, local_path, remote, deadline)
        return 'File uploaded successfully'

    return report(bool(opts.get('json')), run)


# ---------- 下载 ----------


def _rm_force(p):
    try:
        os.unlink(p)
    except FileNotFoundError:
        pass


def _open_excl_write(p):
    o_binary = getattr(os, 'O_BINARY', 0)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_binary, 0o666)
    try:
        return os.fdopen(fd, 'wb')
    except BaseException:
        os.close(fd)
        raise


def download_file(cfg, common, remote, local, deadline):
    seps = os.sep + (os.altsep or '')
    local_clean = local.rstrip(seps) or local
    dir_path = os.path.dirname(local_clean) or '.'
    base_name = os.path.basename(local_clean)
    try:
        dst_st = os.stat(dir_path)
    except OSError:
        dst_st = None
    if dst_st is None or not stat.S_ISDIR(dst_st.st_mode):
        raise CliError('本地目录不存在: %s' % dir_path)
    try:
        target_st = os.stat(local)
    except OSError:
        target_st = None
    if target_st is not None and stat.S_ISDIR(target_st.st_mode):
        raise CliError('本地目标是目录: %s' % local)
    # 临时文件用隐藏名和专用后缀，避免和同目录下真实的 xxx.part 文件互相覆盖
    part = os.path.join(dir_path, '.%s.cfssh-part' % base_name)
    meta_path = os.path.join(dir_path, '.%s.cfssh-meta' % base_name)
    failures = 0
    while True:
        meta = None
        try:
            meta_st = os.lstat(meta_path)
        except OSError:
            meta_st = None
        if meta_st is not None and stat.S_ISREG(meta_st.st_mode):
            try:
                with open(meta_path, 'r', encoding='utf-8') as mf:
                    loaded_meta = json.load(mf)
                if isinstance(loaded_meta, dict):
                    meta = loaded_meta
            except Exception:
                pass
        try:
            part_st = os.lstat(part)
        except OSError:
            part_st = None
        if (
            meta is not None
            and part_st is not None
            and stat.S_ISREG(part_st.st_mode)
            and meta.get('remote') == remote
        ):
            offset = part_st.st_size
        else:
            offset = 0
        if deadline is not None:
            timeout_ms = max(1000, int((deadline - time.monotonic()) * 1000))
        else:
            timeout_ms = 24 * 3600000
        try:
            query = qs({**common, 'path': remote, 'offset': offset})
            resp, req_deadline = request(cfg, 'GET', '/v1/download?' + query, raw=True, timeout_ms=timeout_ms)
        except CliError as e:
            status = e.extra.get('status')
            if status == 416 and offset > 0:
                _rm_force(part)
                _rm_force(meta_path)
                continue
            if (e.extra.get('network') or (isinstance(status, int) and status >= 500)) and failures < RETRIES:
                failures += 1
                time.sleep(failures)
                continue
            raise
        try:
            size_hdr = resp.headers.get('x-file-size')
            mtime_hdr = resp.headers.get('x-file-mtime')
            size = _js_number(size_hdr) if size_hdr is not None else 0
            mtime = _js_number(mtime_hdr) if mtime_hdr is not None else 0
            if offset > 0 and (meta.get('size') != size or meta.get('mtime') != mtime):
                # 远端文件变了，丢弃旧的 .part 从头下载
                _rm_force(part)
                _rm_force(meta_path)
                continue
            if offset == 0:
                # 从头开始：先删掉旧文件（是符号链接的话删的是链接本身），再排他创建
                _rm_force(part)
                _rm_force(meta_path)
                meta_bytes = json.dumps(
                    {'remote': remote, 'size': size, 'mtime': mtime},
                    separators=(',', ':'),
                    ensure_ascii=False,
                ).encode('utf-8')
                with _open_excl_write(meta_path) as mf:
                    mf.write(meta_bytes)
            fh = _open_excl_write(part) if offset == 0 else open(part, 'ab')
            written = offset
            try:
                while True:
                    rem = req_deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError('timed out')
                    _set_resp_timeout(resp, rem)
                    chunk = _read_chunk(resp, 65536)
                    if time.monotonic() > req_deadline:
                        raise TimeoutError('timed out')
                    if not chunk:
                        # 带 Content-Length 时如果连接中途断开，http.client 的 read1 会返回 b'' 且保留剩余 length
                        left = _remaining_content_length(resp)
                        if left is not None and left > 0:
                            raise http.client.IncompleteRead(b'', left)
                        break
                    fh.write(chunk)
                    written += len(chunk)
            except Exception as e:
                fh.close()
                if failures < RETRIES and (deadline is None or time.monotonic() < deadline):
                    failures += 1
                    continue
                raise CliError('下载中断: %s（已保留 %d 字节，重新执行可续传）' % (_err_msg(e), written))
            fh.close()
        finally:
            try:
                resp.close()
            except Exception:
                pass
        st = os.stat(part)
        if st.st_size != size:
            if failures < RETRIES:
                failures += 1
                continue
            raise CliError('下载大小校验失败: %d/%s' % (st.st_size, _js_str(size)))
        os.replace(part, local)
        _rm_force(meta_path)
        return


def cmd_download(argv, cfg):
    opts, pos = parse_args(
        argv,
        {
            'json': 'flag', 'no-cache': 'flag', 'cache-ttl': 'value', 'timeout': 'value',
            'recursive': 'flag', 'connection': 'value', 'local': 'value', 'remote': 'value', 'run': 'value',
        },
        {'-c': 'connection', '-l': 'local', '-r': 'remote'},
    )
    rest = list(pos)
    opt_conn = opts.get('connection', _UNDEF)
    connection = pick(opt_conn, rest[0] if (opt_conn is _UNDEF and rest) else _UNDEF, '连接名')
    if opt_conn is _UNDEF:
        rest = rest[1:]
    opt_remote = opts.get('remote', _UNDEF)
    remote = pick(opt_remote, rest[0] if (opt_remote is _UNDEF and rest) else _UNDEF, '远端路径')
    if opt_remote is _UNDEF:
        rest = rest[1:]
    opt_local = opts.get('local', _UNDEF)
    local = pick(opt_local, rest[0] if (opt_local is _UNDEF and rest) else _UNDEF, '本地路径')
    if opt_local is _UNDEF:
        rest = rest[1:]
    if rest:
        raise CliError('多余的参数: %s' % ' '.join(rest))
    if connection is _UNDEF or not connection or local is _UNDEF or not local or remote is _UNDEF or not remote:
        raise CliError('用法: cfssh download <连接名> <远端路径> <本地路径>')
    timeout_ms = positive_int(opts.get('timeout', _UNDEF), '--timeout')
    deadline = (time.monotonic() + timeout_ms / 1000.0) if timeout_ms is not _UNDEF else None
    # 带了任务时每个请求都带上（建目录、准备上传、分块、下载），网关把审计挂进任务
    common = {'connection': connection, 'run': run_id(opts.get('run', _UNDEF)), **cache_opts(opts)}
    local_path = expand_home(local)

    def run():
        if opts.get('recursive'):
            walked = request(cfg, 'POST', '/v1/fs/walk', json_body=_strip_undef({**common, 'path': remote}))
            files = walked['files']
            dirs = walked['dirs']
            root = os.path.abspath(local_path)
            root_prefix = root if root.endswith(os.sep) else (root + os.sep)

            # 远端返回的相对路径必须落在目标目录内：被攻破的服务器可能返回 ../../.zshrc 之类的名字
            def inside(rel):
                parts = _js_str(rel).split('/')
                for x in parts:
                    if not x or x in ('.', '..') or '\\' in x or '\0' in x:
                        raise CliError('远端返回了非法路径，已中止: %s' % json.dumps(rel, ensure_ascii=False))
                full = os.path.abspath(os.path.join(root, *parts))
                if not full.startswith(root_prefix):
                    raise CliError('远端路径会写到目标目录之外，已中止: %s' % json.dumps(rel, ensure_ascii=False))
                return full

            plan_dirs = [inside(d) for d in dirs]
            plan_files = [(f['path'], inside(f['path'])) for f in files]
            os.makedirs(root, exist_ok=True)
            for d in plan_dirs:
                os.makedirs(d, exist_ok=True)
            remote_base = remote.rstrip('/')
            for f_remote, f_local in plan_files:
                download_file(cfg, common, remote_base + '/' + f_remote, f_local, deadline)
            return 'Directory downloaded successfully (%d files)' % len(files)
        download_file(cfg, common, remote, local_path, deadline)
        return 'File downloaded successfully'

    return report(bool(opts.get('json')), run)


def report(as_json, fn):
    try:
        msg = fn()
        if as_json:
            print_json({'exitCode': 0, 'stdout': msg, 'stderr': ''})
        else:
            out(msg)
        return 0
    except BrokenPipeError:
        raise
    except Exception as e:
        if as_json:
            j = {'exitCode': 1, 'stdout': '', 'stderr': _err_msg(e)}
            hint = token_limit_hint(e)
            if hint:
                j['hint'] = hint
            print_json(j)
            return 1
        raise


def cmd_run(argv, cfg):
    """任务：同一台机器上的多步操作在审计里折成一条。start 输出任务 id，之后 exec/upload/download 带 --run <id>，做完 end"""
    sub = argv[0] if argv else None
    rest = argv[1:]
    if sub == 'start':
        opts, pos = parse_args(rest, {'connection': 'value', 'purpose': 'value'}, {'-c': 'connection'})
        opt_conn = opts.get('connection', _UNDEF)
        connection = pick(opt_conn, pos[0] if (opt_conn is _UNDEF and pos) else _UNDEF, '连接名')
        words = pos if opt_conn is not _UNDEF else pos[1:]
        purpose = pick(opts.get('purpose', _UNDEF), ' '.join(words) if words else _UNDEF, '目的')
        if connection is _UNDEF or not connection:
            raise CliError('用法: cfssh run start <连接名> "<目的>"')
        body = _strip_undef({'connection': connection, 'purpose': purpose})
        print_json(request(cfg, 'POST', '/v1/runs', json_body=body))
        return 0
    if sub == 'end':
        opts, pos = parse_args(rest, {})
        if len(pos) != 1:
            raise CliError('用法: cfssh run end <任务 id>')
        print_json(request(cfg, 'POST', '/v1/runs/end', json_body={'run': run_id(pos[0])}))
        return 0
    raise CliError('用法: cfssh run start <连接名> "<目的>" | cfssh run end <任务 id>')


JOB_ID_RE = re.compile(r'[0-9a-f]{24}')
JOB_TIMEOUT_DEFAULT = 30 * 60000
JOB_WAIT_MAX = 25000


def job_id(v):
    if not isinstance(v, str) or not JOB_ID_RE.fullmatch(v):
        raise CliError('job id 必须是 cfssh job start 返回的 24 位十六进制: %s' % v)
    return v


def _job_out(r):
    return {k: v for k, v in r.items() if k != 'ok'}


def nonneg_int(v, name):
    if v is _UNDEF:
        return _UNDEF
    if isinstance(v, str) and re.fullmatch(r'[0-9]{1,15}', v.strip()):
        return int(v.strip())
    raise CliError('%s 必须是非负整数' % name)


def cmd_job(argv, cfg):
    """后台命令：start 开起来马上返回 job id，poll 按偏移取一段输出，wait 跟着输出直到结束，stop 停掉"""
    sub = argv[0] if argv else None
    rest = argv[1:]
    if sub == 'start':
        opts, pos = parse_args(rest, COMMAND_OPTS, COMMAND_ALIASES)
        body = command_body(opts, pos, JOB_TIMEOUT_DEFAULT)
        print_json(_job_out(request(cfg, 'POST', '/v1/jobs', json_body=body)))
        return 0
    if sub == 'poll':
        opts, pos = parse_args(rest, {'wait': 'value', 'stdout-offset': 'value', 'stderr-offset': 'value'})
        if len(pos) != 2:
            raise CliError('用法: cfssh job poll [--wait <ms>] [--stdout-offset N] [--stderr-offset N] <连接名> <job id>')
        wait_ms = nonneg_int(opts.get('wait', _UNDEF), '--wait')
        if wait_ms is not _UNDEF and wait_ms > JOB_WAIT_MAX:
            raise CliError('--wait 最长 %d 毫秒' % JOB_WAIT_MAX)
        body = _strip_undef({
            'connection': pos[0],
            'job': job_id(pos[1]),
            'stdoutOffset': nonneg_int(opts.get('stdout-offset', _UNDEF), '--stdout-offset'),
            'stderrOffset': nonneg_int(opts.get('stderr-offset', _UNDEF), '--stderr-offset'),
            'waitMs': wait_ms,
        })
        timeout = (0 if wait_ms is _UNDEF else wait_ms) + 60000
        print_json(_job_out(request(cfg, 'POST', '/v1/jobs/poll', json_body=body, timeout_ms=timeout)))
        return 0
    if sub == 'wait':
        _, pos = parse_args(rest, {})
        if len(pos) != 2:
            raise CliError('用法: cfssh job wait <连接名> <job id>')
        body = {'connection': pos[0], 'job': job_id(pos[1]), 'stdoutOffset': 0, 'stderrOffset': 0, 'waitMs': 20000}
        while True:
            r = request(cfg, 'POST', '/v1/jobs/poll', json_body=body, timeout_ms=80000)
            skipped = (r.get('stdoutSkipped') or 0) + (r.get('stderrSkipped') or 0)
            if skipped:
                write_stderr('[cfssh] 取得太慢，跳过了 %d 字节（网关每路只留最近 1 MiB）\n' % skipped)
            write_stdout(r.get('stdout') or '')
            write_stderr(r.get('stderr') or '')
            body['stdoutOffset'] = r.get('stdoutOffset', body['stdoutOffset'])
            body['stderrOffset'] = r.get('stderrOffset', body['stderrOffset'])
            if r.get('state') != 'running' and not r.get('more'):
                break
        st = r.get('state')
        code = r.get('exitCode')
        if st == 'exited' and code == 0 and not isinstance(code, bool):
            return 0
        if st == 'exited':
            write_stderr('[remote] 命令退出码 %s\n' % ('null' if code is None else _js_str(code)))
        elif st == 'timeout':
            write_stderr('后台命令执行超时\n')
        elif st == 'stopped':
            write_stderr('后台命令已被停掉\n')
        else:
            write_stderr('[remote] 会话异常终止（无退出状态）\n')
        return 1
    if sub == 'stop':
        _, pos = parse_args(rest, {})
        if len(pos) != 2:
            raise CliError('用法: cfssh job stop <连接名> <job id>')
        body = {'connection': pos[0], 'job': job_id(pos[1])}
        print_json(_job_out(request(cfg, 'POST', '/v1/jobs/stop', json_body=body)))
        return 0
    raise CliError('用法: cfssh job start|poll|wait|stop ...，运行 cfssh --help 查看')


def cmd_trust_host(argv, cfg):
    opts, pos = parse_args(argv, {'fingerprint': 'value', 'key-type': 'value'})
    if not opts.get('fingerprint'):
        raise CliError('--fingerprint 必填，且必须放在连接名之前')
    if len(pos) != 1:
        raise CliError('用法: cfssh trust-host --fingerprint SHA256:... <连接名>')
    body = _strip_undef({
        'connection': pos[0],
        'fingerprint': opts['fingerprint'],
        'keyType': opts.get('key-type', _UNDEF),
    })
    r = request(cfg, 'POST', '/v1/trust-host', json_body=body)
    kt = _js_str(r['keyType']) if 'keyType' in r else 'undefined'
    fp = _js_str(r['fingerprint']) if 'fingerprint' in r else 'undefined'
    if r.get('result') == 'added':
        out('已登记 %s %s' % (kt, fp))
    else:
        out('该公钥已登记，无需重复（%s %s）' % (kt, fp))
    return 0


def cmd_whoami(argv, cfg):
    _, pos = parse_args(argv, {})
    if pos:
        raise CliError('用法: cfssh whoami')
    # 网页签发的令牌带 expiresAt（毫秒时间戳，null 永不过期）、maxUses（null 不限）、useCount
    print_json(request(cfg, 'GET', '/v1/whoami'))
    return 0


def cmd_stop_daemon(argv, cfg):
    _, pos = parse_args(argv, {})
    if len(pos) > 1:
        raise CliError('用法: cfssh stop-daemon [连接名]')
    body = {'connection': pos[0]} if (pos and pos[0]) else {}
    r = request(cfg, 'POST', '/v1/session/close', json_body=body)
    closed = r.get('closed') or []
    # 有后台命令在跑的机器不会断开（免得把命令掐掉），和「本来就没有缓存连接」分开说
    busy = r.get('busy') or []
    if closed:
        out('已关闭网关上的缓存连接: %s' % ', '.join(_js_str(x) for x in closed))
    if busy:
        out('有后台命令在跑，没有断开: %s' % ', '.join(_js_str(x) for x in busy))
    if not closed and not busy:
        out('网关上没有缓存连接')
    return 0


def _makedirs_0700(dir_path):
    if not dir_path or os.path.isdir(dir_path):
        return
    parent = os.path.dirname(dir_path)
    if parent and parent != dir_path:
        _makedirs_0700(parent)
    try:
        os.mkdir(dir_path, 0o700)
    except FileExistsError:
        if not os.path.isdir(dir_path):
            raise


# 配置里跟着某一个网关走的凭据：换了网关地址就不能再用
GATEWAY_BOUND_KEYS = ('adminToken', 'accessClientId', 'accessClientSecret')


def cmd_init(argv):
    opts, pos = parse_args(argv, {'url': 'value', 'token-stdin': 'flag', 'config': 'value', 'force': 'flag'})
    if pos or not opts.get('url'):
        raise CliError('用法: cfssh init --url <网关地址> --token-stdin < token文件')
    if not opts.get('token-stdin'):
        raise CliError('token 只从标准输入读取（--token-stdin），避免出现在命令历史里')
    # 在终端里直接运行时提示粘贴，不回显；从文件或管道输入时直接读
    if sys.stdin.isatty():
        try:
            raw_token = getpass.getpass('粘贴令牌（不显示），回车确认：', stream=sys.stderr)
        except (KeyboardInterrupt, EOFError):
            write_stderr('\n')
            raise CliError('已取消')
        token = raw_token.strip()
    else:
        buf = getattr(sys.stdin, 'buffer', None)
        if buf is not None:
            raw_token = buf.read().decode('utf-8', errors='replace')
        else:
            raw_token = sys.stdin.read()
        token = raw_token.strip()
    if len(token) < 32:
        raise CliError('token 太短')
    p = opts.get('config') or default_config_path()
    if os.path.exists(p) and not opts.get('force'):
        raise CliError('配置已存在: %s（覆盖请加 --force）' % p)
    parent = os.path.dirname(p)
    if parent:
        _makedirs_0700(parent)
    # --force 换令牌时只换 url 和 token：文件里手工加的 Access 服务令牌、adminToken 等照旧。
    # 网关地址也换了的话，这几项是旧网关的凭据，不能跟着发给新地址：去掉，并说明
    url = opts['url'].rstrip('/')
    data = {}
    dropped = []
    if os.path.exists(p):
        try:
            with open(p, 'r', encoding='utf-8') as f:
                old = json.load(f)
            if isinstance(old, dict):
                data = old
        except (OSError, ValueError):
            data = {}
    old_url = data.get('url')
    if not isinstance(old_url, str) or old_url.rstrip('/') != url:
        for k in GATEWAY_BOUND_KEYS:
            if data.pop(k, None) is not None:
                dropped.append(k)
    data['url'] = url
    data['token'] = token
    o_binary = getattr(os, 'O_BINARY', 0)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | o_binary, 0o600)
    try:
        if hasattr(os, 'fchmod'):
            os.fchmod(fd, 0o600)
        fh = os.fdopen(fd, 'wb')
    except BaseException:
        os.close(fd)
        raise
    with fh:
        content = json.dumps(data, indent=2, ensure_ascii=False) + '\n'
        fh.write(content.encode('utf-8'))
    out('已写入 %s' % p)
    if dropped:
        write_stderr('网关地址变了，没有保留旧配置里的 %s（它们是旧网关的凭据）；新网关需要的话请重新填写\n' % '、'.join(dropped))
    return 0


# ---------------- 管理命令 ----------------


def read_conn_file(file_path):
    with open(expand_home(file_path), 'r', encoding='utf-8') as f:
        body = json.load(f)
    if isinstance(body, dict) and body.get('privateKeyPath'):
        with open(expand_home(body['privateKeyPath']), 'r', encoding='utf-8', newline='') as kf:
            body['privateKey'] = kf.read()
        del body['privateKeyPath']
    return body


def cmd_admin(argv, cfg):
    sub = argv[0] if argv else None
    rest = argv[1:]
    if sub == 'list':
        print_json(request(cfg, 'GET', '/v1/admin/connections', admin=True))
        return 0
    if sub == 'put':
        opts, pos = parse_args(rest, {'file': 'value'})
        if len(pos) != 1 or not opts.get('file'):
            raise CliError('用法: cfssh admin put --file conn.json <连接名>')
        r = request(
            cfg,
            'PUT',
            '/v1/admin/connections/' + _encode_uri_component(pos[0]),
            json_body=read_conn_file(opts['file']),
            admin=True,
        )
        out(('已新建 %s' if r.get('created') else '已更新 %s') % pos[0])
        return 0
    if sub == 'rm':
        if len(rest) != 1:
            raise CliError('用法: cfssh admin rm <连接名>')
        request(cfg, 'DELETE', '/v1/admin/connections/' + _encode_uri_component(rest[0]), admin=True)
        out('已删除 %s' % rest[0])
        return 0
    if sub == 'probe':
        if len(rest) != 1:
            raise CliError('用法: cfssh admin probe <连接名>')
        print_json(request(cfg, 'POST', '/v1/admin/probe', json_body={'connection': rest[0]}, admin=True))
        return 0
    if sub == 'known-hosts':
        print_json(request(cfg, 'GET', '/v1/admin/known-hosts', admin=True))
        return 0
    if sub == 'forget-host':
        opts, pos = parse_args(rest, {'host': 'value', 'port': 'value', 'key-type': 'value'})
        if pos or not opts.get('host'):
            raise CliError('用法: cfssh admin forget-host --host <主机> [--port 22] [--key-type ssh-ed25519]')
        port_val = _js_number_for_json(opts['port']) if opts.get('port') else 22
        body = _strip_undef({
            'host': opts['host'],
            'port': port_val,
            'keyType': opts.get('key-type', _UNDEF),
        })
        r = request(cfg, 'POST', '/v1/admin/known-hosts/delete', json_body=body, admin=True)
        out('已删除 %s 条主机公钥记录' % _js_str(r.get('deleted')))
        return 0
    if sub == 'audit':
        opts, pos = parse_args(rest, {'limit': 'value', 'connection': 'value'})
        if pos:
            raise CliError('用法: cfssh admin audit [--limit 100] [--connection 名]')
        query = qs({'limit': opts.get('limit', _UNDEF), 'connection': opts.get('connection', _UNDEF)})
        rows = request(cfg, 'GET', '/v1/admin/audit?' + query, admin=True)
        for r in reversed(rows):
            conn_str = '-' if r.get('connection') is None else _js_str(r['connection'])
            detail_str = '' if r.get('detail') is None else _js_str(r['detail'])
            actor_str = _js_str(r['actor']) if 'actor' in r else 'undefined'
            action_str = _js_str(r['action']) if 'action' in r else 'undefined'
            outcome_str = _js_str(r['outcome']) if 'outcome' in r else 'undefined'
            out('%s  %s  %s  %s  %s  %s' % (
                _format_iso_ms(r['ts']), actor_str, action_str, conn_str, outcome_str, detail_str
            ))
            # 终端会话下面挂着这次输入的命令（已打码）；不回显的输入只记提示符
            cmds = r.get('commands')
            if cmds is None:
                cmds = []
            for c in cmds:
                c_detail = '' if c.get('detail') is None else _js_str(c['detail'])
                if c.get('outcome') == 'hidden':
                    text = '（不回显输入，未记录）%s' % c_detail
                else:
                    text = c_detail
                out('    %s  %s' % (_format_iso_ms(c['ts']), text))
            cmd_count = r.get('command_count')
            if (0 if cmd_count is None else cmd_count) > len(cmds):
                out('    …共 %s 条命令，这里只列最近 %d 条' % (_js_str(cmd_count), len(cmds)))
        return 0
    raise CliError('用法: cfssh admin <list|put|rm|probe|known-hosts|forget-host|audit>')


HELP = '''cfssh %s —— cf-ssh-gateway 命令行客户端

用法:
  cfssh [--config <客户端配置>] <命令> [选项] ...

命令:
  list [--group g] [--tag t]                         列出连接
  exec [选项] <连接名> "<命令>"                       远端执行命令
       --json --timeout <ms> --directory <dir> --pty --no-pty --sudo --su
       --connection/-c --command --command-file <文件> --no-cache --cache-ttl <ms> --run <任务 id>
  upload [选项] <连接名> <本地路径> <远端路径>         上传（断点续传，--recursive 递归目录，--run 挂进任务）
  download [选项] <连接名> <远端路径> <本地路径>       下载（断点续传，--recursive 递归目录，--run 挂进任务）
  run start <连接名> "<目的>"                         开一个任务，输出任务 id（同一台机器上要做多步时用）
  run end <任务 id>                                  结束任务，输出步数、失败、被拒绝和非零退出的步数
  job start [选项] <连接名> "<命令>"                  在后台执行要跑很久的命令，输出 job id（选项同 exec，--timeout 默认 30 分钟，最长 4 小时）
  job wait <连接名> <job id>                          跟着输出直到命令结束，退出码同 exec
  job poll [--wait <ms>] [--stdout-offset N] [--stderr-offset N] <连接名> <job id>
                                                     取一段输出（JSON，带下次接着取的偏移）
  job stop <连接名> <job id>                          停掉后台命令（发 KILL）
  trust-host --fingerprint SHA256:... <连接名>        登记主机公钥（需用户确认指纹）
  stop-daemon [连接名]                               关闭网关上的缓存连接
  whoami                                             当前令牌的名字、有效期和使用次数
  init --url <网关地址> --token-stdin                写客户端配置（token 从标准输入读取）
  admin list|put|rm|probe|known-hosts|forget-host|audit   管理（需要管理 token）

选项必须写在连接名之前；命令请用引号包裹。
客户端配置默认 ~/.cf-ssh-gateway/client.json（CFSSH_CONFIG 可改位置），字段：
  url                 网关地址，https（本机地址除外）
  token               网关签发的令牌
  adminToken          可选，管理 token，只有 admin 命令用
  accessClientId      可选，网关前加了 Cloudflare Access 时的服务令牌 ID
  accessClientSecret  可选，服务令牌 Secret
环境变量 CFSSH_URL / CFSSH_TOKEN / CFSSH_ADMIN_TOKEN / CFSSH_ACCESS_CLIENT_ID / CFSSH_ACCESS_CLIENT_SECRET 覆盖同名字段。''' % VERSION


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    else:
        argv = list(argv)
    config_path = None
    if argv and argv[0] == '--config':
        config_path = argv[1] if len(argv) > 1 else None
        if not config_path:
            raise CliError('--config 缺少值')
        argv = argv[2:]
    cmd = argv[0] if argv else None
    rest = argv[1:]
    if not cmd or cmd in ('--help', '-h', 'help'):
        out(HELP)
        return 0
    if cmd in ('--version', '-v'):
        out(VERSION)
        return 0
    if rest and rest[0] == '--help':
        out(HELP)
        return 0
    if cmd == 'init':
        code = cmd_init(rest)
        return 0 if code is None else code
    cfg = load_client_config(config_path)
    handlers = {
        'list': cmd_list,
        'exec': cmd_exec,
        'upload': cmd_upload,
        'download': cmd_download,
        'run': cmd_run,
        'job': cmd_job,
        'trust-host': cmd_trust_host,
        'stop-daemon': cmd_stop_daemon,
        'whoami': cmd_whoami,
        'admin': cmd_admin,
    }
    h = handlers.get(cmd)
    if not h:
        raise CliError('未知命令: %s，运行 cfssh --help 查看用法' % cmd)
    code = h(rest, cfg)
    return 0 if code is None else code


if __name__ == '__main__':
    try:
        sys.exit(main())
    except BrokenPipeError:
        try:
            _devnull = os.open(os.devnull, os.O_WRONLY)
            os.dup2(_devnull, sys.stdout.fileno())
            os.close(_devnull)
        except OSError:
            pass
        sys.exit(0)
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as _e:
        _prefix = '' if isinstance(_e, CliError) else '[cfssh] '
        try:
            write_stderr('%s%s\n' % (_prefix, _err_msg(_e)))
            if isinstance(_e, CliError) and _e.extra.get('fingerprint'):
                _kt = _e.extra.get('keyType')
                _suffix = ('（%s）' % _js_str(_kt)) if _kt else ''
                write_stderr('收到的指纹: %s%s\n' % (_js_str(_e.extra['fingerprint']), _suffix))
            _hint = token_limit_hint(_e)
            if _hint:
                write_stderr('%s\n' % _hint)
        except BrokenPipeError:
            pass
        sys.exit(1)
