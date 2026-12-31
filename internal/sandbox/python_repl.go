// Package sandbox 实现基于纯 Python 3 标准库的容器常驻有状态 Python REPL 守护内核调度。
package sandbox

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// pythonKernelScriptPath 为容器内 /tmp 下的纯标准库 Python 内核驱动脚本路径。
	pythonKernelScriptPath = "/tmp/.asg_pykernel.py"
	// pythonKernelVerPath 记录当前已写入容器的驱动脚本哈希指纹，脚本升级时可自动原子替换。
	pythonKernelVerPath = "/tmp/.asg_pykernel.ver"
	// pythonKernelSockPath 为容器内常驻 Python 内核监听的 Unix Domain Socket 路径。
	pythonKernelSockPath = "/tmp/.asg_pykernel.sock"
)

// pythonKernelDriverScript 是 100% 纯 Python 3 标准库实现的容器常驻有状态 REPL 内核脚本。
// 支持 --serve（后台守护监听 Unix Domain Socket，跨调用保留 globals_ns）与 --client（单次调用，未就绪时自动脱钩拉起守护进程）。
const pythonKernelDriverScript = `#!/usr/bin/env python3
import ast
import base64
import contextlib
import io
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import time
import traceback

DEFAULT_SOCK = os.environ.get("ASG_PYKERNEL_SOCK", "/tmp/.asg_pykernel.sock")
DEFAULT_WORKDIR = os.environ.get("ASG_PYKERNEL_WORKDIR", "/workspace")
MAX_FRAME_BYTES = 32 * 1024 * 1024
MAX_FIELD_BYTES = 2 * 1024 * 1024
MAX_SCAN_DEPTH = 3
MAX_SCAN_ENTRIES = 2000
MAX_CREATED_FILES = 20


class _CellTimeoutError(BaseException):
    """单元格代码执行超时信号异常（继承 BaseException 防止被用户 except Exception 吞掉）。"""


def _recv_exact(conn, n):
    chunks = []
    remaining = n
    while remaining > 0:
        data = conn.recv(remaining)
        if not data:
            raise EOFError("socket connection closed prematurely")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def _read_frame(conn):
    hdr = _recv_exact(conn, 4)
    (length,) = struct.unpack("!I", hdr)
    if length > MAX_FRAME_BYTES:
        raise ValueError(f"frame too large: {length}")
    if length == 0:
        return b""
    return _recv_exact(conn, length)


def _write_frame(conn, payload):
    conn.sendall(struct.pack("!I", len(payload)) + payload)


def _clip_field(text, limit=MAX_FIELD_BYTES):
    if len(text) <= limit:
        return text
    half = limit // 2
    dropped = len(text) - limit
    return text[:half] + f"\n[... 输出过长已截断 {dropped} 字符 ...]\n" + text[-half:]


def _scan_workspace(workdir):
    """扫描工作区非隐藏普通文件快照（最多递归 3 层并限制条目上限，防止大目录拖慢执行）。"""
    snapshot = {}
    if not workdir or not os.path.isdir(workdir):
        return snapshot

    stack = [(workdir, "", 0)]
    count = 0
    while stack and count < MAX_SCAN_ENTRIES:
        cur_dir, rel_prefix, depth = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                for entry in it:
                    name = entry.name
                    if not name or name.startswith(".") or name == "__pycache__":
                        continue
                    rel_path = f"{rel_prefix}/{name}" if rel_prefix else name
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if depth < MAX_SCAN_DEPTH:
                                stack.append((entry.path, rel_path, depth + 1))
                        elif entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            snapshot[rel_path] = (st.st_mtime_ns, st.st_size)
                            count += 1
                            if count >= MAX_SCAN_ENTRIES:
                                break
                    except OSError:
                        continue
        except OSError:
            continue
    return snapshot


def _autosave_matplotlib_figures(workdir):
    """若用户已导入 matplotlib.pyplot 且残留未关闭活跃图表，则自动保存为 PNG 并关闭释放内存。"""
    plt = sys.modules.get("matplotlib.pyplot")
    if plt is None:
        return
    try:
        fignums = list(plt.get_fignums())
        if not fignums:
            return
        ts = int(time.time() * 1000)
        for idx, num in enumerate(fignums):
            fig = plt.figure(num)
            filename = f"figure_{ts}.png" if len(fignums) == 1 else f"figure_{ts}_{idx + 1}.png"
            fig.savefig(os.path.join(workdir, filename), bbox_inches="tight")
        plt.close("all")
    except Exception:
        pass


class _KernelServer:
    def __init__(self, workdir):
        self.workdir = workdir
        self.globals_ns = {"__name__": "__main__"}

    def execute(self, req):
        if req.get("reset"):
            self.globals_ns = {"__name__": "__main__"}

        env_map = req.get("env")
        if isinstance(env_map, dict):
            for k, v in env_map.items():
                if isinstance(k, str) and isinstance(v, str):
                    os.environ[k] = v

        before_snap = _scan_workspace(self.workdir)
        stdout_buf = io.StringIO()
        stderr_buf = io.StringIO()
        result_repr = ""
        error_text = ""
        timed_out = False

        code = req.get("code")
        if not isinstance(code, str):
            code = ""

        timeout_ms = req.get("timeout_ms")
        alarm_armed = False
        prev_handler = None
        if isinstance(timeout_ms, (int, float)) and timeout_ms > 0 and hasattr(signal, "SIGALRM"):
            def _on_alarm(_signum, _frame):
                raise _CellTimeoutError(f"Python 代码执行超时 ({int(timeout_ms)}ms)")

            prev_handler = signal.signal(signal.SIGALRM, _on_alarm)
            signal.setitimer(signal.ITIMER_REAL, float(timeout_ms) / 1000.0)
            alarm_armed = True

        try:
            with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
                if code.strip():
                    tree = ast.parse(code, filename="<cell>", mode="exec")
                    if tree.body and isinstance(tree.body[-1], ast.Expr):
                        if len(tree.body) > 1:
                            prefix_mod = ast.Module(body=tree.body[:-1], type_ignores=[])
                            ast.fix_missing_locations(prefix_mod)
                            exec(compile(prefix_mod, "<cell>", "exec"), self.globals_ns)
                        tail_expr = ast.Expression(body=tree.body[-1].value)
                        ast.fix_missing_locations(tail_expr)
                        val = eval(compile(tail_expr, "<cell>", "eval"), self.globals_ns)
                        if val is not None:
                            self.globals_ns["_"] = val
                            result_repr = repr(val)
                    else:
                        exec(compile(tree, "<cell>", "exec"), self.globals_ns)
        except _CellTimeoutError as exc:
            timed_out = True
            error_text = str(exc)
        except BaseException:
            # 捕获包括 SyntaxError、SystemExit 在内的一切异常，绝不让守护进程崩溃。
            error_text = traceback.format_exc()
        finally:
            if alarm_armed:
                signal.setitimer(signal.ITIMER_REAL, 0.0)
                signal.signal(signal.SIGALRM, prev_handler)

        _autosave_matplotlib_figures(self.workdir)
        after_snap = _scan_workspace(self.workdir)
        created_files = sorted(
            rel for rel, meta in after_snap.items() if before_snap.get(rel) != meta
        )[:MAX_CREATED_FILES]

        return {
            "stdout": _clip_field(stdout_buf.getvalue()),
            "stderr": _clip_field(stderr_buf.getvalue()),
            "result_repr": _clip_field(result_repr),
            "error_text": _clip_field(error_text),
            "created_files": created_files,
            "timed_out": timed_out,
        }


def _run_server(sock_path, workdir):
    if os.path.isdir(workdir):
        os.chdir(workdir)
        if workdir not in sys.path:
            sys.path.insert(0, workdir)
    os.environ["MPLBACKEND"] = "Agg"

    if hasattr(signal, "SIGPIPE"):
        signal.signal(signal.SIGPIPE, signal.SIG_IGN)

    sock_dir = os.path.dirname(sock_path)
    if sock_dir and not os.path.isdir(sock_dir):
        os.makedirs(sock_dir, mode=0o700, exist_ok=True)
    if os.path.exists(sock_path):
        try:
            os.unlink(sock_path)
        except OSError:
            pass

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old_umask = os.umask(0o177)
    try:
        srv.bind(sock_path)
    finally:
        os.umask(old_umask)
    try:
        os.chmod(sock_path, 0o600)
    except OSError:
        pass
    srv.listen(16)

    stop_requested = False

    def _on_term(_signum, _frame):
        nonlocal stop_requested
        stop_requested = True
        try:
            srv.close()
        except OSError:
            pass

    signal.signal(signal.SIGTERM, _on_term)
    signal.signal(signal.SIGINT, _on_term)

    kernel = _KernelServer(workdir)
    try:
        while not stop_requested:
            try:
                conn, _ = srv.accept()
            except OSError:
                if stop_requested:
                    break
                continue

            with conn:
                try:
                    conn.settimeout(10.0)
                    raw_req = _read_frame(conn)
                    conn.settimeout(None)
                    req = json.loads(raw_req.decode("utf-8"))
                    resp = kernel.execute(req if isinstance(req, dict) else {})
                except Exception:
                    resp = {
                        "stdout": "",
                        "stderr": "",
                        "result_repr": "",
                        "error_text": traceback.format_exc(),
                        "created_files": [],
                        "timed_out": False,
                    }
                try:
                    payload = json.dumps(resp, ensure_ascii=False).encode("utf-8")
                    _write_frame(conn, payload)
                except OSError:
                    pass
    finally:
        try:
            srv.close()
        except OSError:
            pass
        try:
            if os.path.exists(sock_path):
                os.unlink(sock_path)
        except OSError:
            pass


def _connect_and_exchange(sock_path, req_bytes):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(3.0)
        sock.connect(sock_path)
        sock.settimeout(None)
        _write_frame(sock, req_bytes)
        return _read_frame(sock)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _run_client(sock_path, workdir, req_b64):
    raw_b64 = req_b64 if req_b64 is not None else sys.stdin.read()
    raw_b64 = raw_b64.strip()
    if not raw_b64:
        sys.stderr.write("缺少 Python 内核请求负载\n")
        return 2
    req_bytes = base64.b64decode(raw_b64)

    try:
        resp_bytes = _connect_and_exchange(sock_path, req_bytes)
        sys.stdout.write(resp_bytes.decode("utf-8"))
        return 0
    except OSError:
        pass

    # Socket 尚未就绪或对应旧进程已失效：清理陈旧 Socket 并后台脱钩拉起常驻守护进程。
    try:
        if os.path.exists(sock_path):
            os.unlink(sock_path)
    except OSError:
        pass

    subprocess.Popen(
        [sys.executable, os.path.abspath(__file__), "--serve", "--socket", sock_path, "--workdir", workdir],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )

    deadline = time.monotonic() + 3.0
    last_err = None
    while time.monotonic() < deadline:
        try:
            resp_bytes = _connect_and_exchange(sock_path, req_bytes)
            sys.stdout.write(resp_bytes.decode("utf-8"))
            return 0
        except OSError as exc:
            last_err = exc
            time.sleep(0.05)

    sys.stderr.write(f"等待常驻 Python 内核就绪超时: {last_err}\n")
    return 1


def _parse_args(argv):
    mode = None
    sock_path = DEFAULT_SOCK
    workdir = DEFAULT_WORKDIR
    req_b64 = None
    idx = 0
    while idx < len(argv):
        arg = argv[idx]
        if arg in ("--serve", "--client"):
            mode = arg
            idx += 1
        elif arg == "--socket" and idx + 1 < len(argv):
            sock_path = argv[idx + 1]
            idx += 2
        elif arg == "--workdir" and idx + 1 < len(argv):
            workdir = argv[idx + 1]
            idx += 2
        elif arg == "--req-b64" and idx + 1 < len(argv):
            req_b64 = argv[idx + 1]
            idx += 2
        else:
            idx += 1
    return mode, sock_path, workdir, req_b64


def main():
    mode, sock_path, workdir, req_b64 = _parse_args(sys.argv[1:])
    if mode == "--serve":
        _run_server(sock_path, workdir)
        return 0
    if mode == "--client":
        return _run_client(sock_path, workdir, req_b64)
    sys.stderr.write("用法: python3 .asg_pykernel.py --serve | --client\n")
    return 2


if __name__ == "__main__":
    sys.exit(main())
`

var (
	pythonKernelDriverB64  string
	pythonKernelDriverHash string
)

func init() {
	pythonKernelDriverB64 = base64.StdEncoding.EncodeToString([]byte(pythonKernelDriverScript))
	sum := sha256.Sum256([]byte(pythonKernelDriverScript))
	pythonKernelDriverHash = hex.EncodeToString(sum[:8])
}

type pythonKernelRequest struct {
	Code      string            `json:"code"`
	Env       map[string]string `json:"env,omitempty"`
	Reset     bool              `json:"reset,omitempty"`
	TimeoutMS int               `json:"timeout_ms,omitempty"`
}

type pythonKernelResponse struct {
	Stdout       string   `json:"stdout"`
	Stderr       string   `json:"stderr"`
	ResultRepr   string   `json:"result_repr"`
	ErrorText    string   `json:"error_text"`
	CreatedFiles []string `json:"created_files"`
	TimedOut     bool     `json:"timed_out"`
}

// ExecPython 在沙箱容器内的常驻有状态 Python REPL 守护内核中执行代码，跨调用与多轮对话持久保留内存变量。
func (m *DockerManager) ExecPython(ctx context.Context, sandboxID string, req PythonExecRequest) (*PythonExecResult, error) {
	info, err := m.ensureHotForOperation(ctx, sandboxID)
	if err != nil {
		return nil, err
	}

	timeoutMS := req.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = m.defaultTimeoutMS
	}
	if timeoutMS > m.maxTimeoutMS {
		timeoutMS = m.maxTimeoutMS
	}

	// 复用纵深防御环境变量白名单过滤器，阻断 HTTP_PROXY/LD_PRELOAD/PATH 等受保护系统变量。
	safeEnvMap := buildSafePythonEnvMap(req.Env)
	payloadBytes, err := json.Marshal(pythonKernelRequest{
		Code:      req.Code,
		Env:       safeEnvMap,
		Reset:     req.ResetREPL,
		TimeoutMS: timeoutMS,
	})
	if err != nil {
		return nil, fmt.Errorf("序列化 Python 内核请求失败: %w", err)
	}
	reqB64 := base64.StdEncoding.EncodeToString(payloadBytes)
	shellCmd := buildPythonKernelBootstrapCommand(reqB64)

	// 底层 Docker Mux 流传输上限需高于业务截断上限，确保 JSON 响应结构不被中途截断；解析后再对各字段执行精确头尾截断。
	transportMaxBytes := m.maxOutputBytes * 4
	if transportMaxBytes < 512*1024 {
		transportMaxBytes = 512 * 1024
	}
	if transportMaxBytes > 4*1024*1024 {
		transportMaxBytes = 4 * 1024 * 1024
	}

	startTime := time.Now()
	execRes, err := m.docker.ExecCommand(ctx, info.ContainerID, shellCmd, "/workspace", nil, time.Duration(timeoutMS)*time.Millisecond, transportMaxBytes)
	if err != nil {
		return nil, err
	}
	durationMS := time.Since(startTime).Milliseconds()
	if durationMS == 0 && execRes.DurationMS > 0 {
		durationMS = execRes.DurationMS
	}

	m.touchSandbox(ctx, info.ID)

	if execRes.TimedOut {
		res := &PythonExecResult{
			Stdout:     execRes.Stdout,
			Stderr:     execRes.Stderr,
			ErrorText:  fmt.Sprintf("Python 代码执行超时 (%dms)", timeoutMS),
			TimedOut:   true,
			Truncated:  execRes.Truncated,
			DurationMS: durationMS,
		}
		applyPythonResultTruncation(res, m.maxOutputBytes)
		return res, nil
	}

	parsed, parseErr := parsePythonKernelResponse(execRes.Stdout)
	if parseErr != nil {
		detail := strings.TrimSpace(execRes.Stderr)
		if detail == "" {
			detail = strings.TrimSpace(execRes.Stdout)
		}
		if detail == "" {
			detail = parseErr.Error()
		}
		if execRes.ExitCode != 0 {
			return nil, fmt.Errorf("Python 常驻内核执行失败 (exit=%d): %s", execRes.ExitCode, detail)
		}
		return nil, fmt.Errorf("解析 Python 常驻内核输出失败: %w (%s)", parseErr, detail)
	}

	res := &PythonExecResult{
		Stdout:       parsed.Stdout,
		Stderr:       parsed.Stderr,
		ResultRepr:   parsed.ResultRepr,
		ErrorText:    parsed.ErrorText,
		CreatedFiles: parsed.CreatedFiles,
		TimedOut:     parsed.TimedOut,
		Truncated:    execRes.Truncated,
		DurationMS:   durationMS,
	}
	applyPythonResultTruncation(res, m.maxOutputBytes)
	return res, nil
}

// buildSafePythonEnvMap 通过 sanitizeExecEnv 过滤高危系统与代理环境变量后转为键值映射。
func buildSafePythonEnvMap(rawEnv []string) map[string]string {
	safe := sanitizeExecEnv(rawEnv)
	if len(safe) == 0 {
		return nil
	}
	out := make(map[string]string, len(safe))
	for _, entry := range safe {
		k, v, ok := strings.Cut(entry, "=")
		if ok {
			out[k] = v
		}
	}
	return out
}

// buildPythonKernelBootstrapCommand 构造单次 Shell 引导命令：若脚本未写入或版本更新则先原子写入 /tmp/.asg_pykernel.py，再以客户端模式执行请求。
func buildPythonKernelBootstrapCommand(reqB64 string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "if [ ! -f %s ] || [ \"$(cat %s 2>/dev/null)\" != \"%s\" ]; then\n", pythonKernelScriptPath, pythonKernelVerPath, pythonKernelDriverHash)
	fmt.Fprintf(&b, "  python3 -c 'import base64,os,sys; p=%q; v=%q; h=%q; t=p+\".tmp.\"+str(os.getpid()); f=open(t,\"wb\"); f.write(base64.b64decode(sys.stdin.read())); f.close(); os.chmod(t,0o700); os.replace(t,p); vf=open(v,\"w\"); vf.write(h); vf.close()' <<'__ASG_PYDRV__'\n", pythonKernelScriptPath, pythonKernelVerPath, pythonKernelDriverHash)
	b.WriteString(pythonKernelDriverB64)
	b.WriteString("\n__ASG_PYDRV__\nfi\n")
	fmt.Fprintf(&b, "python3 %s --client --socket %s --workdir /workspace <<'__ASG_PYREQ__'\n", pythonKernelScriptPath, pythonKernelSockPath)
	b.WriteString(reqB64)
	b.WriteString("\n__ASG_PYREQ__")
	return b.String()
}

// parsePythonKernelResponse 解析客户端输出 JSON；若登录 shell 混入前置噪声行，则回退尝试从末尾有效 JSON 行解析。
func parsePythonKernelResponse(stdout string) (*pythonKernelResponse, error) {
	trimmed := strings.TrimSpace(stdout)
	if trimmed == "" {
		return nil, errors.New("Python 内核未返回任何 JSON 输出")
	}
	var resp pythonKernelResponse
	if err := json.Unmarshal([]byte(trimmed), &resp); err == nil {
		return &resp, nil
	}

	lines := strings.Split(trimmed, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var candidate pythonKernelResponse
		if err := json.Unmarshal([]byte(line), &candidate); err == nil {
			return &candidate, nil
		}
	}
	return nil, errors.New("内核输出不是有效的 JSON 对象")
}

// applyPythonResultTruncation 对 REPL 的四大文本输出字段实施 maxOutputBytes 头尾截断保护。
func applyPythonResultTruncation(res *PythonExecResult, maxBytes int) {
	if res == nil {
		return
	}
	if maxBytes <= 0 {
		maxBytes = 32 * 1024
	}

	fields := []*string{&res.Stdout, &res.Stderr, &res.ResultRepr, &res.ErrorText}
	for _, f := range fields {
		if len(*f) > maxBytes {
			*f = truncateHeadTailString(*f, maxBytes)
			res.Truncated = true
		}
	}

	// 若多个字段同时有大量输出导致合计仍超过上限，再按非空字段均分预算做收口截断。
	total := len(res.Stdout) + len(res.Stderr) + len(res.ResultRepr) + len(res.ErrorText)
	if total <= maxBytes {
		return
	}
	nonEmpty := 0
	for _, f := range fields {
		if len(*f) > 0 {
			nonEmpty++
		}
	}
	if nonEmpty <= 1 {
		return
	}
	perField := maxBytes / nonEmpty
	if perField < 64 {
		perField = 64
	}
	for _, f := range fields {
		if len(*f) > perField {
			*f = truncateHeadTailString(*f, perField)
			res.Truncated = true
		}
	}
}
