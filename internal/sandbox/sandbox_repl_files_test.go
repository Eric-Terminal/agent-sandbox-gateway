package sandbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

// TestPythonKernelRealIntegration 使用宿主机真实 python3 跑通 Unix Socket 常驻守护进程与客户端完整交互链路。
func TestPythonKernelRealIntegration(t *testing.T) {
	pythonBin, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("宿主机未安装 python3，跳过真实 Python 内核集成测试")
	}

	workDir := t.TempDir()
	// macOS 下 AF_UNIX 路径长度上限为 104 字节，使用短临时目录存放 socket 文件。
	sockDir, err := os.MkdirTemp("/tmp", "asgpy-*")
	if err != nil {
		t.Fatalf("创建短临时 socket 目录失败: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })

	scriptPath := filepath.Join(sockDir, "kernel.py")
	sockPath := filepath.Join(sockDir, "k.sock")
	if err := os.WriteFile(scriptPath, []byte(pythonKernelDriverScript), 0o700); err != nil {
		t.Fatalf("写入测试驱动脚本失败: %v", err)
	}

	runCell := func(req pythonKernelRequest) pythonKernelResponse {
		t.Helper()
		rawReq, mErr := json.Marshal(req)
		if mErr != nil {
			t.Fatalf("序列化请求失败: %v", mErr)
		}
		b64Req := base64.StdEncoding.EncodeToString(rawReq)

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, pythonBin, scriptPath, "--client", "--socket", sockPath, "--workdir", workDir)
		cmd.Stdin = strings.NewReader(b64Req)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		if runErr := cmd.Run(); runErr != nil {
			t.Fatalf("执行 python3 客户端失败: %v, stdout=%q, stderr=%q", runErr, outBuf.String(), errBuf.String())
		}
		resp, parseErr := parsePythonKernelResponse(outBuf.String())
		if parseErr != nil {
			t.Fatalf("解析内核响应 JSON 失败: %v, raw=%q", parseErr, outBuf.String())
		}
		return *resp
	}

	// 先获取后台守护进程 PID，确保测试结束时优雅终止，不残留后台进程。
	pidResp := runCell(pythonKernelRequest{Code: "import os\nos.getpid()"})
	if pidResp.ErrorText != "" || pidResp.ResultRepr == "" {
		t.Fatalf("启动常驻守护进程并获取 PID 失败: %+v", pidResp)
	}
	var daemonPID int
	if _, scanErr := json.Number(pidResp.ResultRepr).Int64(); scanErr == nil {
		var p int64
		p, _ = json.Number(pidResp.ResultRepr).Int64()
		daemonPID = int(p)
		t.Cleanup(func() {
			if daemonPID > 1 {
				_ = syscall.Kill(daemonPID, syscall.SIGTERM)
			}
		})
	}

	// 验证 Unix Domain Socket 权限严格为 0600。
	if runtime.GOOS != "windows" {
		fi, statErr := os.Stat(sockPath)
		if statErr != nil {
			t.Fatalf("检查 socket 文件失败: %v", statErr)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("期望 socket 权限为 0600，实际为 %04o", perm)
		}
	}

	// 1. 跨调用内存状态保持与末尾表达式求值。
	r1 := runCell(pythonKernelRequest{Code: "x = 21\ny = 2\nprint('vars ready')"})
	if r1.ErrorText != "" || r1.Stdout != "vars ready\n" || r1.ResultRepr != "" {
		t.Fatalf("第 1 次执行结果异常: %+v", r1)
	}
	r2 := runCell(pythonKernelRequest{Code: "x * y"})
	if r2.ErrorText != "" || r2.ResultRepr != "42" {
		t.Fatalf("第 2 次跨调用求值期望 ResultRepr=42，实际: %+v", r2)
	}

	// 2. 捕获异常（ZeroDivisionError 与 SystemExit）且绝不导致守护进程崩溃，变量依然保留。
	rErr := runCell(pythonKernelRequest{Code: "1 / 0"})
	if !strings.Contains(rErr.ErrorText, "ZeroDivisionError") {
		t.Fatalf("期望捕获 ZeroDivisionError，实际: %+v", rErr)
	}
	rExit := runCell(pythonKernelRequest{Code: "raise SystemExit(1)"})
	if !strings.Contains(rExit.ErrorText, "SystemExit") {
		t.Fatalf("期望捕获 SystemExit 而不退出守护进程，实际: %+v", rExit)
	}
	r3 := runCell(pythonKernelRequest{Code: "x + 1"})
	if r3.ErrorText != "" || r3.ResultRepr != "22" {
		t.Fatalf("异常后内存状态应保持，期望 ResultRepr=22，实际: %+v", r3)
	}

	// 3. 动态环境变量注入到常驻内核 os.environ。
	rEnv := runCell(pythonKernelRequest{
		Code: `import os; os.environ.get("DYNAMIC_FLAG")`,
		Env:  map[string]string{"DYNAMIC_FLAG": "yes_ok"},
	})
	if rEnv.ErrorText != "" || rEnv.ResultRepr != "'yes_ok'" {
		t.Fatalf("期望动态环境变量返回 'yes_ok'，实际: %+v", rEnv)
	}

	// 4. 工作区新生成文件检测（跳过隐藏目录如 .git）。
	rFile := runCell(pythonKernelRequest{
		Code: `
import os
os.makedirs(".git", exist_ok=True)
with open(".git/hidden.txt", "w") as f:
    f.write("ignore")
with open("report.png", "wb") as f:
    f.write(b"\x89PNG\r\n\x1a\nfake")
`,
	})
	if rFile.ErrorText != "" {
		t.Fatalf("写入文件代码报错: %+v", rFile)
	}
	if len(rFile.CreatedFiles) != 1 || rFile.CreatedFiles[0] != "report.png" {
		t.Fatalf("期望 CreatedFiles 仅包含 [report.png]，实际: %+v", rFile.CreatedFiles)
	}

	// 5. Reset=true 重置命名空间后再读 x 报 NameError。
	rReset := runCell(pythonKernelRequest{Code: "x", Reset: true})
	if !strings.Contains(rReset.ErrorText, "NameError") {
		t.Fatalf("Reset 后读取旧变量 x 期望报 NameError，实际: %+v", rReset)
	}

	// 6. 单单元格超时打断后守护进程依然存活可用。
	rTimeout := runCell(pythonKernelRequest{Code: "import time\ntime.sleep(3)", TimeoutMS: 120})
	if !rTimeout.TimedOut {
		t.Fatalf("期望超时单元格标记 TimedOut=true，实际: %+v", rTimeout)
	}
	rAlive := runCell(pythonKernelRequest{Code: "100 + 23"})
	if rAlive.ErrorText != "" || rAlive.ResultRepr != "123" {
		t.Fatalf("超时打断后内核应继续可用，实际: %+v", rAlive)
	}
}

// TestDockerManagerExecPython 通过 Mock Docker Server 验证 ExecPython 的命令封装、安全 Env 过滤、状态唤醒、截断与超时处理。
func TestDockerManagerExecPython(t *testing.T) {
	srv, st := newMockDockerServer(t)
	repo := newMemoryRepo()
	dataDir := t.TempDir()

	curTime := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	var timeMu sync.Mutex
	nowFn := func() time.Time {
		timeMu.Lock()
		defer timeMu.Unlock()
		return curTime
	}
	advanceTime := func(d time.Duration) {
		timeMu.Lock()
		curTime = curTime.Add(d)
		timeMu.Unlock()
	}

	cfg := config.Default().Sandbox
	cfg.UseLoopDisk = false

	client := NewDockerClientWithHTTP(srv.URL, srv.Client())
	mgr, err := NewDockerManager(
		cfg,
		dataDir,
		repo,
		client,
		WithCgroupController(NewCgroupController(filepath.Join(dataDir, "no-cgroup"))),
		WithClock(nowFn),
		WithMaxOutputBytes(400),
	)
	if err != nil {
		t.Fatalf("初始化 DockerManager 失败: %v", err)
	}
	defer mgr.Close()

	ctx := context.Background()
	sb, err := mgr.Acquire(ctx, 3001, 2, "")
	if err != nil {
		t.Fatalf("创建测试沙箱失败: %v", err)
	}

	// 1. 正常执行：验证高危 Env 被过滤，仅安全 Env 与 ResetREPL 编码进请求，且输出 JSON 被正确解析。
	mockRespJSON, _ := json.Marshal(pythonKernelResponse{
		Stdout:       "calc done\n",
		Stderr:       "",
		ResultRepr:   "42",
		CreatedFiles: []string{"chart.png"},
	})
	st.mu.Lock()
	st.execStdout = string(mockRespJSON)
	st.execStderr = ""
	st.execExitCode = 0
	st.mu.Unlock()

	advanceTime(2 * time.Minute)
	res, err := mgr.ExecPython(ctx, sb.ID, PythonExecRequest{
		Code: "x * 2",
		Env: []string{
			"SAFE_KEY=hello_world",
			"HTTP_PROXY=http://evil:8080",
			"LD_PRELOAD=/tmp/evil.so",
			"PATH=/tmp/hijack",
		},
		ResetREPL: true,
	})
	if err != nil {
		t.Fatalf("ExecPython 执行失败: %v", err)
	}
	if res.Stdout != "calc done\n" || res.ResultRepr != "42" || len(res.CreatedFiles) != 1 || res.CreatedFiles[0] != "chart.png" || res.Truncated {
		t.Fatalf("ExecPython 返回结果不符: %+v", res)
	}

	// 解析发往容器的最后一次 shell 命令，校验内部 Base64 请求已剔除高危变量。
	st.mu.Lock()
	lastExec := st.execs[lastExecID(st)]
	st.mu.Unlock()
	if lastExec == nil || len(lastExec.Cmd) < 3 {
		t.Fatalf("未捕获到容器 exec 命令: %+v", lastExec)
	}
	shellCmd := lastExec.Cmd[2]
	if !strings.Contains(shellCmd, pythonKernelScriptPath) || !strings.Contains(shellCmd, "--client") {
		t.Fatalf("引导命令缺少内核脚本自举与客户端调用: %s", shellCmd)
	}
	// 用本机 /bin/sh -n 校验单条引导命令的 POSIX Shell 语法完全合法。
	if shBin, lookErr := exec.LookPath("sh"); lookErr == nil {
		shCheck := exec.Command(shBin, "-n")
		shCheck.Stdin = strings.NewReader(shellCmd)
		if out, shErr := shCheck.CombinedOutput(); shErr != nil {
			t.Fatalf("引导命令 POSIX sh 语法检查失败: %v (%s)", shErr, string(out))
		}
	}
	reqJSON := extractReqFromBootstrapCmd(t, shellCmd)
	if reqJSON.Code != "x * 2" || !reqJSON.Reset {
		t.Fatalf("解析出的请求负载不符: %+v", reqJSON)
	}
	if reqJSON.Env["SAFE_KEY"] != "hello_world" {
		t.Fatalf("合法环境变量 SAFE_KEY 未透传: %+v", reqJSON.Env)
	}
	for _, forbidden := range []string{"HTTP_PROXY", "LD_PRELOAD", "PATH"} {
		if _, exists := reqJSON.Env[forbidden]; exists {
			t.Fatalf("高危系统变量 %s 必须被 sanitizeExecEnv 过滤: %+v", forbidden, reqJSON.Env)
		}
	}

	// 校验 LastActiveAt 已刷新。
	updatedSB, _ := repo.GetSandbox(ctx, sb.ID)
	if !updatedSB.LastActiveAt.Equal(nowFn()) {
		t.Fatalf("期望 ExecPython 刷新 LastActiveAt=%v，实际=%v", nowFn(), updatedSB.LastActiveAt)
	}

	// 2. 自动唤醒 frozen 沙箱后再执行。
	sbFrozen := *updatedSB
	sbFrozen.State = model.SandboxFrozen
	_ = repo.UpsertSandbox(ctx, &sbFrozen)
	if _, err := mgr.ExecPython(ctx, sb.ID, PythonExecRequest{Code: "1 + 1"}); err != nil {
		t.Fatalf("frozen 沙箱自动唤醒执行 ExecPython 失败: %v", err)
	}
	afterWake, _ := repo.GetSandbox(ctx, sb.ID)
	if afterWake.State != model.SandboxHot {
		t.Fatalf("期望执行后沙箱状态恢复为 hot，实际: %s", afterWake.State)
	}

	// 3. 超长输出触发 maxOutputBytes 头尾截断保护。
	longOut := strings.Repeat("A", 300) + strings.Repeat("B", 1000) + strings.Repeat("C", 300)
	longJSON, _ := json.Marshal(pythonKernelResponse{Stdout: longOut})
	st.mu.Lock()
	st.execStdout = string(longJSON)
	st.mu.Unlock()

	truncRes, err := mgr.ExecPython(ctx, sb.ID, PythonExecRequest{Code: "print('huge')"})
	if err != nil {
		t.Fatalf("超长输出 ExecPython 失败: %v", err)
	}
	if !truncRes.Truncated || !strings.Contains(truncRes.Stdout, "输出超过上限已截断") {
		t.Fatalf("期望超长输出触发头尾截断保护，实际: %+v", truncRes)
	}

	// 4. 超时返回 TimedOut=true 且填充耗时。
	st.mu.Lock()
	st.execDelay = 400 * time.Millisecond
	st.mu.Unlock()
	timeoutRes, err := mgr.ExecPython(ctx, sb.ID, PythonExecRequest{Code: "while True: pass", TimeoutMS: 80})
	st.mu.Lock()
	st.execDelay = 0
	st.mu.Unlock()
	if err != nil {
		t.Fatalf("超时场景不应返回系统错误: %v", err)
	}
	if !timeoutRes.TimedOut || timeoutRes.DurationMS < 50 {
		t.Fatalf("期望 TimedOut=true 且记录合理耗时，实际: %+v", timeoutRes)
	}

	// 5. 不存在的沙箱返回 ErrSandboxNotFound。
	if _, err := mgr.ExecPython(ctx, "sbx_nonexistent", PythonExecRequest{Code: "1"}); !errors.Is(err, ErrSandboxNotFound) {
		t.Fatalf("期望返回 ErrSandboxNotFound，实际: %v", err)
	}
}

// TestDockerManagerStreamFilesListAndDelete 验证流式上传、超限拦截、软链接逃逸防护、归档恢复写入、目录遍历与删除。
func TestDockerManagerStreamFilesListAndDelete(t *testing.T) {
	srv, _ := newMockDockerServer(t)
	repo := newMemoryRepo()
	dataDir := t.TempDir()

	curTime := time.Date(2026, 7, 2, 9, 0, 0, 0, time.UTC)
	var timeMu sync.Mutex
	nowFn := func() time.Time {
		timeMu.Lock()
		defer timeMu.Unlock()
		return curTime
	}
	advanceTime := func(d time.Duration) {
		timeMu.Lock()
		curTime = curTime.Add(d)
		timeMu.Unlock()
	}

	cfg := config.Default().Sandbox
	cfg.UseLoopDisk = false

	client := NewDockerClientWithHTTP(srv.URL, srv.Client())
	mgr, err := NewDockerManager(
		cfg,
		dataDir,
		repo,
		client,
		WithCgroupController(NewCgroupController(filepath.Join(dataDir, "no-cgroup"))),
		WithClock(nowFn),
	)
	if err != nil {
		t.Fatalf("初始化 DockerManager 失败: %v", err)
	}
	defer mgr.Close()

	ctx := context.Background()
	sb, err := mgr.Acquire(ctx, 4001, 2, "")
	if err != nil {
		t.Fatalf("创建沙箱失败: %v", err)
	}

	// 1. 正常流式写入文件（自动创建父目录、0644 权限、刷新 LastActiveAt）。
	advanceTime(3 * time.Minute)
	payload := []byte("col1,col2\n1,hello\n2,world\n")
	written, cleanPath, err := mgr.WriteStreamFile(ctx, sb.ID, "/workspace/uploads/data.csv", bytes.NewReader(payload), 1024)
	if err != nil {
		t.Fatalf("WriteStreamFile 正常写入失败: %v", err)
	}
	if written != int64(len(payload)) || cleanPath != "uploads/data.csv" {
		t.Fatalf("返回值不符: written=%d cleanPath=%q", written, cleanPath)
	}
	gotBytes, err := os.ReadFile(filepath.Join(sb.WorkspaceDir, "uploads", "data.csv"))
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("落盘内容不符: err=%v got=%q", err, string(gotBytes))
	}
	fi, _ := os.Stat(filepath.Join(sb.WorkspaceDir, "uploads", "data.csv"))
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("期望文件权限 0644，实际 %04o", fi.Mode().Perm())
	}
	afterWriteSB, _ := repo.GetSandbox(ctx, sb.ID)
	if !afterWriteSB.LastActiveAt.Equal(nowFn()) {
		t.Fatalf("期望 WriteStreamFile 刷新 LastActiveAt")
	}

	// 2. 超过 maxBytes 立即拦截且不留残余文件。
	oversize := bytes.Repeat([]byte("X"), 65)
	if _, _, err := mgr.WriteStreamFile(ctx, sb.ID, "uploads/too_big.bin", bytes.NewReader(oversize), 64); err == nil {
		t.Fatalf("超过 maxBytes 必须返回错误")
	}
	if _, statErr := os.Stat(filepath.Join(sb.WorkspaceDir, "uploads", "too_big.bin")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("超限拦截后不应保留目标文件: %v", statErr)
	}
	uploadEntries, _ := os.ReadDir(filepath.Join(sb.WorkspaceDir, "uploads"))
	for _, e := range uploadEntries {
		if strings.HasPrefix(e.Name(), streamUploadTmpPrefix) {
			t.Fatalf("超限拦截后残留了临时文件: %s", e.Name())
		}
	}

	// 3. 路径穿越、覆盖根目录与软链接逃逸全部被拦。
	if err := os.Symlink("/etc/hosts", filepath.Join(sb.WorkspaceDir, "evil_link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/tmp/nonexistent_escape_target_xyz", filepath.Join(sb.WorkspaceDir, "evil_dangling")); err != nil {
		t.Fatal(err)
	}
	for _, badPath := range []string{"", ".", "/", "/workspace", "../escape.bin", "uploads/../../pwn", "evil_link", "evil_dangling"} {
		if _, _, err := mgr.WriteStreamFile(ctx, sb.ID, badPath, strings.NewReader("bad"), 1024); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("危险写入路径 %q 期望返回 ErrPathEscape，实际: %v", badPath, err)
		}
	}
	_ = os.Remove(filepath.Join(sb.WorkspaceDir, "evil_link"))
	_ = os.Remove(filepath.Join(sb.WorkspaceDir, "evil_dangling"))

	// 4. ListFiles 正常列出文件与子目录并跳过内部 .agents 目录。
	if err := os.MkdirAll(filepath.Join(sb.WorkspaceDir, ".agents", "skills"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sb.WorkspaceDir, ".agents", "skills", "SKILL.md"), []byte("internal"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgr.WriteStreamFile(ctx, sb.ID, "readme.txt", strings.NewReader("hi"), 1024); err != nil {
		t.Fatal(err)
	}

	for _, rootArg := range []string{"", ".", "/"} {
		items, err := mgr.ListFiles(ctx, sb.ID, rootArg)
		if err != nil {
			t.Fatalf("ListFiles(%q) 失败: %v", rootArg, err)
		}
		gotPaths := make(map[string]model.ContainerFileEntry, len(items))
		for _, it := range items {
			gotPaths[it.Path] = it
			if strings.HasPrefix(it.Path, ".agents") {
				t.Fatalf("ListFiles 应跳过内部 .agents 目录，实际出现: %s", it.Path)
			}
		}
		if _, ok := gotPaths["uploads/data.csv"]; !ok {
			t.Fatalf("ListFiles(%q) 缺少 uploads/data.csv: %+v", rootArg, items)
		}
		if !gotPaths["uploads"].IsDir {
			t.Fatalf("ListFiles(%q) 中 uploads 应标记 IsDir=true", rootArg)
		}
		if _, ok := gotPaths["readme.txt"]; !ok {
			t.Fatalf("ListFiles(%q) 缺少 readme.txt: %+v", rootArg, items)
		}
	}

	subItems, err := mgr.ListFiles(ctx, sb.ID, "uploads")
	if err != nil {
		t.Fatalf("ListFiles(uploads) 失败: %v", err)
	}
	if len(subItems) != 1 || subItems[0].Path != "uploads/data.csv" || subItems[0].Size != int64(len(payload)) {
		t.Fatalf("ListFiles(uploads) 结果不符: %+v", subItems)
	}
	if _, err := mgr.ListFiles(ctx, sb.ID, "../outside"); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("越界 ListFiles 必须返回 ErrPathEscape，实际: %v", err)
	}

	// 5. Archived 沙箱调用 WriteStreamFile 自动解档恢复原有工作区再写入，绝不丢旧文件。
	archivePath, err := mgr.workspace.Archive(ctx, sb.ID, sb.WorkspaceDir, sb.LoopImagePath)
	if err != nil {
		t.Fatalf("归档测试工作区失败: %v", err)
	}
	sbArchived, _ := repo.GetSandbox(ctx, sb.ID)
	sbArchived.State = model.SandboxArchived
	sbArchived.ArchivePath = archivePath
	sbArchived.ContainerID = ""
	_ = repo.UpsertSandbox(ctx, sbArchived)
	// 模拟已归档后宿主机 fs 目录已被清理删除。
	_ = os.RemoveAll(sb.WorkspaceDir)

	if _, _, err := mgr.WriteStreamFile(ctx, sb.ID, "after_restore.txt", strings.NewReader("new data"), 1024); err != nil {
		t.Fatalf("archived 沙箱流式写入失败: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sb.WorkspaceDir, "uploads", "data.csv")); err != nil {
		t.Fatalf("archived 恢复写入后原有文件应完整保留: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sb.WorkspaceDir, "after_restore.txt")); err != nil {
		t.Fatalf("archived 恢复写入的新文件应存在: %v", err)
	}

	// 6. DeleteFile 正常删除、缺失返回 os.ErrNotExist、越界/根目录/软链接逃逸均拒绝。
	if err := os.Symlink("/etc/hosts", filepath.Join(sb.WorkspaceDir, "evil_del_link")); err != nil {
		t.Fatal(err)
	}
	for _, badDel := range []string{"", ".", "/", "/workspace", "../outside", "evil_del_link"} {
		if err := mgr.DeleteFile(ctx, sb.ID, badDel); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("危险删除路径 %q 期望返回 ErrPathEscape，实际: %v", badDel, err)
		}
	}
	_ = os.Remove(filepath.Join(sb.WorkspaceDir, "evil_del_link"))

	if err := mgr.DeleteFile(ctx, sb.ID, "no_such_file.txt"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("删除不存在文件期望返回 os.ErrNotExist，实际: %v", err)
	}
	if err := mgr.DeleteFile(ctx, sb.ID, "after_restore.txt"); err != nil {
		t.Fatalf("DeleteFile 删除单文件失败: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(sb.WorkspaceDir, "after_restore.txt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("删除后文件不应再存在: %v", statErr)
	}
	if err := mgr.DeleteFile(ctx, sb.ID, "uploads"); err != nil {
		t.Fatalf("DeleteFile 删除子目录失败: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(sb.WorkspaceDir, "uploads")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("删除后子目录不应再存在: %v", statErr)
	}
}

func lastExecID(st *mockDockerState) string {
	for i := st.nextExecSeq; i >= 1; i-- {
		id := fmt.Sprintf("exec-%04d", i)
		if _, ok := st.execs[id]; ok {
			return id
		}
	}
	return ""
}

func extractReqFromBootstrapCmd(t *testing.T, shellCmd string) pythonKernelRequest {
	t.Helper()
	const startMarker = "<<'__ASG_PYREQ__'\n"
	const endMarker = "\n__ASG_PYREQ__"
	startIdx := strings.Index(shellCmd, startMarker)
	if startIdx < 0 {
		t.Fatalf("未找到请求 heredoc 起始标记: %s", shellCmd)
	}
	rest := shellCmd[startIdx+len(startMarker):]
	endIdx := strings.Index(rest, endMarker)
	if endIdx < 0 {
		t.Fatalf("未找到请求 heredoc 结束标记: %s", shellCmd)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest[:endIdx]))
	if err != nil {
		t.Fatalf("解码请求 Base64 失败: %v", err)
	}
	var req pythonKernelRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		t.Fatalf("反序列化请求 JSON 失败: %v", err)
	}
	return req
}
