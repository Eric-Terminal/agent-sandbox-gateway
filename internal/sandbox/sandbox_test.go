package sandbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

// memoryRepo 为单元测试提供轻量级内存 store.Repository 实现，仅聚焦沙箱账本相关方法。
type memoryRepo struct {
	store.Repository
	mu        sync.RWMutex
	sandboxes map[string]model.SandboxInfo
}

func newMemoryRepo() *memoryRepo {
	return &memoryRepo{
		sandboxes: make(map[string]model.SandboxInfo),
	}
}

func (r *memoryRepo) UpsertSandbox(_ context.Context, info *model.SandboxInfo) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sandboxes[info.ID] = *info
	return nil
}

func (r *memoryRepo) GetSandbox(_ context.Context, sandboxID string) (*model.SandboxInfo, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	v, ok := r.sandboxes[sandboxID]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := v
	return &cp, nil
}

func (r *memoryRepo) ListSandboxesByUser(_ context.Context, userID int64) ([]model.SandboxInfo, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []model.SandboxInfo
	for _, v := range r.sandboxes {
		if v.UserID == userID {
			out = append(out, v)
		}
	}
	return out, nil
}

func (r *memoryRepo) ListAllSandboxes(_ context.Context) ([]model.SandboxInfo, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]model.SandboxInfo, 0, len(r.sandboxes))
	for _, v := range r.sandboxes {
		out = append(out, v)
	}
	return out, nil
}

func (r *memoryRepo) DeleteSandboxRecord(_ context.Context, sandboxID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.sandboxes, sandboxID)
	return nil
}

func (r *memoryRepo) Close() error { return nil }

// encodeMuxFrame 构造标准 Docker Multiplexed Stream 8 字节头 + 载荷。
func encodeMuxFrame(streamType byte, payload []byte) []byte {
	var buf bytes.Buffer
	var hdr [8]byte
	hdr[0] = streamType
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(payload)))
	buf.Write(hdr[:])
	buf.Write(payload)
	return buf.Bytes()
}

// mockDockerState 模拟 Docker Engine REST API 状态机，记录所有关键调用参数供断言验证。
type mockDockerState struct {
	mu               sync.Mutex
	networks         map[string]map[string]any
	containers       map[string]*mockContainer
	execs            map[string]*mockExec
	nextContainerSeq int
	nextExecSeq      int
	lastCreateBody   map[string]any
	pauseCalls       int
	unpauseCalls     int
	removeCalls      int
	simulateNoBash   bool
	execDelay        time.Duration
	execStdout       string
	execStderr       string
	execExitCode     int
}

type mockContainer struct {
	ID      string
	Name    string
	Running bool
	Paused  bool
	IP      string
}

type mockExec struct {
	ID       string
	Cmd      []string
	Env      []string
	ExitCode int
	Pid      int
}

func newMockDockerServer(t *testing.T) (*httptest.Server, *mockDockerState) {
	t.Helper()
	st := &mockDockerState{
		networks:   make(map[string]map[string]any),
		containers: make(map[string]*mockContainer),
		execs:      make(map[string]*mockExec),
		execStdout: "ok\n",
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st.mu.Lock()
		defer st.mu.Unlock()

		path := r.URL.Path
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(path, "/networks/"):
			name := strings.TrimPrefix(path, "/networks/")
			if _, ok := st.networks[name]; !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"not found"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Id": "net-" + name})

		case r.Method == http.MethodPost && path == "/networks/create":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			name, _ := body["Name"].(string)
			st.networks[name] = body
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"Id": "net-" + name})

		case r.Method == http.MethodPost && path == "/containers/create":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			st.lastCreateBody = body
			st.nextContainerSeq++
			id := fmt.Sprintf("cid-%04d", st.nextContainerSeq)
			ip := fmt.Sprintf("172.28.0.%d", 10+st.nextContainerSeq)
			st.containers[id] = &mockContainer{
				ID:      id,
				Name:    r.URL.Query().Get("name"),
				Running: false,
				IP:      ip,
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"Id": id})

		case r.Method == http.MethodPost && strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/start"):
			id := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/start")
			c, ok := st.containers[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			c.Running = true
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodGet && strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/json"):
			id := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/json")
			c, ok := st.containers[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Id":   c.ID,
				"Name": "/" + c.Name,
				"State": map[string]any{
					"Running": c.Running,
					"Paused":  c.Paused,
					"Pid":     1000,
				},
				"NetworkSettings": map[string]any{
					"IPAddress": c.IP,
					"Networks": map[string]any{
						"sandbox_net": map[string]any{"IPAddress": c.IP},
					},
				},
			})

		case r.Method == http.MethodPost && strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/pause"):
			id := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/pause")
			if c, ok := st.containers[id]; ok {
				c.Paused = true
				st.pauseCalls++
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(http.StatusNotFound)

		case r.Method == http.MethodPost && strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/unpause"):
			id := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/unpause")
			if c, ok := st.containers[id]; ok {
				c.Paused = false
				st.unpauseCalls++
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(http.StatusNotFound)

		case r.Method == http.MethodDelete && strings.HasPrefix(path, "/containers/"):
			id := strings.TrimPrefix(path, "/containers/")
			delete(st.containers, id)
			st.removeCalls++
			w.WriteHeader(http.StatusNoContent)

		case r.Method == http.MethodPost && strings.HasPrefix(path, "/containers/") && strings.HasSuffix(path, "/exec"):
			var body struct {
				Cmd []string `json:"Cmd"`
				Env []string `json:"Env"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			st.nextExecSeq++
			eid := fmt.Sprintf("exec-%04d", st.nextExecSeq)
			exitCode := st.execExitCode
			if st.simulateNoBash && len(body.Cmd) > 0 && body.Cmd[0] == "/bin/bash" {
				exitCode = 127
			}
			st.execs[eid] = &mockExec{
				ID:       eid,
				Cmd:      body.Cmd,
				Env:      body.Env,
				ExitCode: exitCode,
				Pid:      2345,
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"Id": eid})

		case r.Method == http.MethodPost && strings.HasPrefix(path, "/exec/") && strings.HasSuffix(path, "/start"):
			eid := strings.TrimSuffix(strings.TrimPrefix(path, "/exec/"), "/start")
			ex, ok := st.execs[eid]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			delay := st.execDelay
			outStr := st.execStdout
			errStr := st.execStderr
			noBash := st.simulateNoBash && len(ex.Cmd) > 0 && ex.Cmd[0] == "/bin/bash"
			st.mu.Unlock()

			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-r.Context().Done():
					st.mu.Lock()
					return
				}
			}

			w.WriteHeader(http.StatusOK)
			if noBash {
				_, _ = w.Write(encodeMuxFrame(2, []byte("OCI runtime exec failed: /bin/bash: no such file or directory")))
			} else {
				if outStr != "" {
					_, _ = w.Write(encodeMuxFrame(1, []byte(outStr)))
				}
				if errStr != "" {
					_, _ = w.Write(encodeMuxFrame(2, []byte(errStr)))
				}
			}
			st.mu.Lock()

		case r.Method == http.MethodGet && strings.HasPrefix(path, "/exec/") && strings.HasSuffix(path, "/json"):
			eid := strings.TrimSuffix(strings.TrimPrefix(path, "/exec/"), "/json")
			ex, ok := st.execs[eid]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ExitCode": ex.ExitCode,
				"Pid":      ex.Pid,
			})

		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, st
}

func TestDecodeDockerMuxStream(t *testing.T) {
	t.Run("多帧交错分离 stdout 与 stderr", func(t *testing.T) {
		var raw bytes.Buffer
		raw.Write(encodeMuxFrame(1, []byte("hello ")))
		raw.Write(encodeMuxFrame(2, []byte("warn1\n")))
		raw.Write(encodeMuxFrame(1, []byte(""))) // 0 长度帧
		raw.Write(encodeMuxFrame(1, []byte("world\n")))
		raw.Write(encodeMuxFrame(2, []byte("warn2")))

		stdout, stderr, truncated, err := DecodeDockerMuxStream(&raw, 4096)
		if err != nil {
			t.Fatalf("解码失败: %v", err)
		}
		if truncated {
			t.Fatalf("未超上限不应标记截断")
		}
		if stdout != "hello world\n" {
			t.Fatalf("stdout 不匹配: %q", stdout)
		}
		if stderr != "warn1\nwarn2" {
			t.Fatalf("stderr 不匹配: %q", stderr)
		}
	})

	t.Run("超限输出保留头尾约 45% 并插入截断提示", func(t *testing.T) {
		headPart := strings.Repeat("H", 500)
		midPart := strings.Repeat("M", 4000)
		tailPart := strings.Repeat("T", 500)
		full := headPart + midPart + tailPart

		raw := encodeMuxFrame(1, []byte(full))
		stdout, _, truncated, err := DecodeDockerMuxStream(bytes.NewReader(raw), 1000)
		if err != nil {
			t.Fatalf("解码失败: %v", err)
		}
		if !truncated {
			t.Fatalf("期望标记 truncated=true")
		}
		if !strings.HasPrefix(stdout, strings.Repeat("H", 450)) {
			t.Fatalf("头部保留长度不足 45%%: %q", stdout[:50])
		}
		if !strings.HasSuffix(stdout, strings.Repeat("T", 450)) {
			t.Fatalf("尾部保留长度不足 45%%: %q", stdout[len(stdout)-50:])
		}
		if !strings.Contains(stdout, "[... 输出超过上限已截断 4100 字节 ...]") {
			t.Fatalf("缺少精确截断字节提示，实际内容: %q", stdout)
		}
	})
}

func TestResolveSafeHostPathSecurity(t *testing.T) {
	wsDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	insideFile := filepath.Join(wsDir, "sub", "hello.txt")
	if err := os.WriteFile(insideFile, []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 工作区内合法相对软链接应当放行
	if err := os.Symlink("sub/hello.txt", filepath.Join(wsDir, "good_link.txt")); err != nil {
		t.Fatal(err)
	}
	// 指向宿主机敏感文件的软链接必须被拦截
	if err := os.Symlink("/etc/hosts", filepath.Join(wsDir, "evil_hosts")); err != nil {
		t.Fatal(err)
	}
	// 指向宿主机外部目录的软链接必须被拦截
	if err := os.Symlink("/etc", filepath.Join(wsDir, "evil_etc_dir")); err != nil {
		t.Fatal(err)
	}
	// 指向外部不存在文件的悬空软链接必须被拦截（防 WriteFile 越界建文件）
	if err := os.Symlink("/tmp/should_never_escape_99999", filepath.Join(wsDir, "evil_dangling")); err != nil {
		t.Fatal(err)
	}

	allowed := []string{
		"sub/hello.txt",
		"/workspace/sub/hello.txt",
		"good_link.txt",
		"new_dir/deep/file.txt",
	}
	for _, p := range allowed {
		if _, err := ResolveSafeHostPath(wsDir, p); err != nil {
			t.Fatalf("合法路径 %q 不应被拦截: %v", p, err)
		}
	}

	blocked := []string{
		"../outside.txt",
		"sub/../../etc/passwd",
		"/etc/passwd",
		"/workspace/../etc/passwd",
		"evil_hosts",
		"evil_etc_dir/hosts",
		"evil_etc_dir/new_pwn_file",
		"evil_dangling",
		"bad\x00name.txt",
	}
	for _, p := range blocked {
		_, err := ResolveSafeHostPath(wsDir, p)
		if !errors.Is(err, ErrPathEscape) {
			t.Fatalf("危险路径 %q 必须返回 ErrPathEscape，实际返回: %v", p, err)
		}
	}
}

func TestApplyPatchV4AAndUnifiedDiff(t *testing.T) {
	wsDir := t.TempDir()
	origFile := filepath.Join(wsDir, "app.go")
	delFile := filepath.Join(wsDir, "obsolete.txt")
	if err := os.WriteFile(origFile, []byte("package main\n\nfunc greet() string {\n\treturn \"old\"\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(delFile, []byte("bye\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	v4aPatch := `*** Begin Patch
*** Add File: docs/readme.md
+# 沙箱测试
+第一行
*** Update File: app.go
*** Move to: src/app.go
@@ func greet()
 func greet() string {
-	return "old"
+	return "new"
 }
*** Delete File: obsolete.txt
*** End Patch`

	summary, err := ApplyPatchToDir(wsDir, v4aPatch)
	if err != nil {
		t.Fatalf("应用 V4A 补丁失败: %v", err)
	}
	if !strings.Contains(summary, "新增 1") || !strings.Contains(summary, "修改 1") || !strings.Contains(summary, "删除 1") {
		t.Fatalf("补丁摘要异常: %s", summary)
	}

	gotMoved, err := os.ReadFile(filepath.Join(wsDir, "src", "app.go"))
	if err != nil {
		t.Fatalf("读取移动后的文件失败: %v", err)
	}
	if !strings.Contains(string(gotMoved), `return "new"`) {
		t.Fatalf("更新内容不符: %s", string(gotMoved))
	}
	if _, err := os.Stat(origFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("源文件移动后应已删除")
	}
	if _, err := os.Stat(delFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("obsolete.txt 应已删除")
	}

	// 测试 Unified Diff：修改 src/app.go 并新增一个文件
	unified := `--- a/src/app.go
+++ b/src/app.go
@@ -1,5 +1,6 @@
 package main
 
 func greet() string {
-	return "new"
+	// 已通过 Unified Diff 更新
+	return "unified"
 }
--- /dev/null
+++ b/notes.txt
@@ -0,0 +1,2 @@
+line one
+line two
`
	if _, err := ApplyPatchToDir(wsDir, unified); err != nil {
		t.Fatalf("应用 Unified Diff 失败: %v", err)
	}
	gotApp, _ := os.ReadFile(filepath.Join(wsDir, "src", "app.go"))
	if !strings.Contains(string(gotApp), `return "unified"`) {
		t.Fatalf("Unified Diff 未生效: %s", string(gotApp))
	}
	gotNotes, _ := os.ReadFile(filepath.Join(wsDir, "notes.txt"))
	if string(gotNotes) != "line one\nline two\n" {
		t.Fatalf("Unified Diff 新增文件内容不符: %q", string(gotNotes))
	}

	// 测试恶意路径穿越补丁：必须拒绝且原子回滚（合法前半段也不能落盘）
	malicious := `*** Begin Patch
*** Add File: should_not_exist.txt
+rolled back
*** Add File: ../escape.txt
+pwned
*** End Patch`
	if _, err := ApplyPatchToDir(wsDir, malicious); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("越界补丁必须返回 ErrPathEscape，实际: %v", err)
	}
	if _, err := os.Stat(filepath.Join(wsDir, "should_not_exist.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("失败补丁未保持原子性，前置文件被写入")
	}
}

func TestCgroupControllerFreezeThaw(t *testing.T) {
	cgRoot := t.TempDir()
	cid := "cid-cgroup-001"
	cgDir := filepath.Join(cgRoot, "system.slice", "docker-"+cid+".scope")
	if err := os.MkdirAll(cgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgDir, "cgroup.freeze"), []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgDir, "memory.current"), []byte("209715200"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cgDir, "memory.reclaim"), []byte("0"), 0o644); err != nil {
		t.Fatal(err)
	}

	ctrl := NewCgroupController(cgRoot)
	if err := ctrl.Freeze(context.Background(), cid, nil); err != nil {
		t.Fatalf("cgroups v2 冻结失败: %v", err)
	}
	freezeVal, _ := os.ReadFile(filepath.Join(cgDir, "cgroup.freeze"))
	if string(freezeVal) != "1" {
		t.Fatalf("期望 cgroup.freeze=1，实际 %q", string(freezeVal))
	}
	reclaimVal, _ := os.ReadFile(filepath.Join(cgDir, "memory.reclaim"))
	if string(reclaimVal) != "104857600" {
		t.Fatalf("期望 memory.reclaim=104857600，实际 %q", string(reclaimVal))
	}

	if err := ctrl.Thaw(context.Background(), cid, nil); err != nil {
		t.Fatalf("cgroups v2 唤醒失败: %v", err)
	}
	freezeVal, _ = os.ReadFile(filepath.Join(cgDir, "cgroup.freeze"))
	if string(freezeVal) != "0" {
		t.Fatalf("期望 cgroup.freeze=0，实际 %q", string(freezeVal))
	}
}

func TestDockerManagerLifecycleAndOperations(t *testing.T) {
	srv, st := newMockDockerServer(t)
	repo := newMemoryRepo()
	dataDir := t.TempDir()

	curTime := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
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
	cfg.FreezeIdleMinutes = 5
	cfg.StopIdleMinutes = 30
	cfg.ArchiveIdleHours = 168

	client := NewDockerClientWithHTTP(srv.URL, srv.Client())
	// 指向不存在的 cgroup 目录，验证回退到 Docker Pause/Unpause API
	mgr, err := NewDockerManager(
		cfg,
		dataDir,
		repo,
		client,
		WithCgroupController(NewCgroupController(filepath.Join(dataDir, "no-cgroup"))),
		WithClock(nowFn),
		WithMaxOutputBytes(1024),
	)
	if err != nil {
		t.Fatalf("初始化 DockerManager 失败: %v", err)
	}
	defer mgr.Close()

	ctx := context.Background()

	// 1. Acquire 新建沙箱并验证隔离网桥与容器安全参数
	sb1, err := mgr.Acquire(ctx, 1001, 2, "")
	if err != nil {
		t.Fatalf("创建首个沙箱失败: %v", err)
	}
	if sb1.State != model.SandboxHot || sb1.ContainerIP == "" {
		t.Fatalf("首个沙箱状态异常: %+v", sb1)
	}

	// 验证隔离网桥配置（Internal=true, enable_icc=false）
	st.mu.Lock()
	netCfg := st.networks[cfg.NetworkName]
	createBody := st.lastCreateBody
	st.mu.Unlock()
	if netCfg == nil || netCfg["Internal"] != true {
		t.Fatalf("隔离网桥必须设置 Internal=true: %+v", netCfg)
	}
	optsMap, _ := netCfg["Options"].(map[string]any)
	if optsMap["com.docker.network.bridge.enable_icc"] != "false" {
		t.Fatalf("隔离网桥必须关闭 ICC: %+v", optsMap)
	}

	// 验证容器安全隔离参数与环境变量纯净度
	hc, _ := createBody["HostConfig"].(map[string]any)
	if hc["ReadonlyRootfs"] != true || hc["Runtime"] != "runsc" {
		t.Fatalf("容器只读根文件系统或 Runtime 配置不符: %+v", hc)
	}
	if hc["Memory"] != hc["MemorySwap"] {
		t.Fatalf("Memory 与 MemorySwap 必须一致以禁用 swap: %+v", hc)
	}
	envList, _ := createBody["Env"].([]any)
	hasProxy := false
	for _, rawEnv := range envList {
		s, _ := rawEnv.(string)
		if strings.HasPrefix(s, "HTTP_PROXY=") {
			hasProxy = true
		}
		if strings.Contains(strings.ToUpper(s), "API_KEY") {
			t.Fatalf("禁止向容器注入任何 API_KEY 环境变量: %s", s)
		}
	}
	if !hasProxy {
		t.Fatalf("应注入配置的 HTTP_PROXY 环境变量")
	}

	// 验证 IP 反查映射
	gotID, gotUID, ok := mgr.FindSandboxByIP(sb1.ContainerIP)
	if !ok || gotID != sb1.ID || gotUID != 1001 {
		t.Fatalf("FindSandboxByIP 结果异常: id=%s uid=%d ok=%v", gotID, gotUID, ok)
	}

	// 2. 跨轮复用 preferredID
	advanceTime(1 * time.Minute)
	sb1Again, err := mgr.Acquire(ctx, 1001, 2, sb1.ID)
	if err != nil || sb1Again.ID != sb1.ID || sb1Again.ContainerID != sb1.ContainerID {
		t.Fatalf("跨轮复用沙箱失败: err=%v got=%+v", err, sb1Again)
	}

	// 3. 文件读写、软链接导出拦截与补丁应用
	if err := mgr.WriteFile(ctx, sb1.ID, "src/data.txt", "alpha\nbeta\ngamma\ndelta\n"); err != nil {
		t.Fatalf("WriteFile 失败: %v", err)
	}
	readOut, err := mgr.ReadFile(ctx, sb1.ID, "src/data.txt", 2, 3)
	if err != nil {
		t.Fatalf("ReadFile 失败: %v", err)
	}
	if readOut != "2: beta\n3: gamma" {
		t.Fatalf("ReadFile 行号分页不符: %q", readOut)
	}

	// 验证 ResolveSafeArtifactPath 正常与符号链接逃逸拦截
	artPath, artSize, err := mgr.ResolveSafeArtifactPath(ctx, sb1.ID, "src/data.txt")
	if err != nil || artSize == 0 || artPath == "" {
		t.Fatalf("ResolveSafeArtifactPath 合法文件失败: path=%s size=%d err=%v", artPath, artSize, err)
	}
	if err := os.Symlink("/etc/hosts", filepath.Join(sb1.WorkspaceDir, "leak")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgr.ResolveSafeArtifactPath(ctx, sb1.ID, "leak"); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("软链接导出逃逸必须返回 ErrPathEscape，实际: %v", err)
	}
	_ = os.Remove(filepath.Join(sb1.WorkspaceDir, "leak"))

	// 4. Exec 正常、无 bash 回退与超时测试
	execRes, err := mgr.Exec(ctx, sb1.ID, ExecRequest{Command: "echo ok"})
	if err != nil || execRes.ExitCode != 0 || execRes.Stdout != "ok\n" {
		t.Fatalf("Exec 正常执行异常: res=%+v err=%v", execRes, err)
	}

	st.mu.Lock()
	st.simulateNoBash = true
	st.mu.Unlock()
	execFallback, err := mgr.Exec(ctx, sb1.ID, ExecRequest{Command: "echo sh"})
	if err != nil || execFallback.ExitCode != 0 || execFallback.Stdout != "ok\n" {
		t.Fatalf("无 bash 自动降级 /bin/sh 失败: res=%+v err=%v", execFallback, err)
	}
	st.mu.Lock()
	st.simulateNoBash = false
	st.execDelay = 400 * time.Millisecond
	st.mu.Unlock()

	execTimeout, err := mgr.Exec(ctx, sb1.ID, ExecRequest{Command: "sleep 10", TimeoutMS: 80})
	if err != nil || !execTimeout.TimedOut || execTimeout.ExitCode != 124 {
		t.Fatalf("Exec 超时控制异常: res=%+v err=%v", execTimeout, err)
	}
	st.mu.Lock()
	st.execDelay = 0
	st.mu.Unlock()

	// 5. 配额满自动冻结最久未活跃沙箱腾出槽位
	advanceTime(1 * time.Minute)
	sb2, err := mgr.Acquire(ctx, 1001, 2, "")
	if err != nil {
		t.Fatalf("创建第 2 个沙箱失败: %v", err)
	}
	advanceTime(1 * time.Minute)
	sb3, err := mgr.Acquire(ctx, 1001, 2, "")
	if err != nil {
		t.Fatalf("满配额自动冻结腾位创建第 3 个沙箱失败: %v", err)
	}
	sb1AfterEvict, _ := repo.GetSandbox(ctx, sb1.ID)
	if sb1AfterEvict.State != model.SandboxFrozen {
		t.Fatalf("最久未活跃的 sb1 应被自动冻结，实际状态: %s", sb1AfterEvict.State)
	}
	if _, err := mgr.Acquire(ctx, 1001, 0, ""); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("maxConcurrent=0 必须返回 ErrQuotaExceeded，实际: %v", err)
	}

	// 唤醒被冻结的 sb1（应自动冻结 sb2 腾位并调用 Unpause）
	sb1Woken, err := mgr.Acquire(ctx, 1001, 2, sb1.ID)
	if err != nil || sb1Woken.State != model.SandboxHot {
		t.Fatalf("唤醒冻结沙箱 sb1 失败: err=%v info=%+v", err, sb1Woken)
	}
	st.mu.Lock()
	unpauses := st.unpauseCalls
	st.mu.Unlock()
	if unpauses == 0 {
		t.Fatalf("期望通过 Docker Unpause 唤醒冻结容器")
	}

	// 6. Reset 保留工作区 vs 彻底抹除
	if err := mgr.Reset(ctx, 1001, sb3.ID, false); err != nil {
		t.Fatalf("Reset(keep) 失败: %v", err)
	}
	if err := mgr.WriteFile(ctx, sb2.ID, "temp.txt", "gone"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Reset(ctx, 1001, sb2.ID, true); err != nil {
		t.Fatalf("Reset(wipe) 失败: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sb2.WorkspaceDir, "temp.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Reset(wipe=true) 后旧文件应被彻底清除")
	}

	// 7. 三级冷却状态流转：Hot -> Frozen -> Stopped -> Archived -> Acquire 无损恢复
	advanceTime(6 * time.Minute)
	mgr.RunLifecycleSweep(ctx)
	got1, _ := repo.GetSandbox(ctx, sb1.ID)
	if got1.State != model.SandboxFrozen {
		t.Fatalf("空闲 6 分钟后 sb1 应转为 frozen，实际: %s", got1.State)
	}

	advanceTime(30 * time.Minute)
	mgr.RunLifecycleSweep(ctx)
	got1, _ = repo.GetSandbox(ctx, sb1.ID)
	if got1.State != model.SandboxStopped || got1.ContainerID != "" {
		t.Fatalf("空闲 36 分钟后 sb1 应转为 stopped 并清除容器 ID，实际: %+v", got1)
	}
	if _, _, found := mgr.FindSandboxByIP(sb1.ContainerIP); found {
		t.Fatalf("停止态沙箱的旧 IP 应已从索引移除")
	}

	advanceTime(170 * time.Hour)
	mgr.RunLifecycleSweep(ctx)
	got1, _ = repo.GetSandbox(ctx, sb1.ID)
	if got1.State != model.SandboxArchived || got1.ArchivePath == "" {
		t.Fatalf("空闲超 168 小时后 sb1 应转为 archived 并生成归档包，实际: %+v", got1)
	}
	if _, err := os.Stat(got1.ArchivePath); err != nil {
		t.Fatalf("归档包文件应存在: %v", err)
	}
	if _, err := os.Stat(filepath.Join(got1.WorkspaceDir, "src", "data.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("归档完成后原工作区内容应已清理以释放磁盘")
	}

	// 从 Archived 状态再次 Acquire：自动无损解档恢复原文件并启动新容器
	restored, err := mgr.Acquire(ctx, 1001, 2, sb1.ID)
	if err != nil {
		t.Fatalf("从 archived 恢复沙箱失败: %v", err)
	}
	if restored.State != model.SandboxHot || restored.ArchivePath != "" || restored.ContainerID == "" {
		t.Fatalf("恢复后的沙箱状态异常: %+v", restored)
	}
	restoredContent, err := mgr.ReadFile(ctx, sb1.ID, "src/data.txt", 1, 4)
	if err != nil {
		t.Fatalf("读取归档恢复后的文件失败: %v", err)
	}
	if restoredContent != "1: alpha\n2: beta\n3: gamma\n4: delta" {
		t.Fatalf("归档恢复后文件内容不一致: %q", restoredContent)
	}
}
