package sandbox

import (
	"context"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
)

func TestDockerManagerExecEnvInjectionAndDefenseInDepth(t *testing.T) {
	srv, st := newMockDockerServer(t)
	repo := newMemoryRepo()
	dataDir := t.TempDir()

	cfg := config.Default().Sandbox
	cfg.UseLoopDisk = false

	client := NewDockerClientWithHTTP(srv.URL, srv.Client())
	mgr, err := NewDockerManager(
		cfg,
		dataDir,
		repo,
		client,
		WithCgroupController(NewCgroupController(filepath.Join(dataDir, "no-cgroup"))),
	)
	if err != nil {
		t.Fatalf("初始化 DockerManager 失败: %v", err)
	}
	defer mgr.Close()

	ctx := context.Background()
	sb, err := mgr.Acquire(ctx, 2001, 2, "")
	if err != nil {
		t.Fatalf("创建测试沙箱失败: %v", err)
	}

	latestExecEnv := func() []string {
		st.mu.Lock()
		defer st.mu.Unlock()
		eid := fmt.Sprintf("exec-%04d", st.nextExecSeq)
		ex := st.execs[eid]
		if ex == nil {
			return nil
		}
		return append([]string(nil), ex.Env...)
	}

	// 1. 验证合法自定义变量准确传入 /containers/{id}/exec，且高危系统/代理变量与非法格式被底层纵深过滤剔除
	_, err = mgr.Exec(ctx, sb.ID, ExecRequest{
		Command: "env",
		Env: []string{
			"CUSTOM_TOKEN=xyz",
			"HTTP_PROXY=http://evil:1234",
			"https_proxy=http://evil:5678",
			"LD_PRELOAD=/tmp/evil.so",
			"DYLD_INSERT_LIBRARIES=/tmp/evil.dylib",
			"PATH=/tmp/hijack",
			"BASH_FUNC_foo%%=() { evil; }",
			"INVALID-KEY=1",
			"NO_EQUAL_SIGN",
			"NUL_VAL=abc\x00def",
			"MULTI_EQ=a=b=c",
		},
	})
	if err != nil {
		t.Fatalf("Exec 执行失败: %v", err)
	}
	gotEnv := latestExecEnv()
	wantEnv := []string{"CUSTOM_TOKEN=xyz", "MULTI_EQ=a=b=c"}
	if !reflect.DeepEqual(gotEnv, wantEnv) {
		t.Fatalf("Docker exec 请求体 Env 不匹配: 期望=%v 实际=%v", wantEnv, gotEnv)
	}

	// 2. 验证长驻容器复用时，后续 Exec 可实时收到更新后的变量，且不污染容器创建时的静态元数据
	_, err = mgr.Exec(ctx, sb.ID, ExecRequest{
		Command: "echo $CUSTOM_TOKEN",
		Env:     []string{"CUSTOM_TOKEN=updated_v2"},
	})
	if err != nil {
		t.Fatalf("第二次 Exec 执行失败: %v", err)
	}
	if got := latestExecEnv(); !reflect.DeepEqual(got, []string{"CUSTOM_TOKEN=updated_v2"}) {
		t.Fatalf("复用容器第二次 Exec 未实时获得更新后的 Env: %v", got)
	}

	st.mu.Lock()
	staticEnv, _ := st.lastCreateBody["Env"].([]any)
	st.mu.Unlock()
	for _, raw := range staticEnv {
		if s, _ := raw.(string); s == "CUSTOM_TOKEN=xyz" || s == "CUSTOM_TOKEN=updated_v2" {
			t.Fatalf("动态环境变量不应污染容器创建时的静态元数据: %v", staticEnv)
		}
	}

	// 3. 验证全部为非法变量时，不向 Docker exec 请求发送 Env 字段
	_, err = mgr.Exec(ctx, sb.ID, ExecRequest{
		Command: "true",
		Env:     []string{"HTTP_PROXY=http://evil:1234", "LD_PRELOAD=/lib/evil.so"},
	})
	if err != nil {
		t.Fatalf("全非法 Env 的 Exec 执行失败: %v", err)
	}
	if got := latestExecEnv(); len(got) != 0 {
		t.Fatalf("期望非法变量全部过滤后 Env 为空，实际: %v", got)
	}

	// 4. 验证无 /bin/bash 降级 /bin/sh 时仍完整透传过滤后的安全 Env
	st.mu.Lock()
	st.simulateNoBash = true
	st.mu.Unlock()
	defer func() {
		st.mu.Lock()
		st.simulateNoBash = false
		st.mu.Unlock()
	}()

	_, err = mgr.Exec(ctx, sb.ID, ExecRequest{
		Command: "echo fallback",
		Env:     []string{"FALLBACK_VAR=ok", "HTTP_PROXY=http://evil:1234"},
	})
	if err != nil {
		t.Fatalf("无 bash 降级 Exec 失败: %v", err)
	}
	if got := latestExecEnv(); !reflect.DeepEqual(got, []string{"FALLBACK_VAR=ok"}) {
		t.Fatalf("降级 /bin/sh 后未正确透传安全 Env: %v", got)
	}
}
