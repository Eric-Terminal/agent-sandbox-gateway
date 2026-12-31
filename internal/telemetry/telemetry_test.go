package telemetry

import (
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestCollectorRingBufferAndSanitization(t *testing.T) {
	col := NewCollector(3)

	// 验证 URL 路径、查询串与内嵌凭据全部被剥离，不泄露隐私参数
	cases := map[string]string{
		"https://user:secret@api.github.com:443/repos/priv?token=abc": "api.github.com:443",
		"http://pypi.org/simple/requests/?key=123#frag":               "pypi.org",
		"registry.npmjs.org:443":                                      "registry.npmjs.org:443",
		"169.254.169.254:80/latest/meta-data":                         "169.254.169.254:80",
		"   ":                                                         "-",
	}
	for raw, want := range cases {
		if got := SanitizeTargetHost(raw); got != want {
			t.Fatalf("SanitizeTargetHost(%q) = %q, 期望 %q", raw, got, want)
		}
	}

	col.RecordEgress(EgressEvent{UserID: 1, SandboxID: "sbx_1", Method: "CONNECT", TargetHost: "a.example.com:443", Decision: "allowed", Reason: "tls_connect_established"})
	col.RecordEgress(EgressEvent{UserID: 1, SandboxID: "sbx_1", Method: "GET", TargetHost: "http://b.example.com/secret?token=1", Decision: "allowed", Reason: "http_200"})
	col.RecordEgress(EgressEvent{UserID: 2, SandboxID: "sbx_2", Method: "CONNECT", TargetHost: "169.254.169.254:443", Decision: "blocked", Reason: "blocked_cidr"})
	col.RecordEgress(EgressEvent{UserID: 2, SandboxID: "sbx_2", Method: "CONNECT", TargetHost: "c.example.com:22", Decision: "blocked", Reason: "port_not_allowed"})

	recent := col.RecentEgress(10)
	if len(recent) != 3 {
		t.Fatalf("环形容量为 3，期望保留最新 3 条，实际 %d", len(recent))
	}
	if recent[0].TargetHost != "c.example.com:22" || recent[1].TargetHost != "169.254.169.254:443" || recent[2].TargetHost != "b.example.com" {
		t.Fatalf("环形顺序或脱敏结果不符合预期: %+v", recent)
	}

	snap := col.SnapshotCounters()
	if snap.TotalEgressAllowed != 2 || snap.TotalEgressBlocked != 2 {
		t.Fatalf("出站计数器异常: %+v", snap)
	}
}

func TestTrackCallConcurrencyAndInFlight(t *testing.T) {
	col := NewCollector(10)

	done1 := col.TrackCall()
	if got := col.SnapshotCounters().ActiveInFlight; got != 1 {
		t.Fatalf("期望 ActiveInFlight=1，实际 %d", got)
	}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			finish := col.TrackCall()
			status := "ok"
			if idx%5 == 0 {
				status = "error"
			}
			finish(APICallEvent{
				UserID:    int64(idx%3 + 1),
				Protocol:  "chat_completions",
				Model:     "gpt-test",
				SandboxID: "sbx_test",
				ToolSteps: 2,
				LastTool:  "sandbox_bash",
				Status:    status,
			})
		}(i)
	}
	wg.Wait()

	// 重复调用 done1 必须保持幂等
	done1(APICallEvent{UserID: 1, Protocol: "responses", Model: "gpt-test", ToolSteps: 1, Status: "ok"})
	done1(APICallEvent{UserID: 1, Protocol: "responses", Model: "gpt-test", ToolSteps: 99, Status: "error"})

	snap := col.SnapshotCounters()
	if snap.ActiveInFlight != 0 {
		t.Fatalf("全部调用结束后 ActiveInFlight 应归零，实际 %d", snap.ActiveInFlight)
	}
	if snap.TotalAPICalls != 21 || snap.TotalToolSteps != 41 || snap.TotalAPIErrors != 4 {
		t.Fatalf("调用汇总计数不符合预期: %+v", snap)
	}
	if calls := col.RecentAPICalls(5); len(calls) != 5 {
		t.Fatalf("期望限制返回 5 条，实际 %d", len(calls))
	}
}

func TestHostStatsTunnelProbeAndWorkspaceMeasure(t *testing.T) {
	tmp := t.TempDir()
	st := CollectHostStats(tmp)
	if st.CPUCores <= 0 || st.DiskTotalBytes == 0 {
		t.Fatalf("宿主机统计异常: %+v", st)
	}

	// 直连模式探测
	if res := ProbeTunnelProxy("", 200*time.Millisecond); res.Mode != "direct" || !res.Reachable {
		t.Fatalf("空代理应返回 direct reachable，实际 %+v", res)
	}

	// 启动本地临时监听模拟在线 SSH 隧道，并验证 URL 内的账密被剥离
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("创建测试监听失败: %v", err)
	}
	addr := ln.Addr().String()
	probeOK := ProbeTunnelProxy("http://user:topsecret@"+addr, 500*time.Millisecond)
	if probeOK.Mode != "tunnel" || !probeOK.Reachable || probeOK.Endpoint != "http://"+addr {
		_ = ln.Close()
		t.Fatalf("在线隧道探测或凭据脱敏异常: %+v", probeOK)
	}
	_ = ln.Close()

	probeDown := ProbeTunnelProxy("http://"+addr, 200*time.Millisecond)
	if probeDown.Reachable {
		t.Fatalf("关闭端口后隧道探测应为不可达: %+v", probeDown)
	}

	// 工作区磁盘计量
	wsDir := filepath.Join(tmp, "workspaces", "sbx_demo", "fs")
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		t.Fatalf("创建测试工作区失败: %v", err)
	}
	payload := make([]byte, 8192)
	if err := os.WriteFile(filepath.Join(wsDir, "data.bin"), payload, 0o644); err != nil {
		t.Fatalf("写入测试文件失败: %v", err)
	}
	if used := MeasureSandboxDiskBytes(tmp, "sbx_demo"); used <= 0 {
		t.Fatalf("期望统计出正数磁盘占用，实际 %d", used)
	}
	if usedEscape := MeasureSandboxDiskBytes(tmp, "../sbx_demo"); usedEscape != 0 {
		t.Fatalf("非法沙箱 ID 应拒绝并返回 0，实际 %d", usedEscape)
	}
}
