package netguard

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/telemetry"
)

func TestEgressProxyTelemetryAuditSanitization(t *testing.T) {
	cfg := config.Default().Network
	router, err := NewSafeRouter(cfg)
	if err != nil {
		t.Fatalf("初始化 SafeRouter 失败: %v", err)
	}

	proxy := NewEgressProxy(cfg, router, func(ip string) (string, int64, bool) {
		if ip == "172.28.0.9" {
			return "sbx_egr_1", 42, true
		}
		return "", 0, false
	})
	col := telemetry.NewCollector(32)
	proxy.SetTelemetry(col)

	// 1. 触发非 443 端口 CONNECT 拦截
	req1 := httptest.NewRequest(http.MethodConnect, "https://example.com:22", nil)
	req1.Host = "example.com:22"
	req1.RemoteAddr = "172.28.0.9:51234"
	rr1 := httptest.NewRecorder()
	proxy.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusForbidden {
		t.Fatalf("非 443 CONNECT 期望 403，实际 %d", rr1.Code)
	}

	// 2. 触发非法 scheme HTTP 代理拦截（含敏感路径与查询参数），验证遥测侧完整脱敏
	req2 := httptest.NewRequest(http.MethodGet, "ftp://user:pass@secret.example.com/private/file?token=abc", nil)
	req2.Host = "secret.example.com"
	req2.RemoteAddr = "172.28.0.9:51235"
	rr2 := httptest.NewRecorder()
	proxy.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusForbidden {
		t.Fatalf("非法协议请求期望 403，实际 %d", rr2.Code)
	}

	events := col.RecentEgress(10)
	if len(events) != 2 {
		t.Fatalf("期望采集到 2 条出站拦截事件，实际 %d", len(events))
	}
	if events[0].TargetHost != "secret.example.com" || events[0].Decision != "blocked" || events[0].SandboxID != "sbx_egr_1" || events[0].UserID != 42 {
		t.Fatalf("第 2 条出站事件脱敏或关联信息不符: %+v", events[0])
	}
	if events[1].TargetHost != "example.com:22" || events[1].Reason != "port_not_allowed" {
		t.Fatalf("第 1 条出站事件字段不符: %+v", events[1])
	}
	snap := col.SnapshotCounters()
	if snap.TotalEgressBlocked != 2 || snap.TotalEgressAllowed != 0 {
		t.Fatalf("出站拦截计数异常: %+v", snap)
	}
}
