package web

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/telemetry"
)

func newOverviewTestEnv(t *testing.T) (*testEnv, *http.Cookie, *http.Cookie, int64, int64) {
	t.Helper()
	env := newTestEnv(t)
	env.srv.cfg.DataDir = t.TempDir()
	env.sbx.repo = env.repo

	// 1. 首个注册账号成为管理员
	regAdmin := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username": "root_admin",
		"password": "AdminPassword123!",
	}, nil, true)
	if regAdmin.Code != http.StatusCreated {
		t.Fatalf("注册管理员失败: %d %s", regAdmin.Code, regAdmin.Body.String())
	}
	adminCookie := findSessionCookie(t, regAdmin)
	adminUser, err := env.repo.GetUserByUsername(context.Background(), "root_admin")
	if err != nil {
		t.Fatalf("读取管理员用户失败: %v", err)
	}

	// 2. 管理员签发激活码并注册普通成员 alice
	invRR := env.doJSON(t, http.MethodPost, "/api/admin/invites", map[string]any{
		"note":     "overview-test",
		"max_uses": 5,
	}, adminCookie, true)
	if invRR.Code != http.StatusCreated {
		t.Fatalf("创建激活码失败: %d %s", invRR.Code, invRR.Body.String())
	}
	var invResp struct {
		Invite model.InviteCode `json:"invite"`
	}
	if err := json.Unmarshal(invRR.Body.Bytes(), &invResp); err != nil {
		t.Fatalf("解析激活码失败: %v", err)
	}

	regAlice := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username":    "alice",
		"password":    "AlicePassword123!",
		"invite_code": invResp.Invite.Code,
	}, nil, true)
	if regAlice.Code != http.StatusCreated {
		t.Fatalf("注册普通用户 alice 失败: %d %s", regAlice.Code, regAlice.Body.String())
	}
	aliceCookie := findSessionCookie(t, regAlice)
	aliceUser, err := env.repo.GetUserByUsername(context.Background(), "alice")
	if err != nil {
		t.Fatalf("读取 alice 失败: %v", err)
	}

	return env, adminCookie, aliceCookie, adminUser.ID, aliceUser.ID
}

func seedSandboxBoth(t *testing.T, env *testEnv, sb model.SandboxInfo) {
	t.Helper()
	if err := env.repo.UpsertSandbox(context.Background(), &sb); err != nil {
		t.Fatalf("写入沙箱记录失败: %v", err)
	}
	env.sbx.mu.Lock()
	env.sbx.items[sb.ID] = sb
	env.sbx.mu.Unlock()
}

func TestAdminOverviewRBACAndCSRF(t *testing.T) {
	env, adminCookie, aliceCookie, _, aliceID := newOverviewTestEnv(t)

	seedSandboxBoth(t, env, model.SandboxInfo{
		ID:            "sbx_rbac_1",
		UserID:        aliceID,
		ContainerID:   "cid-secret-1",
		WorkspaceDir:  "/var/lib/asg/workspaces/sbx_rbac_1/fs",
		State:         model.SandboxHot,
		DiskQuotaMB:   512,
		LastActiveAt:  time.Now().UTC(),
		CreatedAt:     time.Now().UTC(),
	})

	// 1. 普通成员访问全部管理员监控与管控接口一律返回 403
	memberCases := []struct {
		method string
		path   string
		csrf   bool
	}{
		{http.MethodGet, "/api/admin/overview", false},
		{http.MethodGet, "/api/admin/sandboxes", false},
		{http.MethodPost, "/api/admin/sandboxes/sbx_rbac_1/stop", true},
		{http.MethodDelete, "/api/admin/sandboxes/sbx_rbac_1", true},
	}
	for _, tc := range memberCases {
		rr := env.doJSON(t, tc.method, tc.path, nil, aliceCookie, tc.csrf)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("普通成员调用 %s %s 期望 403，实际 %d: %s", tc.method, tc.path, rr.Code, rr.Body.String())
		}
	}

	// 2. 管理员调用写接口但缺少 CSRF 头必须返回 403
	noCSRFStop := env.doJSON(t, http.MethodPost, "/api/admin/sandboxes/sbx_rbac_1/stop", nil, adminCookie, false)
	if noCSRFStop.Code != http.StatusForbidden {
		t.Fatalf("缺少 CSRF 头调用管理员停机接口期望 403，实际 %d", noCSRFStop.Code)
	}
	noCSRFDel := env.doJSON(t, http.MethodDelete, "/api/admin/sandboxes/sbx_rbac_1", nil, adminCookie, false)
	if noCSRFDel.Code != http.StatusForbidden {
		t.Fatalf("缺少 CSRF 头调用管理员销毁接口期望 403，实际 %d", noCSRFDel.Code)
	}

	// 3. 未注入 telemetry.Collector 时 GET /api/admin/overview 也不应 panic，且空列表序列化为 []
	rr := env.doJSON(t, http.MethodGet, "/api/admin/overview", nil, adminCookie, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("未注入采集器访问总览期望 200，实际 %d: %s", rr.Code, rr.Body.String())
	}
	raw := rr.Body.String()
	if !strings.Contains(raw, `"recent_calls":[]`) || !strings.Contains(raw, `"recent_egress":[]`) {
		t.Fatalf("空遥测列表应序列化为 [] 而非 null: %s", raw)
	}
}

func TestAdminOverviewMetricsSanitizationAndStats(t *testing.T) {
	env, adminCookie, _, adminID, aliceID := newOverviewTestEnv(t)

	// 创建一名被禁用的普通用户，核验 active / disabled 统计
	_, err := env.repo.CreateUser(context.Background(), "bob_disabled", "hash", model.RoleUser, model.StatusDisabled, 2)
	if err != nil {
		t.Fatalf("创建禁用用户失败: %v", err)
	}

	now := time.Now().UTC()
	sbxHotDir := filepath.Join(env.srv.cfg.DataDir, "workspaces", "sbx_hot_1", "fs")
	if err := os.MkdirAll(sbxHotDir, 0o755); err != nil {
		t.Fatalf("创建模拟工作区目录失败: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sbxHotDir, "payload.bin"), make([]byte, 8192), 0o644); err != nil {
		t.Fatalf("写入模拟磁盘数据失败: %v", err)
	}

	seedSandboxBoth(t, env, model.SandboxInfo{
		ID: "sbx_hot_1", UserID: aliceID, State: model.SandboxHot, DiskQuotaMB: 1024, LastActiveAt: now, CreatedAt: now,
	})
	seedSandboxBoth(t, env, model.SandboxInfo{
		ID: "sbx_frozen_1", UserID: aliceID, State: model.SandboxFrozen, DiskQuotaMB: 1024, LastActiveAt: now.Add(-10 * time.Minute), CreatedAt: now,
	})
	seedSandboxBoth(t, env, model.SandboxInfo{
		ID: "sbx_stopped_1", UserID: adminID, State: model.SandboxStopped, DiskQuotaMB: 512, LastActiveAt: now.Add(-time.Hour), CreatedAt: now,
	})
	seedSandboxBoth(t, env, model.SandboxInfo{
		ID: "sbx_archived_1", UserID: adminID, State: model.SandboxArchived, DiskQuotaMB: 512, LastActiveAt: now.Add(-2 * time.Hour), CreatedAt: now,
	})

	col := telemetry.NewCollector(50)
	env.srv.SetTelemetry(col)

	// 模拟 API 调用动态（含已存在用户与已删除用户 ID）
	finish1 := col.TrackCall()
	finish1(telemetry.APICallEvent{
		UserID:    aliceID,
		Protocol:  "chat_completions",
		Model:     "gpt-5",
		SandboxID: "sbx_hot_1",
		ToolSteps: 3,
		LastTool:  "sandbox_python",
		Stream:    true,
		Status:    "ok",
	})
	finish2 := col.TrackCall()
	finish2(telemetry.APICallEvent{
		UserID:   9999,
		Protocol: "responses",
		Model:    "gpt-5-mini",
		Stream:   false,
		Status:   "error",
	})

	// 模拟七层出站代理允许与拦截记录（包含带账号密码和敏感查询参数的 URL）
	col.RecordEgress(telemetry.EgressEvent{
		UserID:     aliceID,
		SandboxID:  "sbx_hot_1",
		ClientIP:   "172.28.0.5",
		Method:     "GET",
		TargetHost: "https://token:superpass@api.github.com:443/private/repo?secret=123#frag",
		Decision:   "allowed",
		Reason:     "tls_connect_established",
	})
	col.RecordEgress(telemetry.EgressEvent{
		UserID:     aliceID,
		SandboxID:  "sbx_hot_1",
		ClientIP:   "172.28.0.5",
		Method:     "CONNECT",
		TargetHost: "169.254.169.254:80/latest/meta-data?secret=123",
		Decision:   "blocked",
		Reason:     "private_ip_blocked",
	})

	rr := env.doJSON(t, http.MethodGet, "/api/admin/overview?limit=10", nil, adminCookie, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("获取总览失败: %d %s", rr.Code, rr.Body.String())
	}

	rawBody := rr.Body.String()
	for _, leaked := range []string{"secret=123", "superpass", "/private/repo", "/latest/meta-data"} {
		if strings.Contains(rawBody, leaked) {
			t.Fatalf("管理员总览响应泄露了不应出现的 URL 路径、参数或凭据 %q: %s", leaked, rawBody)
		}
	}

	var resp struct {
		GeneratedAt string `json:"generated_at"`
		Users       struct {
			Total    int `json:"total"`
			Active   int `json:"active"`
			Disabled int `json:"disabled"`
		} `json:"users"`
		Sandboxes struct {
			Total              int   `json:"total"`
			Hot                int   `json:"hot"`
			Frozen             int   `json:"frozen"`
			Stopped            int   `json:"stopped"`
			Archived           int   `json:"archived"`
			TotalDiskUsedBytes int64 `json:"total_disk_used_bytes"`
		} `json:"sandboxes"`
		Host struct {
			CPUCores int `json:"cpu_cores"`
		} `json:"host"`
		Services struct {
			Runtime string `json:"runtime"`
			Tunnel  struct {
				Mode      string `json:"mode"`
				Reachable bool   `json:"reachable"`
			} `json:"tunnel"`
		} `json:"services"`
		Counters     telemetry.CountersSnapshot `json:"counters"`
		RecentCalls  []telemetry.APICallEvent   `json:"recent_calls"`
		RecentEgress []telemetry.EgressEvent    `json:"recent_egress"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("解析总览响应失败: %v", err)
	}

	if resp.GeneratedAt == "" || resp.Host.CPUCores <= 0 || resp.Services.Tunnel.Mode != "direct" || !resp.Services.Tunnel.Reachable {
		t.Fatalf("宿主机或服务摘要字段异常: %+v", resp)
	}
	if resp.Users.Total != 3 || resp.Users.Active != 2 || resp.Users.Disabled != 1 {
		t.Fatalf("用户统计错误: 期望 total=3 active=2 disabled=1，实际 %+v", resp.Users)
	}
	if resp.Sandboxes.Total != 4 || resp.Sandboxes.Hot != 1 || resp.Sandboxes.Frozen != 1 ||
		resp.Sandboxes.Stopped != 1 || resp.Sandboxes.Archived != 1 || resp.Sandboxes.TotalDiskUsedBytes <= 0 {
		t.Fatalf("沙箱统计或磁盘计量错误: %+v", resp.Sandboxes)
	}
	if resp.Counters.TotalAPICalls != 2 || resp.Counters.TotalToolSteps != 3 || resp.Counters.TotalAPIErrors != 1 ||
		resp.Counters.TotalEgressAllowed != 1 || resp.Counters.TotalEgressBlocked != 1 {
		t.Fatalf("全局计数快照错误: %+v", resp.Counters)
	}
	if len(resp.RecentCalls) != 2 {
		t.Fatalf("期望返回 2 条调用动态，实际 %d", len(resp.RecentCalls))
	}
	// 倒序返回：最新为已删除用户 9999，第二条为 alice
	if resp.RecentCalls[0].Username != "user#9999" || resp.RecentCalls[1].Username != "alice" || resp.RecentCalls[1].LastTool != "sandbox_python" {
		t.Fatalf("调用动态用户名映射或字段错误: %+v", resp.RecentCalls)
	}
	if len(resp.RecentEgress) != 2 {
		t.Fatalf("期望返回 2 条出站记录，实际 %d", len(resp.RecentEgress))
	}
	if resp.RecentEgress[0].TargetHost != "169.254.169.254:80" || resp.RecentEgress[1].TargetHost != "api.github.com:443" {
		t.Fatalf("出站目标脱敏结果错误: %+v", resp.RecentEgress)
	}
	if resp.RecentEgress[0].Username != "alice" || resp.RecentEgress[1].Username != "alice" {
		t.Fatalf("出站记录用户名映射错误: %+v", resp.RecentEgress)
	}
}

func TestAdminSandboxesListPrivacySortingAndLifecycleControls(t *testing.T) {
	env, adminCookie, _, adminID, aliceID := newOverviewTestEnv(t)

	now := time.Now().UTC()
	aliceWs := filepath.Join(env.srv.cfg.DataDir, "workspaces", "sbx_a_hot", "fs")
	if err := os.MkdirAll(aliceWs, 0o755); err != nil {
		t.Fatalf("创建测试工作区失败: %v", err)
	}
	if err := os.WriteFile(filepath.Join(aliceWs, "private_note.txt"), []byte("top secret alice note"), 0o644); err != nil {
		t.Fatalf("写入测试文件失败: %v", err)
	}

	seedSandboxBoth(t, env, model.SandboxInfo{
		ID:            "sbx_z_archived",
		UserID:        adminID,
		ContainerID:   "cid-arch",
		ContainerIP:   "172.28.0.9",
		WorkspaceDir:  "/secret/host/path/arch",
		LoopImagePath: "/secret/host/path/arch/disk.img",
		ArchivePath:   "/secret/host/path/arch.tar.zst",
		State:         model.SandboxArchived,
		DiskQuotaMB:   512,
		LastActiveAt:  now,
		CreatedAt:     now.Add(-5 * time.Hour),
	})
	seedSandboxBoth(t, env, model.SandboxInfo{
		ID:           "sbx_b_hot_old",
		UserID:       adminID,
		ContainerID:  "cid-hot-old",
		WorkspaceDir: "/secret/host/path/hot_old",
		State:        model.SandboxHot,
		DiskQuotaMB:  512,
		LastActiveAt: now.Add(-5 * time.Minute),
		CreatedAt:    now.Add(-2 * time.Hour),
	})
	seedSandboxBoth(t, env, model.SandboxInfo{
		ID:           "sbx_a_hot",
		UserID:       aliceID,
		ContainerID:  "cid-alice-hot",
		WorkspaceDir: aliceWs,
		State:        model.SandboxHot,
		DiskQuotaMB:  1024,
		LastActiveAt: now,
		CreatedAt:    now.Add(-time.Hour),
	})
	seedSandboxBoth(t, env, model.SandboxInfo{
		ID:           "sbx_c_frozen",
		UserID:       aliceID,
		State:        model.SandboxFrozen,
		DiskQuotaMB:  1024,
		LastActiveAt: now.Add(-1 * time.Minute),
		CreatedAt:    now.Add(-3 * time.Hour),
	})
	seedSandboxBoth(t, env, model.SandboxInfo{
		ID:           "sbx_d_stopped",
		UserID:       aliceID,
		State:        model.SandboxStopped,
		DiskQuotaMB:  1024,
		LastActiveAt: now.Add(-2 * time.Minute),
		CreatedAt:    now.Add(-4 * time.Hour),
	})

	// 1. 查询全站沙箱列表：验证排序顺序与隐私字段剔除
	listRR := env.doJSON(t, http.MethodGet, "/api/admin/sandboxes", nil, adminCookie, false)
	if listRR.Code != http.StatusOK {
		t.Fatalf("获取全站沙箱列表失败: %d %s", listRR.Code, listRR.Body.String())
	}
	rawJSON := listRR.Body.String()
	for _, forbidden := range []string{
		`"workspace_dir"`, `"container_id"`, `"loop_img_path"`, `"archive_path"`, `"container_ip"`, "/secret/host/path", "cid-alice-hot",
	} {
		if strings.Contains(rawJSON, forbidden) {
			t.Fatalf("全站沙箱列表 JSON 暴露了禁止出现的内部字段 %q: %s", forbidden, rawJSON)
		}
	}

	var listResp struct {
		Sandboxes []adminSandboxDTO `json:"sandboxes"`
	}
	if err := json.Unmarshal(listRR.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("解析全站沙箱列表失败: %v", err)
	}
	wantOrder := []string{"sbx_a_hot", "sbx_b_hot_old", "sbx_c_frozen", "sbx_d_stopped", "sbx_z_archived"}
	if len(listResp.Sandboxes) != len(wantOrder) {
		t.Fatalf("期望返回 %d 个沙箱，实际 %d", len(wantOrder), len(listResp.Sandboxes))
	}
	for i, wantID := range wantOrder {
		if listResp.Sandboxes[i].ID != wantID {
			t.Fatalf("排序第 %d 位期望 %s，实际 %s", i, wantID, listResp.Sandboxes[i].ID)
		}
	}
	if listResp.Sandboxes[0].Username != "alice" || listResp.Sandboxes[0].DiskUsedBytes <= 0 {
		t.Fatalf("alice 活跃沙箱用户名或磁盘统计异常: %+v", listResp.Sandboxes[0])
	}

	// 2. 隐私红线验证：管理员访问他人沙箱文件列表接口必须被拒绝（404）
	filesRR := env.doJSON(t, http.MethodGet, "/api/sandboxes/sbx_a_hot/files", nil, adminCookie, false)
	if filesRR.Code != http.StatusNotFound {
		t.Fatalf("管理员越权访问他人沙箱文件接口期望 404，实际 %d: %s", filesRR.Code, filesRR.Body.String())
	}

	// 3. 管理员强制停机他人沙箱：仅停机不擦除磁盘（wipeWorkspace=false）
	stopRR := env.doJSON(t, http.MethodPost, "/api/admin/sandboxes/sbx_a_hot/stop", nil, adminCookie, true)
	if stopRR.Code != http.StatusOK {
		t.Fatalf("管理员停机沙箱期望 200，实际 %d: %s", stopRR.Code, stopRR.Body.String())
	}
	env.sbx.mu.Lock()
	if len(env.sbx.resetRecords) != 1 || env.sbx.resetRecords[0].id != "sbx_a_hot" ||
		env.sbx.resetRecords[0].userID != aliceID || env.sbx.resetRecords[0].wipe {
		t.Fatalf("停机操作未按预期触发 Reset(aliceID, sbx_a_hot, false): %+v", env.sbx.resetRecords)
	}
	env.sbx.mu.Unlock()

	stoppedInfo, err := env.repo.GetSandbox(context.Background(), "sbx_a_hot")
	if err != nil || stoppedInfo.State != model.SandboxStopped {
		t.Fatalf("停机后沙箱状态应为 stopped，实际 err=%v info=%+v", err, stoppedInfo)
	}

	// 4. 管理员彻底销毁他人沙箱
	delRR := env.doJSON(t, http.MethodDelete, "/api/admin/sandboxes/sbx_a_hot", nil, adminCookie, true)
	if delRR.Code != http.StatusOK {
		t.Fatalf("管理员销毁沙箱期望 200，实际 %d: %s", delRR.Code, delRR.Body.String())
	}
	env.sbx.mu.Lock()
	if len(env.sbx.destroyRecords) != 1 || env.sbx.destroyRecords[0].id != "sbx_a_hot" || env.sbx.destroyRecords[0].userID != aliceID {
		t.Fatalf("销毁操作未按预期触发 Destroy(aliceID, sbx_a_hot): %+v", env.sbx.destroyRecords)
	}
	env.sbx.mu.Unlock()

	// 再次销毁不存在的沙箱应返回 404
	delAgain := env.doJSON(t, http.MethodDelete, "/api/admin/sandboxes/sbx_a_hot", nil, adminCookie, true)
	if delAgain.Code != http.StatusNotFound {
		t.Fatalf("重复销毁已删除沙箱期望 404，实际 %d", delAgain.Code)
	}
}
