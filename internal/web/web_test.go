package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/envutil"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

type testEnv struct {
	mux   *http.ServeMux
	repo  *mockRepo
	sbx   *mockSandboxManager
	vault *crypto.Vault
	srv   *ConsoleServer
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	vault, err := crypto.NewVault("test-master-secret-key-0123456789abcdef")
	if err != nil {
		t.Fatalf("初始化加密器失败: %v", err)
	}
	cfg := config.Default()
	cfg.PublicBaseURL = "https://gateway.example.com"
	cfg.Sandbox.DefaultMaxConcurrent = 3

	repo := newMockRepo()
	sbx := newMockSandboxManager()
	srv := NewConsoleServer(cfg, repo, sbx, vault, mockNetRouter{})

	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)

	return &testEnv{
		mux:   mux,
		repo:  repo,
		sbx:   sbx,
		vault: vault,
		srv:   srv,
	}
}

func (e *testEnv) doJSON(t *testing.T, method, target string, body any, cookie *http.Cookie, withCSRF bool) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("序列化请求体失败: %v", err)
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	req.Host = "gateway.example.com"
	req.RemoteAddr = "203.0.113.10:54321"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if withCSRF {
		req.Header.Set("X-Requested-With", "XMLHttpRequest")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}

	rr := httptest.NewRecorder()
	e.mux.ServeHTTP(rr, req)
	return rr
}

func findSessionCookie(t *testing.T, rr *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	for _, c := range rr.Result().Cookies() {
		if c.Name == sessionCookieName {
			return c
		}
	}
	t.Fatalf("未在响应中找到 %s Cookie", sessionCookieName)
	return nil
}

func TestConsoleBootstrapAndInviteWorkflow(t *testing.T) {
	env := newTestEnv(t)

	// 1. 空库 GET /api/auth/bootstrap 返回 needs_setup: true
	bootBefore := env.doJSON(t, http.MethodGet, "/api/auth/bootstrap", nil, nil, false)
	if bootBefore.Code != http.StatusOK {
		t.Fatalf("空库探测 bootstrap 期望 200，实际 %d: %s", bootBefore.Code, bootBefore.Body.String())
	}
	var bootResp struct {
		NeedsSetup bool `json:"needs_setup"`
	}
	if err := json.Unmarshal(bootBefore.Body.Bytes(), &bootResp); err != nil {
		t.Fatalf("解析 bootstrap 响应失败: %v", err)
	}
	if !bootResp.NeedsSetup {
		t.Fatalf("空库时 needs_setup 应为 true")
	}

	// 2. 首个用户无需激活码直接注册成功成为 admin + active
	regAdmin := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username": "admin_user",
		"password": "StrongPassword123!",
	}, nil, true)
	if regAdmin.Code != http.StatusCreated {
		t.Fatalf("首个用户注册期望 201，实际 %d: %s", regAdmin.Code, regAdmin.Body.String())
	}
	adminCookie := findSessionCookie(t, regAdmin)
	if !adminCookie.HttpOnly || adminCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("会话 Cookie 安全属性不符合预期: HttpOnly=%v SameSite=%v", adminCookie.HttpOnly, adminCookie.SameSite)
	}

	var adminResp struct {
		User          model.User `json:"user"`
		PublicBaseURL string     `json:"public_base_url"`
	}
	if err := json.Unmarshal(regAdmin.Body.Bytes(), &adminResp); err != nil {
		t.Fatalf("解析首个用户响应失败: %v", err)
	}
	if adminResp.User.Role != model.RoleAdmin || adminResp.User.Status != model.StatusActive {
		t.Fatalf("首个用户应为 admin+active，实际 role=%s status=%s", adminResp.User.Role, adminResp.User.Status)
	}
	if adminResp.PublicBaseURL != "https://gateway.example.com" {
		t.Fatalf("public_base_url 异常: %s", adminResp.PublicBaseURL)
	}

	// 此后 GET /api/auth/bootstrap 变为 needs_setup: false
	bootAfter := env.doJSON(t, http.MethodGet, "/api/auth/bootstrap", nil, nil, false)
	if bootAfter.Code != http.StatusOK {
		t.Fatalf("初始化后 bootstrap 期望 200，实际 %d", bootAfter.Code)
	}
	if err := json.Unmarshal(bootAfter.Body.Bytes(), &bootResp); err != nil {
		t.Fatalf("解析初始化后 bootstrap 响应失败: %v", err)
	}
	if bootResp.NeedsSetup {
		t.Fatalf("已有管理员后 needs_setup 应为 false")
	}

	// 3. 后续无激活码或填错误激活码注册均被 403 拒绝且不会写入用户
	noInviteRR := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username": "stranger1",
		"password": "StrongPassword123!",
	}, nil, true)
	if noInviteRR.Code != http.StatusForbidden {
		t.Fatalf("无激活码注册应返回 403，实际 %d: %s", noInviteRR.Code, noInviteRR.Body.String())
	}

	badInviteRR := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username":    "stranger2",
		"password":    "StrongPassword123!",
		"invite_code": "ASG-FAKE-CODE-9999",
	}, nil, true)
	if badInviteRR.Code != http.StatusForbidden {
		t.Fatalf("错误激活码注册应返回 403，实际 %d: %s", badInviteRR.Code, badInviteRR.Body.String())
	}

	if count, _ := env.repo.CountUsers(context.Background()); count != 1 {
		t.Fatalf("失败注册不应写入用户，期望总数 1，实际 %d", count)
	}

	// 4. 管理员调 POST /api/admin/invites 生成单次激活码（预设配额 5）
	createInvRR := env.doJSON(t, http.MethodPost, "/api/admin/invites", map[string]any{
		"note":                     "发给朋友 Alice",
		"max_uses":                 1,
		"max_concurrent_sandboxes": 5,
		"expires_in_hours":         168,
	}, adminCookie, true)
	if createInvRR.Code != http.StatusCreated {
		t.Fatalf("创建激活码期望 201，实际 %d: %s", createInvRR.Code, createInvRR.Body.String())
	}
	var createInvResp struct {
		Invite model.InviteCode `json:"invite"`
	}
	if err := json.Unmarshal(createInvRR.Body.Bytes(), &createInvResp); err != nil {
		t.Fatalf("解析激活码响应失败: %v", err)
	}
	inv := createInvResp.Invite
	if !strings.HasPrefix(inv.Code, "ASG-") || inv.MaxUses != 1 || inv.MaxConcurrentSandboxes != 5 || inv.ExpiresAt == nil {
		t.Fatalf("激活码字段异常: %+v", inv)
	}

	// 朋友凭该激活码（小写测试大小写兼容）注册，当场成为 active 且配额为 5
	regFriend := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username":    "alice",
		"password":    "AlicePassword123!",
		"invite_code": strings.ToLower(inv.Code),
	}, nil, true)
	if regFriend.Code != http.StatusCreated {
		t.Fatalf("凭激活码注册期望 201，实际 %d: %s", regFriend.Code, regFriend.Body.String())
	}
	friendCookie := findSessionCookie(t, regFriend)

	var friendResp struct {
		User model.User `json:"user"`
	}
	if err := json.Unmarshal(regFriend.Body.Bytes(), &friendResp); err != nil {
		t.Fatalf("解析朋友注册响应失败: %v", err)
	}
	if friendResp.User.Role != model.RoleUser ||
		friendResp.User.Status != model.StatusActive ||
		friendResp.User.MaxConcurrentSandboxes != 5 ||
		friendResp.User.InviteCode != inv.Code {
		t.Fatalf("朋友账号状态或配额不符合预期: %+v", friendResp.User)
	}

	// 普通激活用户不能访问管理员接口
	if rr := env.doJSON(t, http.MethodGet, "/api/admin/invites", nil, friendCookie, false); rr.Code != http.StatusForbidden {
		t.Fatalf("普通用户访问激活码列表应返回 403，实际 %d", rr.Code)
	}
	if rr := env.doJSON(t, http.MethodGet, "/api/admin/users", nil, friendCookie, false); rr.Code != http.StatusForbidden {
		t.Fatalf("普通用户访问管理员用户列表应返回 403，实际 %d", rr.Code)
	}

	// 朋友立即可添加上游渠道（校验 SSRF 拦截 + 脱敏）并签发 ek_ 密钥
	ssrfRR := env.doJSON(t, http.MethodPost, "/api/channels", map[string]string{
		"name":     "Bad Internal",
		"base_url": "https://127.0.0.1:8080/v1",
		"api_key":  "sk-secret-value-9999",
	}, friendCookie, true)
	if ssrfRR.Code != http.StatusBadRequest {
		t.Fatalf("内网 SSRF 上游地址应返回 400，实际 %d: %s", ssrfRR.Code, ssrfRR.Body.String())
	}

	origKey := "sk-live-secret-abcdef123456"
	createChRR := env.doJSON(t, http.MethodPost, "/api/channels", map[string]string{
		"name":          "OpenAI Official",
		"base_url":      "https://api.openai.com/v1/",
		"api_key":       origKey,
		"default_model": "gpt-4.1",
	}, friendCookie, true)
	if createChRR.Code != http.StatusCreated {
		t.Fatalf("已激活朋友创建合法上游渠道失败: %d %s", createChRR.Code, createChRR.Body.String())
	}

	listChRR := env.doJSON(t, http.MethodGet, "/api/channels", nil, friendCookie, false)
	if listChRR.Code != http.StatusOK || strings.Contains(listChRR.Body.String(), origKey) {
		t.Fatalf("渠道列表状态异常或泄露明文密钥: %d", listChRR.Code)
	}
	var chList struct {
		Channels []model.UpstreamChannel `json:"channels"`
	}
	if err := json.Unmarshal(listChRR.Body.Bytes(), &chList); err != nil {
		t.Fatalf("解析渠道列表失败: %v", err)
	}
	if len(chList.Channels) != 1 || chList.Channels[0].MaskedAPIKey != crypto.MaskAPIKey(origKey) {
		t.Fatalf("渠道脱敏展示异常: %+v", chList.Channels)
	}
	if chList.Channels[0].BaseURL != "https://api.openai.com/v1" {
		t.Fatalf("渠道 BaseURL 应去除末尾斜杠，实际: %s", chList.Channels[0].BaseURL)
	}

	// 编辑渠道留空 api_key 保持原加密密文不变
	storedBefore, _ := env.repo.GetUpstreamChannel(context.Background(), friendResp.User.ID, chList.Channels[0].ID)
	updateChRR := env.doJSON(t, http.MethodPut, "/api/channels/1", map[string]string{
		"name":          "OpenAI Updated",
		"base_url":      "https://api.openai.com/v1",
		"api_key":       "",
		"default_model": "gpt-4.1-mini",
	}, friendCookie, true)
	if updateChRR.Code != http.StatusOK {
		t.Fatalf("更新渠道失败: %d %s", updateChRR.Code, updateChRR.Body.String())
	}
	storedAfter, _ := env.repo.GetUpstreamChannel(context.Background(), friendResp.User.ID, chList.Channels[0].ID)
	if storedAfter.EncryptedAPIKey != storedBefore.EncryptedAPIKey {
		t.Fatalf("编辑渠道留空 api_key 时原加密密钥不应变化")
	}
	if decrypted, err := env.vault.DecryptString(storedAfter.EncryptedAPIKey); err != nil || decrypted != origKey {
		t.Fatalf("解密校验原上游密钥失败: err=%v got=%q", err, decrypted)
	}

	// 签发 ek_ 密钥拿到一次性明文，列表查询不再暴露明文
	createKeyRR := env.doJSON(t, http.MethodPost, "/api/keys", map[string]any{
		"name":       "Desktop Client",
		"channel_id": chList.Channels[0].ID,
	}, friendCookie, true)
	if createKeyRR.Code != http.StatusCreated {
		t.Fatalf("签发网关密钥失败: %d %s", createKeyRR.Code, createKeyRR.Body.String())
	}
	var keyResp struct {
		Key      model.GatewayKey `json:"key"`
		PlainKey string           `json:"plain_key"`
	}
	if err := json.Unmarshal(createKeyRR.Body.Bytes(), &keyResp); err != nil {
		t.Fatalf("解析签发密钥响应失败: %v", err)
	}
	if !strings.HasPrefix(keyResp.PlainKey, "ek_") {
		t.Fatalf("签发的一次性明文密钥前缀应为 ek_，实际: %q", keyResp.PlainKey)
	}
	listKeysRR := env.doJSON(t, http.MethodGet, "/api/keys", nil, friendCookie, false)
	if listKeysRR.Code != http.StatusOK || strings.Contains(listKeysRR.Body.String(), keyResp.PlainKey) {
		t.Fatalf("密钥列表接口异常或泄露明文密钥: %d", listKeysRR.Code)
	}

	// 沙箱列表与重置测试
	env.sbx.items["sbx-alice-01"] = model.SandboxInfo{
		ID:           "sbx-alice-01",
		UserID:       friendResp.User.ID,
		State:        model.SandboxHot,
		DiskQuotaMB:  2048,
		LastActiveAt: time.Now().UTC(),
		CreatedAt:    time.Now().UTC(),
	}
	listSbxRR := env.doJSON(t, http.MethodGet, "/api/sandboxes", nil, friendCookie, false)
	if listSbxRR.Code != http.StatusOK || !strings.Contains(listSbxRR.Body.String(), "sbx-alice-01") {
		t.Fatalf("沙箱列表返回异常: %d %s", listSbxRR.Code, listSbxRR.Body.String())
	}
	resetSbxRR := env.doJSON(t, http.MethodPost, "/api/sandboxes/sbx-alice-01/reset", map[string]bool{
		"wipe_workspace": true,
	}, friendCookie, true)
	if resetSbxRR.Code != http.StatusOK {
		t.Fatalf("重置沙箱失败: %d %s", resetSbxRR.Code, resetSbxRR.Body.String())
	}

	// 5. 第三人尝试复用已耗尽的单次激活码被 403 拒绝
	reuseRR := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username":    "bob",
		"password":    "BobPassword123!",
		"invite_code": inv.Code,
	}, nil, true)
	if reuseRR.Code != http.StatusForbidden {
		t.Fatalf("复用已耗尽激活码应返回 403，实际 %d: %s", reuseRR.Code, reuseRR.Body.String())
	}

	// 管理员查询激活码列表，验证 used_count == 1
	listInvRR := env.doJSON(t, http.MethodGet, "/api/admin/invites", nil, adminCookie, false)
	if listInvRR.Code != http.StatusOK {
		t.Fatalf("查询激活码列表失败: %d %s", listInvRR.Code, listInvRR.Body.String())
	}
	var invList struct {
		Invites []model.InviteCode `json:"invites"`
	}
	if err := json.Unmarshal(listInvRR.Body.Bytes(), &invList); err != nil {
		t.Fatalf("解析激活码列表失败: %v", err)
	}
	if len(invList.Invites) != 1 || invList.Invites[0].UsedCount != 1 {
		t.Fatalf("激活码核销次数异常，期望 used_count=1，实际: %+v", invList.Invites)
	}

	// 管理员删除激活码；删除不存在的激活码返回 404
	delInvRR := env.doJSON(t, http.MethodDelete, fmt.Sprintf("/api/admin/invites/%d", inv.ID), nil, adminCookie, true)
	if delInvRR.Code != http.StatusOK {
		t.Fatalf("删除激活码失败: %d %s", delInvRR.Code, delInvRR.Body.String())
	}
	delInvAgainRR := env.doJSON(t, http.MethodDelete, fmt.Sprintf("/api/admin/invites/%d", inv.ID), nil, adminCookie, true)
	if delInvAgainRR.Code != http.StatusNotFound {
		t.Fatalf("重复删除已不存在激活码应返回 404，实际 %d", delInvAgainRR.Code)
	}

	// 管理员用户管理：拒绝已废弃的 pending 状态；禁止禁用自己；禁用与重新启用用户
	if rr := env.doJSON(t, http.MethodPatch, "/api/admin/users/2", map[string]any{
		"status": "pending",
	}, adminCookie, true); rr.Code != http.StatusBadRequest {
		t.Fatalf("PATCH 设置已废弃 pending 状态应返回 400，实际 %d", rr.Code)
	}
	if rr := env.doJSON(t, http.MethodPatch, "/api/admin/users/1", map[string]any{
		"status": "disabled",
	}, adminCookie, true); rr.Code != http.StatusBadRequest {
		t.Fatalf("管理员禁用自己应返回 400，实际 %d", rr.Code)
	}

	// 防 CSRF 拦截检查
	noCSRFRR := env.doJSON(t, http.MethodPost, "/api/channels", map[string]string{
		"name":     "NoCSRF",
		"base_url": "https://api.openai.com/v1",
		"api_key":  "sk-1234567890",
	}, friendCookie, false)
	if noCSRFRR.Code != http.StatusForbidden {
		t.Fatalf("缺少 X-Requested-With 头应返回 403，实际 %d", noCSRFRR.Code)
	}
	badOriginReq := httptest.NewRequest(http.MethodPost, "/api/channels", strings.NewReader(`{}`))
	badOriginReq.Host = "gateway.example.com"
	badOriginReq.Header.Set("X-Requested-With", "XMLHttpRequest")
	badOriginReq.Header.Set("Origin", "https://evil.example.org")
	badOriginReq.AddCookie(friendCookie)
	badOriginRR := httptest.NewRecorder()
	env.mux.ServeHTTP(badOriginRR, badOriginReq)
	if badOriginRR.Code != http.StatusForbidden {
		t.Fatalf("跨站 Origin 请求应返回 403，实际 %d", badOriginRR.Code)
	}

	// 管理员禁用 alice 后其原会话立即失效被踢下线，随后重新启用成功
	disableRR := env.doJSON(t, http.MethodPatch, "/api/admin/users/2", map[string]any{
		"status": "disabled",
	}, adminCookie, true)
	if disableRR.Code != http.StatusOK {
		t.Fatalf("禁用用户失败: %d %s", disableRR.Code, disableRR.Body.String())
	}
	if meRR := env.doJSON(t, http.MethodGet, "/api/auth/me", nil, friendCookie, false); meRR.Code != http.StatusUnauthorized {
		t.Fatalf("被禁用用户原会话应失效返回 401，实际 %d", meRR.Code)
	}
	reenableRR := env.doJSON(t, http.MethodPatch, "/api/admin/users/2", map[string]any{
		"status":                   "active",
		"max_concurrent_sandboxes": 8,
	}, adminCookie, true)
	if reenableRR.Code != http.StatusOK {
		t.Fatalf("重新启用用户失败: %d %s", reenableRR.Code, reenableRR.Body.String())
	}
	loginAgainRR := env.doJSON(t, http.MethodPost, "/api/auth/login", map[string]string{
		"username": "alice",
		"password": "AlicePassword123!",
	}, nil, true)
	if loginAgainRR.Code != http.StatusOK {
		t.Fatalf("重新启用后登录应成功，实际 %d: %s", loginAgainRR.Code, loginAgainRR.Body.String())
	}

	// 静态首页、样式表、admin.js 与健康检查正常返回，且首页已干净移除 view-pending
	homeRR := httptest.NewRecorder()
	env.mux.ServeHTTP(homeRR, httptest.NewRequest(http.MethodGet, "/", nil))
	if homeRR.Code != http.StatusOK || !strings.Contains(homeRR.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("首页响应异常: code=%d ct=%s", homeRR.Code, homeRR.Header().Get("Content-Type"))
	}
	homeHTML := homeRR.Body.String()
	if !strings.Contains(homeHTML, "Sandbox Gateway") || strings.Contains(homeHTML, "view-pending") {
		t.Fatalf("首页 HTML 应包含标题且彻底移除 view-pending")
	}

	for _, asset := range []string{"/static/style.css", "/static/app.js", "/static/envs.js", "/static/admin.js"} {
		rr := httptest.NewRecorder()
		env.mux.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, asset, nil))
		if rr.Code != http.StatusOK {
			t.Fatalf("静态资源 %s 返回状态码异常: %d", asset, rr.Code)
		}
	}

	healthRR := httptest.NewRecorder()
	env.mux.ServeHTTP(healthRR, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if healthRR.Code != http.StatusOK {
		t.Fatalf("健康检查接口返回状态码异常: %d", healthRR.Code)
	}
}

func TestBootstrapRaceFallbackToInvite(t *testing.T) {
	env := newTestEnv(t)
	// 模拟并发窗口：CountUsers 为 0，但调用 BootstrapFirstAdmin 时撞上 ErrBootstrapClosed
	env.repo.forceBootstrapClosed = true

	// 无激活码时应无缝退回激活码校验分支并返回 403
	rr := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username": "late_admin",
		"password": "StrongPassword123!",
	}, nil, true)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("并发撞上 ErrBootstrapClosed 且无激活码时应返回 403，实际 %d: %s", rr.Code, rr.Body.String())
	}

	// 携带有效激活码时可顺利走激活码分支注册成功
	createdInv, err := env.repo.CreateInviteCode(context.Background(), &model.InviteCode{
		Code:                   "ASG-RACE-TEST-2345",
		MaxUses:                1,
		MaxConcurrentSandboxes: 4,
	})
	if err != nil {
		t.Fatalf("预置激活码失败: %v", err)
	}
	okRR := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username":    "race_user",
		"password":    "StrongPassword123!",
		"invite_code": createdInv.Code,
	}, nil, true)
	if okRR.Code != http.StatusCreated {
		t.Fatalf("并发撞上 ErrBootstrapClosed 但携带有效激活码时应成功 201，实际 %d: %s", okRR.Code, okRR.Body.String())
	}
}

func TestAuthRateLimitAndSecureCookie(t *testing.T) {
	env := newTestEnv(t)

	// 验证 HTTPS 反向代理请求自动设置 Secure Cookie 属性
	req := httptest.NewRequest(http.MethodPost, "/api/auth/register", strings.NewReader(`{"username":"sec_admin","password":"Password123!"}`))
	req.Host = "gateway.example.com"
	req.RemoteAddr = "198.51.100.7:12345"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("X-Forwarded-Proto", "https")
	rr := httptest.NewRecorder()
	env.mux.ServeHTTP(rr, req)
	if rr.Code != http.StatusCreated {
		t.Fatalf("HTTPS 注册失败: %d %s", rr.Code, rr.Body.String())
	}
	cookie := findSessionCookie(t, rr)
	if !cookie.Secure {
		t.Fatalf("当 X-Forwarded-Proto=https 时会话 Cookie 应标记 Secure")
	}

	// 同一 IP 连续高频尝试登录，超出突发阈值后应触发 429 限流
	hit429 := false
	for i := 0; i < 12; i++ {
		loginReq := httptest.NewRequest(http.MethodPost, "/api/auth/login", strings.NewReader(`{"username":"nonexistent_user","password":"wrong-password"}`))
		loginReq.Host = "gateway.example.com"
		loginReq.RemoteAddr = "198.51.100.99:22222"
		loginReq.Header.Set("Content-Type", "application/json")
		loginReq.Header.Set("X-Requested-With", "XMLHttpRequest")
		loginRR := httptest.NewRecorder()
		env.mux.ServeHTTP(loginRR, loginReq)
		if loginRR.Code == http.StatusTooManyRequests {
			hit429 = true
			break
		}
	}
	if !hit429 {
		t.Fatalf("连续高频登录请求未触发 429 限流保护")
	}
}

func TestSandboxEnvManagement(t *testing.T) {
	env := newTestEnv(t)

	// 初始化首个管理员账号
	regAdmin := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username": "env_admin",
		"password": "AdminPassword123!",
	}, nil, true)
	if regAdmin.Code != http.StatusCreated {
		t.Fatalf("注册首个用户失败: %d %s", regAdmin.Code, regAdmin.Body.String())
	}
	adminCookie := findSessionCookie(t, regAdmin)

	// 未登录访问环境变量接口应返回 401
	unauthGet := env.doJSON(t, http.MethodGet, "/api/sandbox-envs", nil, nil, false)
	if unauthGet.Code != http.StatusUnauthorized {
		t.Fatalf("未登录查询环境变量应返回 401，实际 %d", unauthGet.Code)
	}

	// 缺少 CSRF 头写操作应返回 403
	noCSRF := env.doJSON(t, http.MethodPost, "/api/sandbox-envs", map[string]string{
		"key":   "GITHUB_TOKEN",
		"value": "ghp_secret_1234567890",
	}, adminCookie, false)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("缺少防 CSRF 请求头应返回 403，实际 %d", noCSRF.Code)
	}

	// 已激活用户添加保留变量或非法键名应被 400 拦截
	invalidKeys := []string{"HTTPS_PROXY", "http_proxy", "LD_PRELOAD", "PATH", "123-BAD", "BAD KEY", ""}
	for _, badKey := range invalidKeys {
		rr := env.doJSON(t, http.MethodPost, "/api/sandbox-envs", map[string]string{
			"key":   badKey,
			"value": "some-value",
		}, adminCookie, true)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("非法或保留变量名 %q 应返回 400，实际 %d: %s", badKey, rr.Code, rr.Body.String())
		}
	}

	// 添加合法变量 GITHUB_TOKEN 成功，列表仅返回脱敏掩码且不含明文
	firstVal := "ghp_first_secret_token_987654"
	createRR := env.doJSON(t, http.MethodPost, "/api/sandbox-envs", map[string]string{
		"key":         "  GITHUB_TOKEN  ",
		"value":       firstVal,
		"description": "GitHub 只读令牌",
	}, adminCookie, true)
	if createRR.Code != http.StatusCreated {
		t.Fatalf("添加合法环境变量失败: %d %s", createRR.Code, createRR.Body.String())
	}
	if strings.Contains(createRR.Body.String(), firstVal) {
		t.Fatalf("创建环境变量响应绝不能暴露明文值")
	}

	var createdResp struct {
		Env sandboxEnvResponse `json:"env"`
	}
	if err := json.Unmarshal(createRR.Body.Bytes(), &createdResp); err != nil {
		t.Fatalf("解析创建响应失败: %v", err)
	}
	if createdResp.Env.Key != "GITHUB_TOKEN" || createdResp.Env.MaskedValue != envutil.MaskValue(firstVal) {
		t.Fatalf("创建响应字段不符合预期: %+v", createdResp.Env)
	}

	// 列表查询仅返回脱敏字段，绝不暴露明文或密文
	listRR := env.doJSON(t, http.MethodGet, "/api/sandbox-envs", nil, adminCookie, false)
	if listRR.Code != http.StatusOK {
		t.Fatalf("查询环境变量列表失败: %d %s", listRR.Code, listRR.Body.String())
	}
	bodyStr := listRR.Body.String()
	if strings.Contains(bodyStr, firstVal) || strings.Contains(bodyStr, "encrypted_value") || strings.Contains(bodyStr, "user_id") {
		t.Fatalf("列表响应泄露了敏感或多余字段: %s", bodyStr)
	}

	var listResp struct {
		Envs []sandboxEnvResponse `json:"envs"`
	}
	if err := json.Unmarshal(listRR.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("解析环境变量列表失败: %v", err)
	}
	if len(listResp.Envs) != 1 || listResp.Envs[0].MaskedValue != envutil.MaskValue(firstVal) {
		t.Fatalf("环境变量列表内容异常: %+v", listResp.Envs)
	}

	// 校验底层密文确实由 AES-256-GCM 加密落盘且可正确还原
	stored, err := env.repo.ListUserSandboxEnvs(context.Background(), 1)
	if err != nil || len(stored) != 1 {
		t.Fatalf("读取仓储持久化变量失败: err=%v len=%d", err, len(stored))
	}
	plainDecrypted, err := env.vault.DecryptString(stored[0].EncryptedValue)
	if err != nil || plainDecrypted != firstVal {
		t.Fatalf("解密落盘环境变量失败: err=%v got=%q", err, plainDecrypted)
	}

	// 再次 POST 同名 GITHUB_TOKEN 幂等覆盖更新
	updatedVal := "ghp_rotated_token_xyz99"
	updateRR := env.doJSON(t, http.MethodPost, "/api/sandbox-envs", map[string]string{
		"key":         "GITHUB_TOKEN",
		"value":       updatedVal,
		"description": "轮换后的 GitHub 令牌",
	}, adminCookie, true)
	if updateRR.Code != http.StatusOK {
		t.Fatalf("覆盖更新同名环境变量期望 200，实际 %d: %s", updateRR.Code, updateRR.Body.String())
	}
	if strings.Contains(updateRR.Body.String(), updatedVal) {
		t.Fatalf("更新环境变量响应绝不能暴露明文值")
	}

	var updatedResp struct {
		Env sandboxEnvResponse `json:"env"`
	}
	if err := json.Unmarshal(updateRR.Body.Bytes(), &updatedResp); err != nil {
		t.Fatalf("解析更新响应失败: %v", err)
	}
	if updatedResp.Env.ID != createdResp.Env.ID || updatedResp.Env.MaskedValue != envutil.MaskValue(updatedVal) || updatedResp.Env.Description != "轮换后的 GitHub 令牌" {
		t.Fatalf("幂等覆盖结果不符合预期: %+v", updatedResp.Env)
	}

	storedAfter, _ := env.repo.ListUserSandboxEnvs(context.Background(), 1)
	if len(storedAfter) != 1 {
		t.Fatalf("同名覆盖后变量总数应仍为 1，实际 %d", len(storedAfter))
	}
	if dec, err := env.vault.DecryptString(storedAfter[0].EncryptedValue); err != nil || dec != updatedVal {
		t.Fatalf("覆盖后解密值不匹配: err=%v got=%q", err, dec)
	}

	// 数量上限校验：填满上限后禁止新增，但允许覆盖已有键
	for i := 1; i < envutil.MaxEnvVarsPerSandbox; i++ {
		rr := env.doJSON(t, http.MethodPost, "/api/sandbox-envs", map[string]string{
			"key":   fmt.Sprintf("EXTRA_VAR_%02d", i),
			"value": "val",
		}, adminCookie, true)
		if rr.Code != http.StatusCreated {
			t.Fatalf("写入第 %d 个变量失败: %d %s", i+1, rr.Code, rr.Body.String())
		}
	}
	overflowRR := env.doJSON(t, http.MethodPost, "/api/sandbox-envs", map[string]string{
		"key":   "OVERFLOW_KEY",
		"value": "val",
	}, adminCookie, true)
	if overflowRR.Code != http.StatusBadRequest {
		t.Fatalf("超出上限新增变量应返回 400，实际 %d: %s", overflowRR.Code, overflowRR.Body.String())
	}
	overwriteAtMaxRR := env.doJSON(t, http.MethodPost, "/api/sandbox-envs", map[string]string{
		"key":         "GITHUB_TOKEN",
		"value":       "ghp_still_updatable_1234",
		"description": "满配额时仍可覆盖更新",
	}, adminCookie, true)
	if overwriteAtMaxRR.Code != http.StatusOK {
		t.Fatalf("满配额时覆盖已有变量应返回 200，实际 %d: %s", overwriteAtMaxRR.Code, overwriteAtMaxRR.Body.String())
	}

	// 删除不存在的环境变量返回 404，删除本人 GITHUB_TOKEN 成功移除
	notFoundDel := env.doJSON(t, http.MethodDelete, "/api/sandbox-envs/99999", nil, adminCookie, true)
	if notFoundDel.Code != http.StatusNotFound {
		t.Fatalf("删除不存在的环境变量应返回 404，实际 %d", notFoundDel.Code)
	}

	delRR := env.doJSON(t, http.MethodDelete, fmt.Sprintf("/api/sandbox-envs/%d", createdResp.Env.ID), nil, adminCookie, true)
	if delRR.Code != http.StatusOK {
		t.Fatalf("删除环境变量失败: %d %s", delRR.Code, delRR.Body.String())
	}
	delAgainRR := env.doJSON(t, http.MethodDelete, fmt.Sprintf("/api/sandbox-envs/%d", createdResp.Env.ID), nil, adminCookie, true)
	if delAgainRR.Code != http.StatusNotFound {
		t.Fatalf("重复删除已移除的环境变量应返回 404，实际 %d", delAgainRR.Code)
	}
}

func TestSandboxDeleteAndPolicy(t *testing.T) {
	env := newTestEnv(t)

	// 初始化管理员账号并创建一个普通成员，用于验证本人删除与跨用户隔离。
	regAdmin := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username": "sbx_admin",
		"password": "AdminPassword123!",
	}, nil, true)
	if regAdmin.Code != http.StatusCreated {
		t.Fatalf("初始化管理员失败: %d %s", regAdmin.Code, regAdmin.Body.String())
	}
	adminCookie := findSessionCookie(t, regAdmin)

	inv, err := env.repo.CreateInviteCode(context.Background(), &model.InviteCode{
		Code:                   "ASG-DEL-TEST-0001",
		MaxUses:                1,
		MaxConcurrentSandboxes: 3,
	})
	if err != nil {
		t.Fatalf("预置激活码失败: %v", err)
	}
	regUser := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username":    "sbx_member",
		"password":    "MemberPassword123!",
		"invite_code": inv.Code,
	}, nil, true)
	if regUser.Code != http.StatusCreated {
		t.Fatalf("注册成员失败: %d %s", regUser.Code, regUser.Body.String())
	}
	memberCookie := findSessionCookie(t, regUser)

	now := time.Now().UTC()
	env.sbx.items["sbx_admin_01"] = model.SandboxInfo{
		ID:           "sbx_admin_01",
		UserID:       1,
		State:        model.SandboxStopped,
		DiskQuotaMB:  2048,
		LastActiveAt: now,
		CreatedAt:    now,
	}
	env.sbx.items["sbx_member_01"] = model.SandboxInfo{
		ID:           "sbx_member_01",
		UserID:       2,
		State:        model.SandboxHot,
		DiskQuotaMB:  2048,
		LastActiveAt: now,
		CreatedAt:    now,
	}

	// GET /api/sandboxes 应返回当前生效的自动清理策略元数据。
	listRR := env.doJSON(t, http.MethodGet, "/api/sandboxes", nil, adminCookie, false)
	if listRR.Code != http.StatusOK {
		t.Fatalf("获取沙箱列表失败: %d %s", listRR.Code, listRR.Body.String())
	}
	var listResp struct {
		Sandboxes []model.SandboxInfo   `json:"sandboxes"`
		Policy    sandboxPolicyResponse `json:"policy"`
	}
	if err := json.Unmarshal(listRR.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("解析沙箱列表响应失败: %v", err)
	}
	if len(listResp.Sandboxes) != 1 || listResp.Sandboxes[0].ID != "sbx_admin_01" {
		t.Fatalf("沙箱列表内容不符合预期: %+v", listResp.Sandboxes)
	}
	if listResp.Policy.StopIdleMinutes != 30 ||
		listResp.Policy.ArchiveIdleHours != 72 ||
		listResp.Policy.ExpireIdleHours != 720 ||
		listResp.Policy.MaxRetained != 15 {
		t.Fatalf("沙箱清理策略元数据不符合预期: %+v", listResp.Policy)
	}

	// 未登录返回 401，缺少 CSRF 头返回 403。
	if rr := env.doJSON(t, http.MethodDelete, "/api/sandboxes/sbx_admin_01", nil, nil, true); rr.Code != http.StatusUnauthorized {
		t.Fatalf("未登录删除沙箱应返回 401，实际 %d", rr.Code)
	}
	if rr := env.doJSON(t, http.MethodDelete, "/api/sandboxes/sbx_admin_01", nil, adminCookie, false); rr.Code != http.StatusForbidden {
		t.Fatalf("缺少防 CSRF 头删除沙箱应返回 403，实际 %d", rr.Code)
	}

	// 跨用户尝试删除他人沙箱应返回 404 且不能误删。
	if rr := env.doJSON(t, http.MethodDelete, "/api/sandboxes/sbx_admin_01", nil, memberCookie, true); rr.Code != http.StatusNotFound {
		t.Fatalf("删除他人沙箱应返回 404，实际 %d: %s", rr.Code, rr.Body.String())
	}

	// 正常删除本人沙箱应返回 200 {"ok": true} 并彻底移除。
	delRR := env.doJSON(t, http.MethodDelete, "/api/sandboxes/sbx_admin_01", nil, adminCookie, true)
	if delRR.Code != http.StatusOK {
		t.Fatalf("删除本人沙箱期望 200，实际 %d: %s", delRR.Code, delRR.Body.String())
	}
	var delResp struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(delRR.Body.Bytes(), &delResp); err != nil || !delResp.OK {
		t.Fatalf("删除沙箱响应体应为 {\"ok\":true}，实际: %s", delRR.Body.String())
	}
	if len(env.sbx.destroyRecords) != 1 || env.sbx.destroyRecords[0].id != "sbx_admin_01" {
		t.Fatalf("Destroy 调用记录异常: %+v", env.sbx.destroyRecords)
	}

	// 删除不存在或已删除的沙箱应返回 404。
	if rr := env.doJSON(t, http.MethodDelete, "/api/sandboxes/sbx_admin_01", nil, adminCookie, true); rr.Code != http.StatusNotFound {
		t.Fatalf("重复删除已销毁沙箱应返回 404，实际 %d", rr.Code)
	}
	if rr := env.doJSON(t, http.MethodDelete, "/api/sandboxes/sbx_nonexistent", nil, adminCookie, true); rr.Code != http.StatusNotFound {
		t.Fatalf("删除不存在沙箱应返回 404，实际 %d", rr.Code)
	}
}
