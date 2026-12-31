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

func TestConsoleFullWorkflow(t *testing.T) {
	env := newTestEnv(t)

	// 1. 第 1 个注册用户自动成为 admin + active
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

	// 2. 第 2 个注册用户自动成为 user + pending，被拦截访问业务与管理员接口
	regFriend := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username": "alice",
		"password": "AlicePassword123!",
	}, nil, true)
	if regFriend.Code != http.StatusCreated {
		t.Fatalf("第二个用户注册期望 201，实际 %d: %s", regFriend.Code, regFriend.Body.String())
	}
	friendCookie := findSessionCookie(t, regFriend)

	var friendResp struct {
		User model.User `json:"user"`
	}
	if err := json.Unmarshal(regFriend.Body.Bytes(), &friendResp); err != nil {
		t.Fatalf("解析第二个用户响应失败: %v", err)
	}
	if friendResp.User.Role != model.RoleUser || friendResp.User.Status != model.StatusPending {
		t.Fatalf("第二个用户应为 user+pending，实际 role=%s status=%s", friendResp.User.Role, friendResp.User.Status)
	}

	// 待审批用户尝试创建渠道、签发密钥、访问管理员用户列表均应返回 403
	if rr := env.doJSON(t, http.MethodPost, "/api/channels", map[string]string{
		"name":     "OpenAI",
		"base_url": "https://api.openai.com/v1",
		"api_key":  "sk-test-1234567890",
	}, friendCookie, true); rr.Code != http.StatusForbidden {
		t.Fatalf("pending 用户创建渠道应返回 403，实际 %d", rr.Code)
	}
	if rr := env.doJSON(t, http.MethodPost, "/api/keys", map[string]any{
		"name":       "My Client",
		"channel_id": 1,
	}, friendCookie, true); rr.Code != http.StatusForbidden {
		t.Fatalf("pending 用户签发密钥应返回 403，实际 %d", rr.Code)
	}
	if rr := env.doJSON(t, http.MethodGet, "/api/admin/users", nil, friendCookie, false); rr.Code != http.StatusForbidden {
		t.Fatalf("pending 用户访问管理员列表应返回 403，实际 %d", rr.Code)
	}

	// 3. 管理员查看列表（pending 置顶），激活朋友账号并将配额改为 5
	listUsersRR := env.doJSON(t, http.MethodGet, "/api/admin/users", nil, adminCookie, false)
	if listUsersRR.Code != http.StatusOK {
		t.Fatalf("管理员获取用户列表失败: %d %s", listUsersRR.Code, listUsersRR.Body.String())
	}
	var usersList struct {
		Users []model.User `json:"users"`
	}
	if err := json.Unmarshal(listUsersRR.Body.Bytes(), &usersList); err != nil {
		t.Fatalf("解析用户列表失败: %v", err)
	}
	if len(usersList.Users) != 2 || usersList.Users[0].Username != "alice" || usersList.Users[0].Status != model.StatusPending {
		t.Fatalf("待审批用户未置顶排序: %+v", usersList.Users)
	}

	// 管理员不允许将自己禁用
	if rr := env.doJSON(t, http.MethodPatch, "/api/admin/users/1", map[string]any{
		"status": "disabled",
	}, adminCookie, true); rr.Code != http.StatusBadRequest {
		t.Fatalf("管理员禁用自己应返回 400，实际 %d", rr.Code)
	}

	// 管理员激活 alice 并将最大并发沙箱配额改为 5
	approveRR := env.doJSON(t, http.MethodPatch, "/api/admin/users/2", map[string]any{
		"status":                   "active",
		"max_concurrent_sandboxes": 5,
	}, adminCookie, true)
	if approveRR.Code != http.StatusOK {
		t.Fatalf("管理员激活用户失败: %d %s", approveRR.Code, approveRR.Body.String())
	}
	var approved struct {
		User model.User `json:"user"`
	}
	if err := json.Unmarshal(approveRR.Body.Bytes(), &approved); err != nil {
		t.Fatalf("解析审批结果失败: %v", err)
	}
	if approved.User.Status != model.StatusActive || approved.User.MaxConcurrentSandboxes != 5 {
		t.Fatalf("审批结果不符: status=%s quota=%d", approved.User.Status, approved.User.MaxConcurrentSandboxes)
	}

	// 激活后普通用户仍然不能访问管理员接口
	if rr := env.doJSON(t, http.MethodGet, "/api/admin/users", nil, friendCookie, false); rr.Code != http.StatusForbidden {
		t.Fatalf("普通激活用户访问管理员接口应返回 403，实际 %d", rr.Code)
	}

	// 4. 朋友添加内网 SSRF 上游 URL 被拒 (400)，添加合法上游成功且返回脱敏 Key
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
		t.Fatalf("创建合法上游渠道失败: %d %s", createChRR.Code, createChRR.Body.String())
	}

	listChRR := env.doJSON(t, http.MethodGet, "/api/channels", nil, friendCookie, false)
	if listChRR.Code != http.StatusOK {
		t.Fatalf("获取上游渠道列表失败: %d", listChRR.Code)
	}
	if strings.Contains(listChRR.Body.String(), origKey) {
		t.Fatalf("渠道列表响应绝不能泄露明文上游 API Key")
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

	// 编辑渠道时留空 api_key，应保留原加密密文不变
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
	decrypted, err := env.vault.DecryptString(storedAfter.EncryptedAPIKey)
	if err != nil || decrypted != origKey {
		t.Fatalf("解密校验原上游密钥失败: err=%v got=%q", err, decrypted)
	}

	// 5. 朋友签发 ek_ 密钥拿到一次性明文，列表查询不再暴露明文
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
	if listKeysRR.Code != http.StatusOK {
		t.Fatalf("列出密钥失败: %d", listKeysRR.Code)
	}
	if strings.Contains(listKeysRR.Body.String(), keyResp.PlainKey) {
		t.Fatalf("密钥列表接口绝不能再次暴露完整明文密钥")
	}
	var keysList struct {
		Keys []model.GatewayKey `json:"keys"`
	}
	if err := json.Unmarshal(listKeysRR.Body.Bytes(), &keysList); err != nil {
		t.Fatalf("解析密钥列表失败: %v", err)
	}
	if len(keysList.Keys) != 1 || keysList.Keys[0].ChannelName != "OpenAI Updated" {
		t.Fatalf("密钥列表内容异常: %+v", keysList.Keys)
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
	if len(env.sbx.resetRecords) != 1 || !env.sbx.resetRecords[0].wipe {
		t.Fatalf("沙箱重置记录不符合预期: %+v", env.sbx.resetRecords)
	}

	// 6. 防 CSRF 拦截 + 静态首页与资源检查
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

	// 管理员禁用 alice 后，其现有会话立即被吊销踢下线
	disableRR := env.doJSON(t, http.MethodPatch, "/api/admin/users/2", map[string]any{
		"status": "disabled",
	}, adminCookie, true)
	if disableRR.Code != http.StatusOK {
		t.Fatalf("禁用用户失败: %d %s", disableRR.Code, disableRR.Body.String())
	}
	if meRR := env.doJSON(t, http.MethodGet, "/api/auth/me", nil, friendCookie, false); meRR.Code != http.StatusUnauthorized {
		t.Fatalf("被禁用用户原会话应失效返回 401，实际 %d", meRR.Code)
	}

	// 静态首页 `/`、样式表与健康检查正常返回
	homeReq := httptest.NewRequest(http.MethodGet, "/", nil)
	homeRR := httptest.NewRecorder()
	env.mux.ServeHTTP(homeRR, homeReq)
	if homeRR.Code != http.StatusOK || !strings.Contains(homeRR.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("首页响应异常: code=%d ct=%s", homeRR.Code, homeRR.Header().Get("Content-Type"))
	}
	if !strings.Contains(homeRR.Body.String(), "Sandbox Gateway") {
		t.Fatalf("首页 HTML 内容缺失控制台标题")
	}

	cssRR := httptest.NewRecorder()
	env.mux.ServeHTTP(cssRR, httptest.NewRequest(http.MethodGet, "/static/style.css", nil))
	if cssRR.Code != http.StatusOK {
		t.Fatalf("静态样式表返回状态码异常: %d", cssRR.Code)
	}

	healthRR := httptest.NewRecorder()
	env.mux.ServeHTTP(healthRR, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if healthRR.Code != http.StatusOK {
		t.Fatalf("健康检查接口返回状态码异常: %d", healthRR.Code)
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

	// 注册第 1 个用户（自动成为 active 管理员）
	regAdmin := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username": "env_admin",
		"password": "AdminPassword123!",
	}, nil, true)
	if regAdmin.Code != http.StatusCreated {
		t.Fatalf("注册首个用户失败: %d %s", regAdmin.Code, regAdmin.Body.String())
	}
	adminCookie := findSessionCookie(t, regAdmin)

	// 注册第 2 个用户（默认 pending 未激活）
	regPending := env.doJSON(t, http.MethodPost, "/api/auth/register", map[string]string{
		"username": "pending_bob",
		"password": "BobPassword123!",
	}, nil, true)
	if regPending.Code != http.StatusCreated {
		t.Fatalf("注册待审批用户失败: %d %s", regPending.Code, regPending.Body.String())
	}
	pendingCookie := findSessionCookie(t, regPending)

	// 1. 未激活 (pending) 用户调用 POST/GET /api/sandbox-envs 均应返回 403
	pendingPost := env.doJSON(t, http.MethodPost, "/api/sandbox-envs", map[string]string{
		"key":         "GITHUB_TOKEN",
		"value":       "ghp_secret_1234567890",
		"description": "只读令牌",
	}, pendingCookie, true)
	if pendingPost.Code != http.StatusForbidden {
		t.Fatalf("pending 用户添加环境变量应返回 403，实际 %d: %s", pendingPost.Code, pendingPost.Body.String())
	}
	pendingGet := env.doJSON(t, http.MethodGet, "/api/sandbox-envs", nil, pendingCookie, false)
	if pendingGet.Code != http.StatusForbidden {
		t.Fatalf("pending 用户查询环境变量应返回 403，实际 %d", pendingGet.Code)
	}

	// 缺少 CSRF 头写操作应返回 403
	noCSRF := env.doJSON(t, http.MethodPost, "/api/sandbox-envs", map[string]string{
		"key":   "GITHUB_TOKEN",
		"value": "ghp_secret_1234567890",
	}, adminCookie, false)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("缺少防 CSRF 请求头应返回 403，实际 %d", noCSRF.Code)
	}

	// 2. 已激活用户添加保留变量或非法键名应被 400 拦截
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

	// 3. 添加合法变量 GITHUB_TOKEN 成功，列表仅返回脱敏掩码且不含明文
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

	// 4. 再次 POST 同名 GITHUB_TOKEN 幂等覆盖更新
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

	// 5. 数量上限校验：填满上限后禁止新增，但允许覆盖已有键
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

	// 6. 删除不存在的环境变量返回 404，删除本人 GITHUB_TOKEN 成功移除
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

	// 验证新增的前端模块化脚本可被嵌入并正常访问
	jsRR := httptest.NewRecorder()
	env.mux.ServeHTTP(jsRR, httptest.NewRequest(http.MethodGet, "/static/envs.js", nil))
	if jsRR.Code != http.StatusOK {
		t.Fatalf("静态脚本 /static/envs.js 返回状态码异常: %d", jsRR.Code)
	}
}
