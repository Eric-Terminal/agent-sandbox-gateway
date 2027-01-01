// Package web 实现控制面 REST API、安全会话认证以及内置嵌入式开发者控制台前端。
package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/authn"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/netguard"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/telemetry"
)

const (
	sessionCookieName = "asg_session"
	sessionTTL        = 14 * 24 * time.Hour
	maxJSONBodyBytes  = 1 << 20 // 限制控制面请求体为 1 MiB，防止恶意超大载荷占用内存
)

type contextKey string

const userContextKey contextKey = "web_current_user"

// ConsoleServer 承载控制面 API 与嵌入式 Web 控制台服务。
type ConsoleServer struct {
	cfg               config.Config
	repo              store.Repository
	sbx               sandbox.Manager
	vault             *crypto.Vault
	netRouter         netguard.Router
	limiter           *ipRateLimiter
	challenges        *authn.ChallengeStore
	telemetry             atomic.Pointer[telemetry.Collector]
	automationTrigger     func(ctx context.Context, userID int64, automationID string) (*model.AutomationInvocation, error)
	notificationValidator func(provider model.NotificationProvider, rawConfig json.RawMessage) (encryptedJSON, maskedTarget string, err error)
	notificationTester    func(ctx context.Context, userID, channelID int64) error
}

// SetTelemetry 注入运行态遥测采集器，供管理员总览与监控面板读取实时指标。
func (s *ConsoleServer) SetTelemetry(col *telemetry.Collector) {
	s.telemetry.Store(col)
}

// SetAutomationTrigger 注入定时任务立即触发回调，供控制面手动执行按钮复用数据面调度引擎。
func (s *ConsoleServer) SetAutomationTrigger(fn func(ctx context.Context, userID int64, automationID string) (*model.AutomationInvocation, error)) {
	s.automationTrigger = fn
}

// SetNotificationValidator 注入推送渠道配置校验与加密钩子，解耦控制面与具体推送引擎实现。
func (s *ConsoleServer) SetNotificationValidator(fn func(provider model.NotificationProvider, rawConfig json.RawMessage) (encryptedJSON, maskedTarget string, err error)) {
	s.notificationValidator = fn
}

// SetNotificationTester 注入推送渠道连通性测试钩子，供控制台「测试推送」按钮发送真实测试消息。
func (s *ConsoleServer) SetNotificationTester(fn func(ctx context.Context, userID, channelID int64) error) {
	s.notificationTester = fn
}

// NewConsoleServer 组装控制面服务实例。
func NewConsoleServer(
	cfg config.Config,
	repo store.Repository,
	sbx sandbox.Manager,
	vault *crypto.Vault,
	netRouter netguard.Router,
) *ConsoleServer {
	// 对登录与注册接口按客户端 IP 实施防暴力破解限流：每 5 秒补充 1 次，允许短时突发 8 次。
	return &ConsoleServer{
		cfg:        cfg,
		repo:       repo,
		sbx:        sbx,
		vault:      vault,
		netRouter:  netRouter,
		limiter:    newIPRateLimiter(rate.Every(5*time.Second), 8),
		challenges: authn.NewChallengeStore(5 * time.Minute),
	}
}

// RegisterRoutes 将健康检查、控制面 REST API 及嵌入式静态前端注册到指定 ServeMux。
func (s *ConsoleServer) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", s.handleHealthz)

	// 认证与会话接口
	mux.HandleFunc("GET /api/auth/bootstrap", s.handleBootstrap)
	mux.HandleFunc("POST /api/auth/register", s.withCSRF(s.withAuthRateLimit(s.handleRegister)))
	mux.HandleFunc("POST /api/auth/login", s.withCSRF(s.withAuthRateLimit(s.handleLogin)))
	mux.HandleFunc("POST /api/auth/login/2fa", s.withCSRF(s.withAuthRateLimit(s.handleLogin2FA)))
	mux.HandleFunc("POST /api/auth/passkey/login/begin", s.withCSRF(s.withAuthRateLimit(s.handlePasskeyLoginBegin)))
	mux.HandleFunc("POST /api/auth/passkey/login/finish", s.withCSRF(s.withAuthRateLimit(s.handlePasskeyLoginFinish)))
	mux.HandleFunc("POST /api/auth/logout", s.withCSRF(s.handleLogout))
	mux.HandleFunc("POST /api/auth/password", s.withCSRF(s.withAuthenticated(s.handleChangePassword)))
	mux.HandleFunc("GET /api/auth/me", s.withAuthenticated(s.handleMe))

	// 账号安全管理接口（TOTP / WebAuthn Passkey / 2FA / 恢复码）
	mux.HandleFunc("GET /api/auth/security", s.withAuthenticated(s.handleGetSecurity))
	mux.HandleFunc("POST /api/auth/totp/setup", s.withCSRF(s.withAuthenticated(s.handleTOTPSetup)))
	mux.HandleFunc("POST /api/auth/totp/verify", s.withCSRF(s.withAuthenticated(s.handleTOTPVerify)))
	mux.HandleFunc("DELETE /api/auth/totp", s.withCSRF(s.withAuthenticated(s.handleTOTPDelete)))
	mux.HandleFunc("POST /api/auth/passkeys/register/begin", s.withCSRF(s.withAuthenticated(s.handlePasskeyRegisterBegin)))
	mux.HandleFunc("POST /api/auth/passkeys/register/finish", s.withCSRF(s.withAuthenticated(s.handlePasskeyRegisterFinish)))
	mux.HandleFunc("PATCH /api/auth/passkeys/{id}", s.withCSRF(s.withAuthenticated(s.handlePasskeyRename)))
	mux.HandleFunc("DELETE /api/auth/passkeys/{id}", s.withCSRF(s.withAuthenticated(s.handlePasskeyDelete)))
	mux.HandleFunc("POST /api/auth/2fa", s.withCSRF(s.withAuthenticated(s.handleToggle2FA)))
	mux.HandleFunc("POST /api/auth/2fa/recovery-codes", s.withCSRF(s.withAuthenticated(s.handleRegenerateRecoveryCodes)))

	// 已激活用户工作台接口
	mux.HandleFunc("GET /api/channels", s.withActiveUser(s.handleListChannels))
	mux.HandleFunc("POST /api/channels", s.withCSRF(s.withActiveUser(s.handleCreateChannel)))
	mux.HandleFunc("PUT /api/channels/{id}", s.withCSRF(s.withActiveUser(s.handleUpdateChannel)))
	mux.HandleFunc("DELETE /api/channels/{id}", s.withCSRF(s.withActiveUser(s.handleDeleteChannel)))

	mux.HandleFunc("GET /api/keys", s.withActiveUser(s.handleListKeys))
	mux.HandleFunc("POST /api/keys", s.withCSRF(s.withActiveUser(s.handleCreateKey)))
	mux.HandleFunc("PATCH /api/keys/{id}", s.withCSRF(s.withActiveUser(s.handleUpdateKeyLimits)))
	mux.HandleFunc("DELETE /api/keys/{id}", s.withCSRF(s.withActiveUser(s.handleDeleteKey)))

	mux.HandleFunc("GET /api/sandboxes", s.withActiveUser(s.handleListSandboxes))
	mux.HandleFunc("POST /api/sandboxes/{id}/reset", s.withCSRF(s.withActiveUser(s.handleResetSandbox)))
	mux.HandleFunc("DELETE /api/sandboxes/{id}", s.withCSRF(s.withActiveUser(s.handleDeleteSandbox)))
	mux.HandleFunc("GET /api/sandboxes/{id}/files", s.withActiveUser(s.handleListSandboxFiles))
	mux.HandleFunc("POST /api/sandboxes/{id}/files", s.withCSRF(s.withActiveUser(s.handleUploadSandboxFile)))
	mux.HandleFunc("POST /api/sandboxes/{id}/files/preview", s.withCSRF(s.withActiveUser(s.handleCreateSandboxFilePreview)))
	mux.HandleFunc("GET /api/sandboxes/{id}/files/download", s.withActiveUser(s.handleDownloadSandboxFile))
	mux.HandleFunc("DELETE /api/sandboxes/{id}/files", s.withCSRF(s.withActiveUser(s.handleDeleteSandboxFile)))

	mux.HandleFunc("GET /api/sandbox-envs", s.withActiveUser(s.handleListSandboxEnvs))
	mux.HandleFunc("POST /api/sandbox-envs", s.withCSRF(s.withActiveUser(s.handleUpsertSandboxEnv)))
	mux.HandleFunc("DELETE /api/sandbox-envs/{id}", s.withCSRF(s.withActiveUser(s.handleDeleteSandboxEnv)))

	mux.HandleFunc("GET /api/skills", s.withActiveUser(s.handleListSkills))
	mux.HandleFunc("POST /api/skills", s.withCSRF(s.withActiveUser(s.handleCreateSkill)))
	mux.HandleFunc("PUT /api/skills/{id}", s.withCSRF(s.withActiveUser(s.handleUpdateSkill)))
	mux.HandleFunc("DELETE /api/skills/{id}", s.withCSRF(s.withActiveUser(s.handleDeleteSkill)))

	mux.HandleFunc("GET /api/agents", s.withActiveUser(s.handleListAgents))
	mux.HandleFunc("POST /api/agents", s.withCSRF(s.withActiveUser(s.handleCreateAgent)))
	mux.HandleFunc("PUT /api/agents/{id}", s.withCSRF(s.withActiveUser(s.handleUpdateAgent)))
	mux.HandleFunc("DELETE /api/agents/{id}", s.withCSRF(s.withActiveUser(s.handleDeleteAgent)))

	mux.HandleFunc("GET /api/automations", s.withActiveUser(s.handleListAutomations))
	mux.HandleFunc("POST /api/automations", s.withCSRF(s.withActiveUser(s.handleCreateAutomation)))
	mux.HandleFunc("PATCH /api/automations/{id}", s.withCSRF(s.withActiveUser(s.handleUpdateAutomation)))
	mux.HandleFunc("DELETE /api/automations/{id}", s.withCSRF(s.withActiveUser(s.handleDeleteAutomation)))
	mux.HandleFunc("POST /api/automations/{id}/invoke", s.withCSRF(s.withActiveUser(s.handleInvokeAutomation)))
	mux.HandleFunc("GET /api/automations/{id}/invocations", s.withActiveUser(s.handleListAutomationInvocations))

	mux.HandleFunc("GET /api/notifications", s.withActiveUser(s.handleListNotifications))
	mux.HandleFunc("POST /api/notifications", s.withCSRF(s.withActiveUser(s.handleCreateNotification)))
	mux.HandleFunc("PUT /api/notifications/{id}", s.withCSRF(s.withActiveUser(s.handleUpdateNotification)))
	mux.HandleFunc("DELETE /api/notifications/{id}", s.withCSRF(s.withActiveUser(s.handleDeleteNotification)))
	mux.HandleFunc("POST /api/notifications/{id}/test", s.withCSRF(s.withActiveUser(s.handleTestNotification)))

	// 管理员用户、激活码与系统监控接口
	mux.HandleFunc("GET /api/admin/overview", s.withAdmin(s.handleAdminOverview))
	mux.HandleFunc("GET /api/admin/sandboxes", s.withAdmin(s.handleAdminListSandboxes))
	mux.HandleFunc("POST /api/admin/sandboxes/{id}/stop", s.withCSRF(s.withAdmin(s.handleAdminStopSandbox)))
	mux.HandleFunc("DELETE /api/admin/sandboxes/{id}", s.withCSRF(s.withAdmin(s.handleAdminDeleteSandbox)))
	mux.HandleFunc("GET /api/admin/invites", s.withAdmin(s.handleAdminListInvites))
	mux.HandleFunc("POST /api/admin/invites", s.withCSRF(s.withAdmin(s.handleAdminCreateInvite)))
	mux.HandleFunc("DELETE /api/admin/invites/{id}", s.withCSRF(s.withAdmin(s.handleAdminDeleteInvite)))
	mux.HandleFunc("GET /api/admin/users", s.withAdmin(s.handleAdminListUsers))
	mux.HandleFunc("PATCH /api/admin/users/{id}", s.withCSRF(s.withAdmin(s.handleAdminUpdateUser)))
	mux.HandleFunc("POST /api/admin/users/{id}/password", s.withCSRF(s.withAdmin(s.handleAdminResetUserPassword)))
	mux.HandleFunc("POST /api/admin/users/{id}/reset-2fa", s.withCSRF(s.withAdmin(s.handleAdminResetUser2FA)))

	// 嵌入式前端静态资源
	s.registerStaticRoutes(mux)
}

func (s *ConsoleServer) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"time":   time.Now().UTC().Format(time.RFC3339),
	})
}

// withCSRF 对状态修改接口强制执行自定义请求头校验与同源 Origin 核验，抵御跨站请求伪造。
func (s *ConsoleServer) withCSRF(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Requested-With") != "XMLHttpRequest" {
			writeError(w, http.StatusForbidden, "安全校验失败：缺少必需的防 CSRF 请求头")
			return
		}
		if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
			if !originMatchesHost(origin, r) {
				writeError(w, http.StatusForbidden, "安全校验失败：请求来源与当前站点不匹配")
				return
			}
		}
		next(w, r)
	}
}

func originMatchesHost(origin string, r *http.Request) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	originHost := strings.ToLower(u.Host)
	if strings.EqualFold(originHost, r.Host) {
		return true
	}
	if fwdHost := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); fwdHost != "" {
		first := strings.TrimSpace(strings.Split(fwdHost, ",")[0])
		if strings.EqualFold(originHost, first) {
			return true
		}
	}
	return false
}

// withAuthRateLimit 限制单个客户端 IP 访问登录与注册接口的频率。
func (s *ConsoleServer) withAuthRateLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := extractClientIP(r)
		if !s.limiter.allow(ip) {
			writeError(w, http.StatusTooManyRequests, "操作过于频繁，请稍后再试")
			return
		}
		next(w, r)
	}
}

// withAuthenticated 校验有效 Web 登录会话并将当前用户写入请求上下文。
func (s *ConsoleServer) withAuthenticated(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, err := s.authenticateRequest(r)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "登录状态已失效，请重新登录")
			return
		}
		if user.Status == model.StatusDisabled {
			writeError(w, http.StatusForbidden, "当前账号已被管理员禁用")
			return
		}
		ctx := context.WithValue(r.Context(), userContextKey, user)
		next(w, r.WithContext(ctx))
	}
}

// withActiveUser 要求已登录且账号状态为 active，拦截非激活账号访问业务接口。
func (s *ConsoleServer) withActiveUser(next http.HandlerFunc) http.HandlerFunc {
	return s.withAuthenticated(func(w http.ResponseWriter, r *http.Request) {
		user := currentUser(r.Context())
		if user.Status != model.StatusActive {
			writeError(w, http.StatusForbidden, "账号未处于激活状态，无法访问此接口")
			return
		}
		next(w, r)
	})
}

// withAdmin 要求已激活的管理员账号。
func (s *ConsoleServer) withAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.withActiveUser(func(w http.ResponseWriter, r *http.Request) {
		user := currentUser(r.Context())
		if user.Role != model.RoleAdmin {
			writeError(w, http.StatusForbidden, "仅管理员可执行此操作")
			return
		}
		next(w, r)
	})
}

func (s *ConsoleServer) authenticateRequest(r *http.Request) (*model.User, error) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		return nil, store.ErrUnauthorized
	}
	tokenHash := crypto.HashToken(cookie.Value)
	return s.repo.GetUserByWebSession(r.Context(), tokenHash, time.Now())
}

func currentUser(ctx context.Context) *model.User {
	u, _ := ctx.Value(userContextKey).(*model.User)
	return u
}

func (s *ConsoleServer) resolvePublicBaseURL(r *http.Request) string {
	configured := strings.TrimRight(strings.TrimSpace(s.cfg.PublicBaseURL), "/")
	if configured != "" {
		return configured
	}
	scheme := "http"
	if isHTTPSRequest(r) {
		scheme = "https"
	}
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host != "" {
		host = strings.TrimSpace(strings.Split(host, ",")[0])
	} else {
		host = r.Host
	}
	if host == "" {
		return ""
	}
	return scheme + "://" + host
}

func isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		return true
	}
	if strings.Contains(strings.ToLower(r.Header.Get("CF-Visitor")), `"scheme":"https"`) {
		return true
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("请求体不能为空")
		}
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return errors.New("请求体超过允许的最大尺寸")
		}
		return errors.New("请求 JSON 格式无效")
	}
	return nil
}

func parsePathID(r *http.Request) (int64, error) {
	raw := strings.TrimSpace(r.PathValue("id"))
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("无效的资源 ID")
	}
	return id, nil
}

func extractClientIP(r *http.Request) string {
	if ip := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); ip != "" {
		return ip
	}
	if ip := strings.TrimSpace(r.Header.Get("X-Real-IP")); ip != "" {
		return ip
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if first != "" {
			return first
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

type ipLimiterEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// ipRateLimiter 维护按客户端 IP 隔离的令牌桶，定期清理久未访问的条目以控制内存占用。
type ipRateLimiter struct {
	mu      sync.Mutex
	entries map[string]*ipLimiterEntry
	r       rate.Limit
	burst   int
}

func newIPRateLimiter(r rate.Limit, burst int) *ipRateLimiter {
	return &ipRateLimiter{
		entries: make(map[string]*ipLimiterEntry),
		r:       r,
		burst:   burst,
	}
}

func (l *ipRateLimiter) allow(ip string) bool {
	if ip == "" {
		ip = "unknown"
	}
	now := time.Now()

	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.entries) > 2048 {
		for k, entry := range l.entries {
			if now.Sub(entry.lastSeen) > 15*time.Minute {
				delete(l.entries, k)
			}
		}
	}

	entry, ok := l.entries[ip]
	if !ok {
		entry = &ipLimiterEntry{
			limiter:  rate.NewLimiter(l.r, l.burst),
			lastSeen: now,
		}
		l.entries[ip] = entry
	} else {
		entry.lastSeen = now
	}
	return entry.limiter.Allow()
}
