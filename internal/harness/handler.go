// Package harness 实现 OpenAI 兼容的双协议 Agent 网关引擎（/v1/chat/completions、/v1/responses、/v1/models 与 /artifacts）。
package harness

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/netguard"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/telemetry"
)

// AutomationNotifyFunc 定义定时任务执行完成或失败后的主动消息推送回调函数签名。
type AutomationNotifyFunc func(ctx context.Context, auto model.AgentAutomation, inv model.AutomationInvocation)

// Server 聚合数据面协议处理所需的配置、存储、沙箱调度、密钥库、安全出站路由与异步任务管理器。
type Server struct {
	cfg       config.Config
	repo      store.Repository
	sbx       sandbox.Manager
	vault     *crypto.Vault
	netRouter netguard.Router

	bgMu               sync.Mutex
	bgCancels          map[string]context.CancelFunc
	bgWg               sync.WaitGroup
	autoMu             sync.Mutex
	runningAutos       map[string]bool
	sessions           *sessionHub
	telemetry          atomic.Pointer[telemetry.Collector]
	automationNotifier atomic.Pointer[AutomationNotifyFunc]
}

// SetAutomationNotifier 注入定时任务执行完成或失败后的主动推送回调钩子。
func (s *Server) SetAutomationNotifier(fn func(ctx context.Context, auto model.AgentAutomation, inv model.AutomationInvocation)) {
	if fn == nil {
		s.automationNotifier.Store(nil)
		return
	}
	wrapped := AutomationNotifyFunc(fn)
	s.automationNotifier.Store(&wrapped)
}

// NewServer 构造数据面协议引擎并对缺失的 Harness 阈值配置应用安全默认值。
func NewServer(
	cfg config.Config,
	repo store.Repository,
	sbx sandbox.Manager,
	vault *crypto.Vault,
	netRouter netguard.Router,
) *Server {
	if cfg.Harness.MaxToolSteps <= 0 {
		cfg.Harness.MaxToolSteps = 25
	}
	if cfg.Harness.MaxToolOutputBytes <= 0 {
		cfg.Harness.MaxToolOutputBytes = 32 * 1024
	}
	if cfg.Harness.DefaultCmdTimeoutMS <= 0 {
		cfg.Harness.DefaultCmdTimeoutMS = 30000
	}
	if cfg.Harness.MaxCmdTimeoutMS <= 0 {
		cfg.Harness.MaxCmdTimeoutMS = 300000
	}
	if cfg.Harness.ArtifactTTLSeconds <= 0 {
		cfg.Harness.ArtifactTTLSeconds = 3600
	}
	if cfg.Harness.SSEHeartbeatSeconds <= 0 {
		cfg.Harness.SSEHeartbeatSeconds = 5
	}
	cfg.PublicBaseURL = strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")

	return &Server{
		cfg:          cfg,
		repo:         repo,
		sbx:          sbx,
		vault:        vault,
		netRouter:    netRouter,
		bgCancels:    make(map[string]context.CancelFunc),
		runningAutos: make(map[string]bool),
		sessions:     newSessionHub(),
	}
}

// Close 优雅取消所有后台异步响应与 Agent 会话协程，并等待它们安全退出。
func (s *Server) Close() {
	s.bgMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(s.bgCancels))
	for _, fn := range s.bgCancels {
		if fn != nil {
			cancels = append(cancels, fn)
		}
	}
	s.bgCancels = make(map[string]context.CancelFunc)
	s.bgMu.Unlock()

	for _, fn := range cancels {
		fn()
	}
	if s.sessions != nil {
		s.sessions.cancelAll()
	}
	s.bgWg.Wait()
}

// RegisterRoutes 在指定的 ServeMux 上注册 OpenAI 数据面、Files/Containers、Agents/Skills、异步会话与短效产物下载路由。
func (s *Server) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/chat/completions", withCORS(s.handleChatCompletions))
	mux.HandleFunc("OPTIONS /v1/chat/completions", withCORS(nil))

	// 原生 Anthropic Messages API
	mux.HandleFunc("POST /v1/messages", withCORS(s.handleAnthropicMessages))
	mux.HandleFunc("OPTIONS /v1/messages", withCORS(nil))

	mux.HandleFunc("POST /v1/responses", withCORS(s.handleResponses))
	mux.HandleFunc("OPTIONS /v1/responses", withCORS(nil))
	mux.HandleFunc("GET /v1/responses/{id}", withCORS(s.handleResponsesGet))
	mux.HandleFunc("OPTIONS /v1/responses/{id}", withCORS(nil))
	mux.HandleFunc("POST /v1/responses/{id}/cancel", withCORS(s.handleResponsesCancel))
	mux.HandleFunc("OPTIONS /v1/responses/{id}/cancel", withCORS(nil))

	mux.HandleFunc("GET /v1/models", withCORS(s.handleModels))
	mux.HandleFunc("OPTIONS /v1/models", withCORS(nil))

	// OpenAI Files API
	mux.HandleFunc("POST /v1/files", withCORS(s.handleFilesUpload))
	mux.HandleFunc("GET /v1/files", withCORS(s.handleFilesList))
	mux.HandleFunc("OPTIONS /v1/files", withCORS(nil))
	mux.HandleFunc("GET /v1/files/{id}", withCORS(s.handleFilesGet))
	mux.HandleFunc("DELETE /v1/files/{id}", withCORS(s.handleFilesDelete))
	mux.HandleFunc("OPTIONS /v1/files/{id}", withCORS(nil))
	mux.HandleFunc("GET /v1/files/{id}/content", withCORS(s.handleFilesContent))
	mux.HandleFunc("OPTIONS /v1/files/{id}/content", withCORS(nil))

	// OpenAI Containers API
	mux.HandleFunc("POST /v1/containers", withCORS(s.handleContainersCreate))
	mux.HandleFunc("GET /v1/containers", withCORS(s.handleContainersList))
	mux.HandleFunc("OPTIONS /v1/containers", withCORS(nil))
	mux.HandleFunc("GET /v1/containers/{id}", withCORS(s.handleContainersGet))
	mux.HandleFunc("DELETE /v1/containers/{id}", withCORS(s.handleContainersDelete))
	mux.HandleFunc("OPTIONS /v1/containers/{id}", withCORS(nil))
	mux.HandleFunc("POST /v1/containers/{id}/files", withCORS(s.handleContainerFilesUpload))
	mux.HandleFunc("GET /v1/containers/{id}/files", withCORS(s.handleContainerFilesList))
	mux.HandleFunc("DELETE /v1/containers/{id}/files", withCORS(s.handleContainerFilesDelete))
	mux.HandleFunc("OPTIONS /v1/containers/{id}/files", withCORS(nil))
	mux.HandleFunc("GET /v1/containers/{id}/files/content", withCORS(s.handleContainerFilesContent))
	mux.HandleFunc("OPTIONS /v1/containers/{id}/files/content", withCORS(nil))

	// Skills & Agent Profiles API
	mux.HandleFunc("GET /v1/skills", withCORS(s.handleSkillsList))
	mux.HandleFunc("POST /v1/skills", withCORS(s.handleSkillsCreate))
	mux.HandleFunc("OPTIONS /v1/skills", withCORS(nil))
	mux.HandleFunc("GET /v1/skills/{id}", withCORS(s.handleSkillsGet))
	mux.HandleFunc("PUT /v1/skills/{id}", withCORS(s.handleSkillsUpdate))
	mux.HandleFunc("DELETE /v1/skills/{id}", withCORS(s.handleSkillsDelete))
	mux.HandleFunc("OPTIONS /v1/skills/{id}", withCORS(nil))

	mux.HandleFunc("GET /v1/agents", withCORS(s.handleAgentsList))
	mux.HandleFunc("POST /v1/agents", withCORS(s.handleAgentsCreate))
	mux.HandleFunc("OPTIONS /v1/agents", withCORS(nil))
	mux.HandleFunc("GET /v1/agents/{id}", withCORS(s.handleAgentsGet))
	mux.HandleFunc("PUT /v1/agents/{id}", withCORS(s.handleAgentsUpdate))
	mux.HandleFunc("DELETE /v1/agents/{id}", withCORS(s.handleAgentsDelete))
	mux.HandleFunc("OPTIONS /v1/agents/{id}", withCORS(nil))

	// OpenAI Agents Sessions 异步会话 API
	mux.HandleFunc("POST /v1/agents/sessions", withCORS(s.handleAgentSessionsCreate))
	mux.HandleFunc("GET /v1/agents/sessions", withCORS(s.handleAgentSessionsList))
	mux.HandleFunc("OPTIONS /v1/agents/sessions", withCORS(nil))
	mux.HandleFunc("GET /v1/agents/sessions/{id}", withCORS(s.handleAgentSessionsGet))
	mux.HandleFunc("DELETE /v1/agents/sessions/{id}", withCORS(s.handleAgentSessionsDelete))
	mux.HandleFunc("OPTIONS /v1/agents/sessions/{id}", withCORS(nil))
	mux.HandleFunc("POST /v1/agents/sessions/{id}/events", withCORS(s.handleAgentSessionEventsPost))
	mux.HandleFunc("GET /v1/agents/sessions/{id}/events", withCORS(s.handleAgentSessionEventsGet))
	mux.HandleFunc("OPTIONS /v1/agents/sessions/{id}/events", withCORS(nil))

	// OpenAI Agents Automations 定时与预约自启动任务 API
	mux.HandleFunc("GET /v1/agents/automations", withCORS(s.handleAgentAutomationsList))
	mux.HandleFunc("POST /v1/agents/automations", withCORS(s.handleAgentAutomationsCreate))
	mux.HandleFunc("OPTIONS /v1/agents/automations", withCORS(nil))
	mux.HandleFunc("GET /v1/agents/automations/{id}", withCORS(s.handleAgentAutomationsGet))
	mux.HandleFunc("PATCH /v1/agents/automations/{id}", withCORS(s.handleAgentAutomationsUpdate))
	mux.HandleFunc("PUT /v1/agents/automations/{id}", withCORS(s.handleAgentAutomationsUpdate))
	mux.HandleFunc("DELETE /v1/agents/automations/{id}", withCORS(s.handleAgentAutomationsDelete))
	mux.HandleFunc("OPTIONS /v1/agents/automations/{id}", withCORS(nil))
	mux.HandleFunc("POST /v1/agents/automations/{id}/invocations", withCORS(s.handleAgentAutomationInvocationsCreate))
	mux.HandleFunc("GET /v1/agents/automations/{id}/invocations", withCORS(s.handleAgentAutomationInvocationsList))
	mux.HandleFunc("OPTIONS /v1/agents/automations/{id}/invocations", withCORS(nil))

	mux.HandleFunc("GET /artifacts/{token}/{path...}", withCORS(s.handleArtifactDownload))
	mux.HandleFunc("OPTIONS /artifacts/{token}/{path...}", withCORS(nil))
	mux.HandleFunc("GET /preview/{token}/{path...}", withCORS(s.handleArtifactPreview))
	mux.HandleFunc("OPTIONS /preview/{token}/{path...}", withCORS(nil))
}

// withCORS 允许各类浏览器端与桌面端聊天客户端跨域调用数据面接口。
func withCORS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key, Anthropic-Version, X-Sandbox-ID, X-Sandbox-Env, Accept, Last-Event-ID")
		w.Header().Set("Access-Control-Expose-Headers", "X-Sandbox-ID")
		w.Header().Set("Access-Control-Max-Age", "86400")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if next != nil {
			next(w, r)
		}
	}
}

// handleModels 代理上游 /models 并将当前用户的 Agent 蓝图合并为可选模型条目返回。
func (s *Server) handleModels(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	s.serveModelsWithAgents(w, r, auth)
}

// openAIErrorEnvelope 为标准 OpenAI API 错误响应包装格式。
type openAIErrorEnvelope struct {
	Error openAIErrorBody `json:"error"`
}

type openAIErrorBody struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Code    string `json:"code,omitempty"`
}

func writeOpenAIError(w http.ResponseWriter, status int, errType, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(openAIErrorEnvelope{
		Error: openAIErrorBody{
			Message: message,
			Type:    errType,
			Code:    code,
		},
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// resolvePublicBaseURL 优先返回配置中显式指定的 PublicBaseURL；若未配置则按反向代理头与请求 Host 动态推导，保证各类部署拓扑开箱即用。
func (s *Server) resolvePublicBaseURL(r *http.Request) string {
	if s.cfg.PublicBaseURL != "" {
		return s.cfg.PublicBaseURL
	}
	if r == nil {
		return ""
	}
	host := strings.TrimSpace(firstCSVValue(r.Header.Get("X-Forwarded-Host")))
	if host == "" {
		host = strings.TrimSpace(r.Host)
	}
	if host == "" {
		return ""
	}
	scheme := strings.ToLower(strings.TrimSpace(firstCSVValue(r.Header.Get("X-Forwarded-Proto"))))
	if scheme != "http" && scheme != "https" {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	return scheme + "://" + host
}

func firstCSVValue(v string) string {
	if idx := strings.IndexByte(v, ','); idx >= 0 {
		return v[:idx]
	}
	return v
}
