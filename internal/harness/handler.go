// Package harness 实现 OpenAI 兼容的双协议 Agent 网关引擎（/v1/chat/completions、/v1/responses、/v1/models 与 /artifacts）。
package harness

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/netguard"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

// Server 聚合数据面协议处理所需的配置、存储、沙箱调度、密钥库与安全出站路由。
type Server struct {
	cfg       config.Config
	repo      store.Repository
	sbx       sandbox.Manager
	vault     *crypto.Vault
	netRouter netguard.Router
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
		cfg:       cfg,
		repo:      repo,
		sbx:       sbx,
		vault:     vault,
		netRouter: netRouter,
	}
}

// RegisterRoutes 在指定的 ServeMux 上注册 OpenAI 数据面与短效产物下载路由，并统一附加 CORS 支持。
func (s *Server) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/chat/completions", withCORS(s.handleChatCompletions))
	mux.HandleFunc("OPTIONS /v1/chat/completions", withCORS(nil))

	mux.HandleFunc("POST /v1/responses", withCORS(s.handleResponses))
	mux.HandleFunc("OPTIONS /v1/responses", withCORS(nil))

	mux.HandleFunc("GET /v1/models", withCORS(s.handleModels))
	mux.HandleFunc("OPTIONS /v1/models", withCORS(nil))

	mux.HandleFunc("GET /artifacts/{token}/{path...}", withCORS(s.handleArtifactDownload))
	mux.HandleFunc("OPTIONS /artifacts/{token}/{path...}", withCORS(nil))
}

// withCORS 允许各类浏览器端与桌面端聊天客户端跨域调用数据面接口。
func withCORS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key, X-Sandbox-ID, X-Sandbox-Env, Accept")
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

// handleModels 使用当前网关 Key 绑定的上游渠道 BaseURL 与明文密钥，经安全出站路由器透明代理上游 /models。
func (s *Server) handleModels(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}

	targetURL := buildUpstreamURL(auth.Channel.BaseURL, "/models")
	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, targetURL, nil)
	if err != nil {
		writeOpenAIError(w, http.StatusBadGateway, "upstream_error", "invalid_upstream_url", "构造上游模型列表请求失败: "+err.Error())
		return
	}
	upReq.Header.Set("Authorization", "Bearer "+auth.PlainUpstreamAPIKey)
	upReq.Header.Set("Accept", "application/json")

	client := s.netRouter.NewSafeHTTPClient(30 * time.Second)
	resp, err := client.Do(upReq)
	if err != nil {
		writeOpenAIError(w, http.StatusBadGateway, "upstream_error", "upstream_unreachable", "请求上游模型列表失败: "+err.Error())
		return
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	} else {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 16*1024*1024))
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
