package harness

import (
	"errors"
	"net/http"
	"strings"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

// authError 封装鉴权阶段需要返回给客户端的结构化 HTTP 错误信息。
type authError struct {
	Status  int
	Type    string
	Code    string
	Message string
}

// extractCredential 依次从 Authorization: Bearer 与 x-api-key 请求头提取凭证。
func extractCredential(r *http.Request) string {
	authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "Bearer ") {
		if token := strings.TrimSpace(authHeader[7:]); token != "" {
			return token
		}
	}
	if apiKey := strings.TrimSpace(r.Header.Get("X-API-Key")); apiKey != "" {
		return apiKey
	}
	return ""
}

// authenticate 校验网关 Bearer Key、账号激活状态并解析内存态上游 API Key。
// 支持两种模式：
//  1. 面板托管模式：ek_xxxx（使用 AES-256-GCM 解密渠道存储的上游 Key）；
//  2. 复合覆盖模式：ek_xxxx:sk-override（保留渠道 BaseURL，仅本次请求在内存覆盖上游 Key，绝不落盘或进入沙箱）。
func (s *Server) authenticate(r *http.Request) (*model.ResolvedAuth, *authError) {
	raw := extractCredential(r)
	if raw == "" {
		return nil, &authError{
			Status:  http.StatusUnauthorized,
			Type:    "authentication_error",
			Code:    "missing_api_key",
			Message: "缺少有效的 API Key 凭证",
		}
	}

	ekKey := raw
	overrideKey := ""
	if idx := strings.IndexByte(raw, ':'); idx >= 0 {
		ekKey = strings.TrimSpace(raw[:idx])
		overrideKey = strings.TrimSpace(raw[idx+1:])
	}
	if ekKey == "" {
		return nil, &authError{
			Status:  http.StatusUnauthorized,
			Type:    "authentication_error",
			Code:    "invalid_api_key",
			Message: "网关 API Key 格式无效",
		}
	}

	keyHash := crypto.HashToken(ekKey)
	user, channel, keyID, err := s.repo.LookupGatewayKey(r.Context(), keyHash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrUnauthorized) {
			return nil, &authError{
				Status:  http.StatusUnauthorized,
				Type:    "authentication_error",
				Code:    "invalid_api_key",
				Message: "无效的网关 API Key",
			}
		}
		return nil, &authError{
			Status:  http.StatusInternalServerError,
			Type:    "server_error",
			Code:    "auth_lookup_failed",
			Message: "查询凭证信息失败: " + err.Error(),
		}
	}

	switch user.Status {
	case model.StatusActive:
		// 正常放行
	case model.StatusPending:
		return nil, &authError{
			Status:  http.StatusForbidden,
			Type:    "permission_error",
			Code:    "account_pending",
			Message: "账号尚在等待管理员授权激活",
		}
	case model.StatusDisabled:
		return nil, &authError{
			Status:  http.StatusForbidden,
			Type:    "permission_error",
			Code:    "account_disabled",
			Message: "账号已被禁用",
		}
	default:
		return nil, &authError{
			Status:  http.StatusForbidden,
			Type:    "permission_error",
			Code:    "account_inactive",
			Message: "账号当前状态不可用",
		}
	}

	if strings.TrimSpace(channel.BaseURL) == "" {
		return nil, &authError{
			Status:  http.StatusBadRequest,
			Type:    "invalid_request_error",
			Code:    "missing_upstream_url",
			Message: "绑定的上游渠道未配置有效的 Base URL",
		}
	}

	plainUpstreamKey := overrideKey
	if plainUpstreamKey == "" {
		if strings.TrimSpace(channel.EncryptedAPIKey) == "" {
			return nil, &authError{
				Status:  http.StatusBadRequest,
				Type:    "invalid_request_error",
				Code:    "missing_upstream_key",
				Message: "上游渠道未配置 API Key，且请求未提供临时覆盖密钥",
			}
		}
		decrypted, err := s.vault.DecryptString(channel.EncryptedAPIKey)
		if err != nil {
			return nil, &authError{
				Status:  http.StatusInternalServerError,
				Type:    "server_error",
				Code:    "decrypt_upstream_key_failed",
				Message: "解密上游渠道密钥失败",
			}
		}
		plainUpstreamKey = decrypted
	}

	var gwKey *model.GatewayKey
	defaultAgentID := ""
	var dailyTokenLimit int64
	var dailyRequestLimit int
	if keyID > 0 {
		if k, err := s.repo.GetGatewayKeyByID(r.Context(), user.ID, keyID); err == nil && k != nil {
			gwKey = k
			defaultAgentID = strings.TrimSpace(k.AgentID)
			dailyTokenLimit = k.DailyTokenLimit
			dailyRequestLimit = k.DailyRequestLimit
		}
	}

	if quotaErr := s.checkUsageQuotas(r.Context(), user, channel, gwKey); quotaErr != nil {
		return nil, quotaErr
	}

	return &model.ResolvedAuth{
		User:                *user,
		Channel:             *channel,
		GatewayKeyID:        keyID,
		DefaultAgentID:      defaultAgentID,
		DailyTokenLimit:     dailyTokenLimit,
		DailyRequestLimit:   dailyRequestLimit,
		PlainUpstreamAPIKey: plainUpstreamKey,
	}, nil
}
