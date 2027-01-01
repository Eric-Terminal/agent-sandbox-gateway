package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

const maxNotificationsPerUser = 10

type createNotificationPayload struct {
	Name      string          `json:"name"`
	Provider  string          `json:"provider"`
	Config    json.RawMessage `json:"config"`
	Enabled   *bool           `json:"enabled"`
	OnSuccess *bool           `json:"on_success"`
	OnFailure *bool           `json:"on_failure"`
}

type updateNotificationPayload struct {
	Name      *string         `json:"name"`
	Provider  *string         `json:"provider"`
	Config    json.RawMessage `json:"config"`
	Enabled   *bool           `json:"enabled"`
	OnSuccess *bool           `json:"on_success"`
	OnFailure *bool           `json:"on_failure"`
}

func parseNotificationProvider(raw string) (model.NotificationProvider, error) {
	p := model.NotificationProvider(strings.ToLower(strings.TrimSpace(raw)))
	switch p {
	case model.NotifyBark, model.NotifyTelegram, model.NotifyFeishu, model.NotifyWeCom, model.NotifyDiscord, model.NotifyWebhook:
		return p, nil
	default:
		return "", errors.New("不支持的推送渠道类型，支持 bark / telegram / feishu / wecom / discord / webhook")
	}
}

func hasNonEmptyJSONConfig(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) && !bytes.Equal(trimmed, []byte("{}"))
}

func maskWebhookURLTarget(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return "****"
	}
	p := strings.Trim(u.Path, "/")
	if p == "" {
		return u.Host
	}
	if len(p) <= 8 {
		return u.Host + "/****"
	}
	return u.Host + "/" + p[:4] + "****" + p[len(p)-4:]
}

func (s *ConsoleServer) validateNotificationConfig(provider model.NotificationProvider, rawConfig json.RawMessage) (string, string, error) {
	if s.notificationValidator != nil {
		return s.notificationValidator(provider, rawConfig)
	}
	return s.defaultValidateNotificationConfig(provider, rawConfig)
}

// defaultValidateNotificationConfig 在未注入外部 notify 校验器时提供安全的内置校验与加密兜底。
func (s *ConsoleServer) defaultValidateNotificationConfig(provider model.NotificationProvider, rawConfig json.RawMessage) (string, string, error) {
	if _, err := parseNotificationProvider(string(provider)); err != nil {
		return "", "", err
	}
	var cfg map[string]any
	if err := json.Unmarshal(rawConfig, &cfg); err != nil || cfg == nil {
		return "", "", errors.New("推送渠道配置 config 必须是有效的 JSON 对象")
	}

	readStr := func(key string) string {
		if v, ok := cfg[key]; ok {
			if sv, ok := v.(string); ok {
				return strings.TrimSpace(sv)
			}
		}
		return ""
	}

	var masked string
	switch provider {
	case model.NotifyTelegram:
		botToken := readStr("bot_token")
		chatID := readStr("chat_id")
		if botToken == "" || chatID == "" {
			return "", "", errors.New("Telegram 推送必须填写 bot_token 和 chat_id")
		}
		if apiBase := readStr("api_base"); apiBase != "" {
			if err := s.netRouter.ValidateUpstreamBaseURL(apiBase); err != nil {
				return "", "", errors.New("Telegram 自定义 API 地址校验未通过: " + err.Error())
			}
		}
		if rawURL := readStr("url"); rawURL != "" {
			if err := s.netRouter.ValidateUpstreamBaseURL(rawURL); err != nil {
				return "", "", errors.New("Telegram URL 校验未通过: " + err.Error())
			}
		}
		masked = "chat:" + chatID
	default:
		rawURL := readStr("url")
		if rawURL == "" {
			return "", "", errors.New("推送地址 url 不能为空")
		}
		if err := s.netRouter.ValidateUpstreamBaseURL(rawURL); err != nil {
			return "", "", errors.New("推送地址校验未通过: " + err.Error())
		}
		masked = maskWebhookURLTarget(rawURL)
	}

	normalized, err := json.Marshal(cfg)
	if err != nil {
		return "", "", errors.New("序列化推送配置失败")
	}
	encrypted, err := s.vault.EncryptString(string(normalized))
	if err != nil {
		return "", "", errors.New("加密保存推送配置失败")
	}
	return encrypted, masked, nil
}

func (s *ConsoleServer) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	list, err := s.repo.ListNotificationChannels(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询消息推送渠道失败")
		return
	}
	if list == nil {
		list = []model.NotificationChannel{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"notifications": list})
}

func (s *ConsoleServer) handleCreateNotification(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	var req createNotificationPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" || len([]rune(name)) > 64 {
		writeError(w, http.StatusBadRequest, "推送渠道名称不能为空且不超过 64 个字符")
		return
	}
	provider, err := parseNotificationProvider(req.Provider)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !hasNonEmptyJSONConfig(req.Config) {
		writeError(w, http.StatusBadRequest, "推送渠道配置 config 不能为空")
		return
	}

	existing, err := s.repo.ListNotificationChannels(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "校验推送渠道配额失败")
		return
	}
	if len(existing) >= maxNotificationsPerUser {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("单用户最多只能配置 %d 个消息推送渠道", maxNotificationsPerUser))
		return
	}

	encryptedJSON, maskedTarget, err := s.validateNotificationConfig(provider, req.Config)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	onSuccess := true
	if req.OnSuccess != nil {
		onSuccess = *req.OnSuccess
	}
	onFailure := true
	if req.OnFailure != nil {
		onFailure = *req.OnFailure
	}

	created, err := s.repo.CreateNotificationChannel(r.Context(), &model.NotificationChannel{
		UserID:              user.ID,
		Name:                name,
		Provider:            provider,
		EncryptedConfigJSON: encryptedJSON,
		MaskedTarget:        maskedTarget,
		Enabled:             enabled,
		OnSuccess:           onSuccess,
		OnFailure:           onFailure,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建消息推送渠道失败")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"notification": created})
}

func (s *ConsoleServer) handleUpdateNotification(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	id, err := parsePathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	existing, err := s.repo.GetNotificationChannel(r.Context(), user.ID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "消息推送渠道不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "读取消息推送渠道失败")
		return
	}

	var req updateNotificationPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" || len([]rune(name)) > 64 {
			writeError(w, http.StatusBadRequest, "推送渠道名称不能为空且不超过 64 个字符")
			return
		}
		existing.Name = name
	}

	nextProvider := existing.Provider
	providerChanged := false
	if req.Provider != nil && strings.TrimSpace(*req.Provider) != "" {
		p, pErr := parseNotificationProvider(*req.Provider)
		if pErr != nil {
			writeError(w, http.StatusBadRequest, pErr.Error())
			return
		}
		if p != existing.Provider {
			nextProvider = p
			providerChanged = true
		}
	}

	if hasNonEmptyJSONConfig(req.Config) {
		enc, masked, vErr := s.validateNotificationConfig(nextProvider, req.Config)
		if vErr != nil {
			writeError(w, http.StatusBadRequest, vErr.Error())
			return
		}
		existing.Provider = nextProvider
		existing.EncryptedConfigJSON = enc
		existing.MaskedTarget = masked
	} else if providerChanged {
		writeError(w, http.StatusBadRequest, "切换推送渠道类型时必须重新填写推送配置")
		return
	}

	if req.Enabled != nil {
		existing.Enabled = *req.Enabled
	}
	if req.OnSuccess != nil {
		existing.OnSuccess = *req.OnSuccess
	}
	if req.OnFailure != nil {
		existing.OnFailure = *req.OnFailure
	}

	if err := s.repo.UpdateNotificationChannel(r.Context(), existing); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "消息推送渠道不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "更新消息推送渠道失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"notification": existing})
}

func (s *ConsoleServer) handleDeleteNotification(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	id, err := parsePathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.repo.DeleteNotificationChannel(r.Context(), user.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "消息推送渠道不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "删除消息推送渠道失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *ConsoleServer) handleTestNotification(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	id, err := parsePathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.notificationTester == nil {
		writeError(w, http.StatusServiceUnavailable, "消息推送发送引擎尚未就绪")
		return
	}
	if _, err := s.repo.GetNotificationChannel(r.Context(), user.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "消息推送渠道不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "读取消息推送渠道失败")
		return
	}
	if err := s.notificationTester(r.Context(), user.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "消息推送渠道不存在")
			return
		}
		writeError(w, http.StatusBadGateway, "测试推送失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
