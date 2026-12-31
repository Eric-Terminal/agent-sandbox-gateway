package web

import (
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

type channelPayload struct {
	Name         string `json:"name"`
	BaseURL      string `json:"base_url"`
	APIKey       string `json:"api_key"`
	DefaultModel string `json:"default_model"`
}

type createKeyPayload struct {
	Name      string `json:"name"`
	ChannelID int64  `json:"channel_id"`
	AgentID   string `json:"agent_id"`
}

type resetSandboxPayload struct {
	WipeWorkspace bool `json:"wipe_workspace"`
}

// sandboxPolicyResponse 向前端暴露当前生效的沙箱自动冷却与清理阈值，用于展示可读的清理说明。
type sandboxPolicyResponse struct {
	StopIdleMinutes  int `json:"stop_idle_minutes"`
	ArchiveIdleHours int `json:"archive_idle_hours"`
	ExpireIdleHours  int `json:"expire_idle_hours"`
	MaxRetained      int `json:"max_retained"`
}

func (s *ConsoleServer) handleListChannels(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	channels, err := s.repo.ListUpstreamChannels(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询上游渠道失败")
		return
	}
	if channels == nil {
		channels = []model.UpstreamChannel{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": channels})
}

func (s *ConsoleServer) handleCreateChannel(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	var req channelPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	baseURL := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
	apiKey := strings.TrimSpace(req.APIKey)
	defaultModel := strings.TrimSpace(req.DefaultModel)

	if name == "" || len([]rune(name)) > 64 {
		writeError(w, http.StatusBadRequest, "渠道名称不能为空且不超过 64 个字符")
		return
	}
	if baseURL == "" {
		writeError(w, http.StatusBadRequest, "上游 Base URL 不能为空")
		return
	}
	if apiKey == "" {
		writeError(w, http.StatusBadRequest, "上游 API Key 不能为空")
		return
	}
	if len([]rune(defaultModel)) > 128 {
		writeError(w, http.StatusBadRequest, "默认模型名称不能超过 128 个字符")
		return
	}

	// 在入库前拦截非 HTTPS、内网保留段与 DNS 指向私网的 SSRF 地址。
	if err := s.netRouter.ValidateUpstreamBaseURL(baseURL); err != nil {
		writeError(w, http.StatusBadRequest, "上游 Base URL 校验未通过: "+err.Error())
		return
	}

	encrypted, err := s.vault.EncryptString(apiKey)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "加密保存上游 API Key 失败")
		return
	}

	ch := &model.UpstreamChannel{
		UserID:          user.ID,
		Name:            name,
		BaseURL:         baseURL,
		EncryptedAPIKey: encrypted,
		MaskedAPIKey:    crypto.MaskAPIKey(apiKey),
		DefaultModel:    defaultModel,
	}

	created, err := s.repo.CreateUpstreamChannel(r.Context(), ch)
	if err != nil {
		if errors.Is(err, store.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "同名上游渠道已存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "创建上游渠道失败")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{"channel": created})
}

func (s *ConsoleServer) handleUpdateChannel(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	id, err := parsePathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	existing, err := s.repo.GetUpstreamChannel(r.Context(), user.ID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "上游渠道不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "读取上游渠道失败")
		return
	}

	var req channelPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	baseURL := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
	apiKey := strings.TrimSpace(req.APIKey)
	defaultModel := strings.TrimSpace(req.DefaultModel)

	if name == "" || len([]rune(name)) > 64 {
		writeError(w, http.StatusBadRequest, "渠道名称不能为空且不超过 64 个字符")
		return
	}
	if baseURL == "" {
		writeError(w, http.StatusBadRequest, "上游 Base URL 不能为空")
		return
	}
	if len([]rune(defaultModel)) > 128 {
		writeError(w, http.StatusBadRequest, "默认模型名称不能超过 128 个字符")
		return
	}
	if err := s.netRouter.ValidateUpstreamBaseURL(baseURL); err != nil {
		writeError(w, http.StatusBadRequest, "上游 Base URL 校验未通过: "+err.Error())
		return
	}

	existing.Name = name
	existing.BaseURL = baseURL
	existing.DefaultModel = defaultModel

	// 修改渠道时若未填写新的 api_key，则保留已加密存储的原密钥不变。
	if apiKey != "" {
		encrypted, err := s.vault.EncryptString(apiKey)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "加密保存上游 API Key 失败")
			return
		}
		existing.EncryptedAPIKey = encrypted
		existing.MaskedAPIKey = crypto.MaskAPIKey(apiKey)
	}

	if err := s.repo.UpdateUpstreamChannel(r.Context(), existing); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "上游渠道不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "更新上游渠道失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{"channel": existing})
}

func (s *ConsoleServer) handleDeleteChannel(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	id, err := parsePathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.repo.DeleteUpstreamChannel(r.Context(), user.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "上游渠道不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "删除上游渠道失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *ConsoleServer) handleListKeys(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	keys, err := s.repo.ListGatewayKeys(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询网关密钥失败")
		return
	}
	if keys == nil {
		keys = []model.GatewayKey{}
	}

	// 若底层仓储未联表填充渠道名称或 Agent 名称，则在此补全以便前端展示。
	needChannelNames := false
	needAgentNames := false
	for i := range keys {
		if keys[i].ChannelName == "" {
			needChannelNames = true
		}
		if keys[i].AgentID != "" && keys[i].AgentName == "" {
			needAgentNames = true
		}
	}
	if needChannelNames {
		if channels, err := s.repo.ListUpstreamChannels(r.Context(), user.ID); err == nil {
			byID := make(map[int64]string, len(channels))
			for _, ch := range channels {
				byID[ch.ID] = ch.Name
			}
			for i := range keys {
				if keys[i].ChannelName == "" {
					keys[i].ChannelName = byID[keys[i].ChannelID]
				}
			}
		}
	}
	if needAgentNames {
		if agents, err := s.repo.ListAgentProfiles(r.Context(), user.ID); err == nil {
			byID := make(map[string]string, len(agents))
			for _, ag := range agents {
				byID[ag.ID] = ag.Name
			}
			for i := range keys {
				if keys[i].AgentID != "" && keys[i].AgentName == "" {
					keys[i].AgentName = byID[keys[i].AgentID]
				}
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

func (s *ConsoleServer) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	var req createKeyPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" || len([]rune(name)) > 64 {
		writeError(w, http.StatusBadRequest, "密钥名称不能为空且不超过 64 个字符")
		return
	}
	if req.ChannelID <= 0 {
		writeError(w, http.StatusBadRequest, "请选择要绑定的上游渠道")
		return
	}

	ch, err := s.repo.GetUpstreamChannel(r.Context(), user.ID, req.ChannelID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "指定的上游渠道不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "校验上游渠道失败")
		return
	}

	agentID := strings.TrimSpace(req.AgentID)
	agentName := ""
	if agentID != "" {
		ag, err := s.repo.GetAgentProfile(r.Context(), user.ID, agentID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusNotFound, "指定的 Agent 角色不存在")
				return
			}
			writeError(w, http.StatusInternalServerError, "校验 Agent 角色失败")
			return
		}
		agentName = ag.Name
	}

	plainKey, prefix, hash, err := crypto.GenerateGatewayKey()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成网关密钥失败")
		return
	}

	created, err := s.repo.CreateGatewayKey(r.Context(), &model.GatewayKey{
		UserID:      user.ID,
		ChannelID:   ch.ID,
		ChannelName: ch.Name,
		AgentID:     agentID,
		AgentName:   agentName,
		Name:        name,
		KeyPrefix:   prefix,
		KeyHash:     hash,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存网关密钥失败")
		return
	}
	if created.ChannelName == "" {
		created.ChannelName = ch.Name
	}
	if created.AgentID != "" && created.AgentName == "" {
		created.AgentName = agentName
	}

	// 明文 ek_ 密钥仅在此次签发响应中返回一次，服务端只保存其 SHA-256 哈希。
	writeJSON(w, http.StatusCreated, map[string]any{
		"key":       created,
		"plain_key": plainKey,
	})
}

func (s *ConsoleServer) handleDeleteKey(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	id, err := parsePathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.repo.DeleteGatewayKey(r.Context(), user.ID, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "网关密钥不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "吊销网关密钥失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *ConsoleServer) handleListSandboxes(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	list, err := s.sbx.ListByUser(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "获取沙箱列表失败")
		return
	}
	if list == nil {
		list = []model.SandboxInfo{}
	}
	policy := sandboxPolicyResponse{
		StopIdleMinutes:  s.cfg.Sandbox.StopIdleMinutes,
		ArchiveIdleHours: s.cfg.Sandbox.ArchiveIdleHours,
		ExpireIdleHours:  s.cfg.Sandbox.ExpireIdleHours,
		MaxRetained:      s.cfg.Sandbox.MaxRetainedPerUser,
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"sandboxes": list,
		"policy":    policy,
	})
}

func (s *ConsoleServer) handleResetSandbox(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	if sandboxID == "" {
		writeError(w, http.StatusBadRequest, "沙箱 ID 不能为空")
		return
	}

	var req resetSandboxPayload
	if r.Body != nil {
		if err := decodeJSON(w, r, &req); err != nil && !errors.Is(err, io.EOF) && err.Error() != "请求体不能为空" {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	if err := s.sbx.Reset(r.Context(), user.ID, sandboxID, req.WipeWorkspace); err != nil {
		if errors.Is(err, sandbox.ErrSandboxNotFound) {
			writeError(w, http.StatusNotFound, "沙箱不存在或无权操作")
			return
		}
		writeError(w, http.StatusInternalServerError, "重置沙箱失败: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *ConsoleServer) handleDeleteSandbox(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	if sandboxID == "" {
		writeError(w, http.StatusBadRequest, "沙箱 ID 不能为空")
		return
	}

	if err := s.sbx.Destroy(r.Context(), user.ID, sandboxID); err != nil {
		if errors.Is(err, sandbox.ErrSandboxNotFound) {
			writeError(w, http.StatusNotFound, "沙箱不存在或无权操作")
			return
		}
		writeError(w, http.StatusInternalServerError, "删除沙箱失败: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
