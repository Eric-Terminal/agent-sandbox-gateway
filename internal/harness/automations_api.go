package harness

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/automationutil"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

type openAIAutomationTarget struct {
	Type      *string         `json:"type"`
	AgentID   *string         `json:"agent_id"`
	SessionID *string         `json:"session_id"`
	SandboxID *string         `json:"sandbox_id"`
	Model     *string         `json:"model"`
	Input     json.RawMessage `json:"input"`
}

// extractAutomationTargetPrompt 兼容字符串或 Responses 消息数组形式的 target.input，提取纯文本任务指令。
func extractAutomationTargetPrompt(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", nil
	}
	msgs, err := parseResponsesInput(trimmed)
	if err != nil {
		return "", err
	}
	parts := make([]string, 0, len(msgs))
	for _, m := range msgs {
		if text := strings.TrimSpace(extractCanonicalText(m.Content)); text != "" {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, "\n"), nil
}

func writeAutomationValidationError(w http.ResponseWriter, err error) {
	var vErr *automationutil.ValidationError
	if errors.As(err, &vErr) {
		errType := "invalid_request_error"
		if vErr.Status >= 500 {
			errType = "server_error"
		}
		writeOpenAIError(w, vErr.Status, errType, vErr.Code, vErr.Message)
		return
	}
	writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_automation", err.Error())
}

// handleAgentAutomationsList 实现 GET /v1/agents/automations。
func (s *Server) handleAgentAutomationsList(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	list, err := s.repo.ListAutomations(r.Context(), auth.User.ID)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "list_automations_failed", "查询定时任务列表失败: "+err.Error())
		return
	}
	if list == nil {
		list = []model.AgentAutomation{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   list,
	})
}

// handleAgentAutomationsCreate 实现 POST /v1/agents/automations，兼容扁平 JSON 与 OpenAI 嵌套 target 格式。
func (s *Server) handleAgentAutomationsCreate(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "read_body_failed", "读取请求体失败: "+err.Error())
		return
	}

	var req struct {
		Name            string                  `json:"name"`
		ChannelID       int64                   `json:"channel_id"`
		AgentID         string                  `json:"agent_id"`
		Model           string                  `json:"model"`
		Type            string                  `json:"type"`
		Expression      string                  `json:"expression"`
		Timezone        string                  `json:"timezone"`
		RunAt           json.RawMessage         `json:"run_at"`
		TargetType      string                  `json:"target_type"`
		TargetSessionID string                  `json:"target_session_id"`
		SandboxID       string                  `json:"sandbox_id"`
		Prompt          string                  `json:"prompt"`
		Status          string                  `json:"status"`
		NotifyPolicy    string                  `json:"notify_policy"`
		Target          *openAIAutomationTarget `json:"target"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_json", "请求体 JSON 格式错误: "+err.Error())
		return
	}

	// 兼容 OpenAI 官方嵌套 target 对象字段，扁平字段优先级高于嵌套字段。
	if req.Target != nil {
		if req.TargetType == "" && req.Target.Type != nil {
			req.TargetType = strings.TrimSpace(*req.Target.Type)
		}
		if req.AgentID == "" && req.Target.AgentID != nil {
			req.AgentID = strings.TrimSpace(*req.Target.AgentID)
		}
		if req.TargetSessionID == "" && req.Target.SessionID != nil {
			req.TargetSessionID = strings.TrimSpace(*req.Target.SessionID)
		}
		if req.SandboxID == "" && req.Target.SandboxID != nil {
			req.SandboxID = strings.TrimSpace(*req.Target.SandboxID)
		}
		if req.Model == "" && req.Target.Model != nil {
			req.Model = strings.TrimSpace(*req.Target.Model)
		}
		if strings.TrimSpace(req.Prompt) == "" && len(bytes.TrimSpace(req.Target.Input)) > 0 && !bytes.Equal(bytes.TrimSpace(req.Target.Input), []byte("null")) {
			extracted, exErr := extractAutomationTargetPrompt(req.Target.Input)
			if exErr != nil {
				writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_target_input", "解析 target.input 失败: "+exErr.Error())
				return
			}
			req.Prompt = extracted
		}
	}

	runAt, err := automationutil.ParseFlexibleTime(req.RunAt)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_run_at", err.Error())
		return
	}

	auto, err := automationutil.BuildForCreate(r.Context(), s.repo, auth.User.ID, auth.Channel.ID, automationutil.CreateInput{
		ID:              "auto_" + randomHex(12),
		ChannelID:       req.ChannelID,
		AgentID:         req.AgentID,
		Model:           req.Model,
		Name:            req.Name,
		ScheduleType:    req.Type,
		CronExpression:  req.Expression,
		Timezone:        req.Timezone,
		RunAt:           runAt,
		TargetType:      req.TargetType,
		TargetSessionID: req.TargetSessionID,
		SandboxID:       req.SandboxID,
		Prompt:          req.Prompt,
		Status:          req.Status,
		NotifyPolicy:    req.NotifyPolicy,
		CreatedByTool:   false,
	}, time.Now().UTC())
	if err != nil {
		writeAutomationValidationError(w, err)
		return
	}

	created, err := s.repo.CreateAutomation(r.Context(), auto)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "create_automation_failed", "创建定时任务失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

// handleAgentAutomationsGet 实现 GET /v1/agents/automations/{id}。
func (s *Server) handleAgentAutomationsGet(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	auto, err := s.repo.GetAutomation(r.Context(), auth.User.ID, strings.TrimSpace(r.PathValue("id")))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "automation_not_found", "定时任务不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "get_automation_failed", "查询定时任务失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, auto)
}

// handleAgentAutomationsUpdate 实现 PATCH / PUT /v1/agents/automations/{id}，支持部分字段更新与暂停/恢复重算。
func (s *Server) handleAgentAutomationsUpdate(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	autoID := strings.TrimSpace(r.PathValue("id"))
	existing, err := s.repo.GetAutomation(r.Context(), auth.User.ID, autoID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "automation_not_found", "定时任务不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "get_automation_failed", "查询定时任务失败: "+err.Error())
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes))
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "read_body_failed", "读取请求体失败: "+err.Error())
		return
	}

	var req struct {
		Name            *string                 `json:"name"`
		ChannelID       *int64                  `json:"channel_id"`
		AgentID         *string                 `json:"agent_id"`
		Model           *string                 `json:"model"`
		Type            *string                 `json:"type"`
		Expression      *string                 `json:"expression"`
		Timezone        *string                 `json:"timezone"`
		RunAt           json.RawMessage         `json:"run_at"`
		TargetType      *string                 `json:"target_type"`
		TargetSessionID *string                 `json:"target_session_id"`
		SandboxID       *string                 `json:"sandbox_id"`
		Prompt          *string                 `json:"prompt"`
		Status          *string                 `json:"status"`
		NotifyPolicy    *string                 `json:"notify_policy"`
		Target          *openAIAutomationTarget `json:"target"`
	}
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_json", "请求体 JSON 格式错误: "+err.Error())
		return
	}

	patch := automationutil.UpdatePatch{
		ChannelID:       req.ChannelID,
		AgentID:         req.AgentID,
		Model:           req.Model,
		Name:            req.Name,
		ScheduleType:    req.Type,
		CronExpression:  req.Expression,
		Timezone:        req.Timezone,
		TargetType:      req.TargetType,
		TargetSessionID: req.TargetSessionID,
		SandboxID:       req.SandboxID,
		Prompt:          req.Prompt,
		Status:          req.Status,
		NotifyPolicy:    req.NotifyPolicy,
	}

	if req.Target != nil {
		if patch.TargetType == nil && req.Target.Type != nil {
			patch.TargetType = req.Target.Type
		}
		if patch.AgentID == nil && req.Target.AgentID != nil {
			patch.AgentID = req.Target.AgentID
		}
		if patch.TargetSessionID == nil && req.Target.SessionID != nil {
			patch.TargetSessionID = req.Target.SessionID
		}
		if patch.SandboxID == nil && req.Target.SandboxID != nil {
			patch.SandboxID = req.Target.SandboxID
		}
		if patch.Model == nil && req.Target.Model != nil {
			patch.Model = req.Target.Model
		}
		if patch.Prompt == nil && len(bytes.TrimSpace(req.Target.Input)) > 0 && !bytes.Equal(bytes.TrimSpace(req.Target.Input), []byte("null")) {
			extracted, exErr := extractAutomationTargetPrompt(req.Target.Input)
			if exErr != nil {
				writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_target_input", "解析 target.input 失败: "+exErr.Error())
				return
			}
			patch.Prompt = &extracted
		}
	}

	if len(bytes.TrimSpace(req.RunAt)) > 0 {
		runAt, rErr := automationutil.ParseFlexibleTime(req.RunAt)
		if rErr != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_run_at", rErr.Error())
			return
		}
		patch.RunAt = runAt
		patch.RunAtSet = true
	}

	updated, err := automationutil.ApplyUpdate(r.Context(), s.repo, existing, patch, time.Now().UTC())
	if err != nil {
		writeAutomationValidationError(w, err)
		return
	}

	saved, err := s.repo.UpdateAutomation(r.Context(), updated)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "automation_not_found", "定时任务不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "update_automation_failed", "更新定时任务失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, saved)
}

// handleAgentAutomationsDelete 实现 DELETE /v1/agents/automations/{id}。
func (s *Server) handleAgentAutomationsDelete(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	autoID := strings.TrimSpace(r.PathValue("id"))
	if err := s.repo.DeleteAutomation(r.Context(), auth.User.ID, autoID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "automation_not_found", "定时任务不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "delete_automation_failed", "删除定时任务失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":      autoID,
		"object":  "automation.deleted",
		"deleted": true,
	})
}

// handleAgentAutomationInvocationsCreate 实现 POST /v1/agents/automations/{id}/invocations 手动立即触发。
func (s *Server) handleAgentAutomationInvocationsCreate(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	autoID := strings.TrimSpace(r.PathValue("id"))
	inv, err := s.TriggerAutomation(r.Context(), auth.User.ID, autoID, "manual")
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "automation_not_found", "定时任务不存在")
			return
		}
		if errors.Is(err, automationutil.ErrAlreadyRunning) {
			writeOpenAIError(w, http.StatusConflict, "invalid_request_error", "automation_running", err.Error())
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "invoke_automation_failed", "触发定时任务失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, inv)
}

// handleAgentAutomationInvocationsList 实现 GET /v1/agents/automations/{id}/invocations。
func (s *Server) handleAgentAutomationInvocationsList(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeOpenAIError(w, authErr.Status, authErr.Type, authErr.Code, authErr.Message)
		return
	}
	autoID := strings.TrimSpace(r.PathValue("id"))
	limit := 20
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		if v, pErr := strconv.Atoi(rawLimit); pErr == nil && v > 0 {
			limit = v
		}
	}
	list, err := s.repo.ListAutomationInvocations(r.Context(), auth.User.ID, autoID, limit)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeOpenAIError(w, http.StatusNotFound, "not_found_error", "automation_not_found", "定时任务不存在")
			return
		}
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "list_invocations_failed", "查询执行历史失败: "+err.Error())
		return
	}
	if list == nil {
		list = []model.AutomationInvocation{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"object": "list",
		"data":   list,
	})
}
