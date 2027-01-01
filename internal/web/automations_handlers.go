package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/automationutil"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

// accessibleChannelRepo 在不修改 automationutil 包的前提下，令定时任务校验逻辑兼容管理员公共共享渠道。
type accessibleChannelRepo struct {
	store.Repository
}

func (r accessibleChannelRepo) GetUpstreamChannel(ctx context.Context, userID, channelID int64) (*model.UpstreamChannel, error) {
	return r.Repository.GetAccessibleUpstreamChannel(ctx, userID, channelID)
}

func (r accessibleChannelRepo) ListUpstreamChannels(ctx context.Context, userID int64) ([]model.UpstreamChannel, error) {
	return r.Repository.ListAvailableChannelsForUser(ctx, userID)
}

func normalizeAutomationNotifyPolicy(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" {
		return "always", nil
	}
	switch p {
	case "always", "on_failure", "never":
		return p, nil
	default:
		return "", errors.New("不支持的通知策略，仅支持 always、on_failure 或 never")
	}
}

func generateAutomationID() string {
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("auto_%d", time.Now().UnixNano())
	}
	return "auto_" + hex.EncodeToString(buf)
}

func writeWebAutomationValidationError(w http.ResponseWriter, err error) {
	var vErr *automationutil.ValidationError
	if errors.As(err, &vErr) {
		writeError(w, vErr.Status, vErr.Message)
		return
	}
	writeError(w, http.StatusBadRequest, err.Error())
}

// handleListAutomations 返回当前用户的所有定时与预约任务。
func (s *ConsoleServer) handleListAutomations(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	list, err := s.repo.ListAutomations(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询定时任务列表失败")
		return
	}
	if list == nil {
		list = []model.AgentAutomation{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"automations": list,
	})
}

// handleCreateAutomation 在控制台创建新的定时或预约任务。
func (s *ConsoleServer) handleCreateAutomation(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	var req struct {
		Name            string          `json:"name"`
		ChannelID       int64           `json:"channel_id"`
		AgentID         string          `json:"agent_id"`
		Model           string          `json:"model"`
		Type            string          `json:"type"`
		Expression      string          `json:"expression"`
		Timezone        string          `json:"timezone"`
		RunAt           json.RawMessage `json:"run_at"`
		TargetType      string          `json:"target_type"`
		TargetSessionID string          `json:"target_session_id"`
		SandboxID       string          `json:"sandbox_id"`
		Prompt          string          `json:"prompt"`
		Status          string          `json:"status"`
		NotifyPolicy    string          `json:"notify_policy"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	notifyPolicy, err := normalizeAutomationNotifyPolicy(req.NotifyPolicy)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	runAt, err := automationutil.ParseFlexibleTime(req.RunAt)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	auto, err := automationutil.BuildForCreate(r.Context(), accessibleChannelRepo{s.repo}, user.ID, 0, automationutil.CreateInput{
		ID:              generateAutomationID(),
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
		CreatedByTool:   false,
	}, time.Now().UTC())
	if err != nil {
		writeWebAutomationValidationError(w, err)
		return
	}
	auto.NotifyPolicy = notifyPolicy

	created, err := s.repo.CreateAutomation(r.Context(), auto)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "创建定时任务失败")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"automation": created,
	})
}

// handleUpdateAutomation 支持编辑任务任意字段或单独暂停/恢复任务。
func (s *ConsoleServer) handleUpdateAutomation(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	autoID := strings.TrimSpace(r.PathValue("id"))
	if autoID == "" {
		writeError(w, http.StatusBadRequest, "无效的定时任务 ID")
		return
	}

	existing, err := s.repo.GetAutomation(r.Context(), user.ID, autoID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "定时任务不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "查询定时任务失败")
		return
	}

	var req struct {
		Name            *string         `json:"name"`
		ChannelID       *int64          `json:"channel_id"`
		AgentID         *string         `json:"agent_id"`
		Model           *string         `json:"model"`
		Type            *string         `json:"type"`
		Expression      *string         `json:"expression"`
		Timezone        *string         `json:"timezone"`
		RunAt           json.RawMessage `json:"run_at"`
		TargetType      *string         `json:"target_type"`
		TargetSessionID *string         `json:"target_session_id"`
		SandboxID       *string         `json:"sandbox_id"`
		Prompt          *string         `json:"prompt"`
		Status          *string         `json:"status"`
		NotifyPolicy    *string         `json:"notify_policy"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var nextNotifyPolicy string
	if req.NotifyPolicy != nil {
		p, pErr := normalizeAutomationNotifyPolicy(*req.NotifyPolicy)
		if pErr != nil {
			writeError(w, http.StatusBadRequest, pErr.Error())
			return
		}
		nextNotifyPolicy = p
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
	}
	if len(bytes.TrimSpace(req.RunAt)) > 0 {
		runAt, rErr := automationutil.ParseFlexibleTime(req.RunAt)
		if rErr != nil {
			writeError(w, http.StatusBadRequest, rErr.Error())
			return
		}
		patch.RunAt = runAt
		patch.RunAtSet = true
	}

	updated, err := automationutil.ApplyUpdate(r.Context(), accessibleChannelRepo{s.repo}, existing, patch, time.Now().UTC())
	if err != nil {
		writeWebAutomationValidationError(w, err)
		return
	}
	if req.NotifyPolicy != nil {
		updated.NotifyPolicy = nextNotifyPolicy
	} else if strings.TrimSpace(updated.NotifyPolicy) == "" {
		updated.NotifyPolicy = "always"
	}

	saved, err := s.repo.UpdateAutomation(r.Context(), updated)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "定时任务不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "更新定时任务失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"automation": saved,
	})
}

// handleDeleteAutomation 删除当前用户指定的定时任务。
func (s *ConsoleServer) handleDeleteAutomation(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	autoID := strings.TrimSpace(r.PathValue("id"))
	if autoID == "" {
		writeError(w, http.StatusBadRequest, "无效的定时任务 ID")
		return
	}
	if err := s.repo.DeleteAutomation(r.Context(), user.ID, autoID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "定时任务不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "删除定时任务失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// handleInvokeAutomation 立即手动触发一次定时任务执行。
func (s *ConsoleServer) handleInvokeAutomation(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	autoID := strings.TrimSpace(r.PathValue("id"))
	if autoID == "" {
		writeError(w, http.StatusBadRequest, "无效的定时任务 ID")
		return
	}
	if s.automationTrigger == nil {
		writeError(w, http.StatusServiceUnavailable, "定时任务执行调度引擎尚未就绪")
		return
	}
	inv, err := s.automationTrigger(r.Context(), user.ID, autoID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "定时任务不存在")
			return
		}
		if errors.Is(err, automationutil.ErrAlreadyRunning) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, "触发定时任务失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"invocation": inv,
	})
}

// handleListAutomationInvocations 查询指定定时任务的最近执行记录。
func (s *ConsoleServer) handleListAutomationInvocations(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	autoID := strings.TrimSpace(r.PathValue("id"))
	if autoID == "" {
		writeError(w, http.StatusBadRequest, "无效的定时任务 ID")
		return
	}
	limit := 20
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		if v, pErr := strconv.Atoi(rawLimit); pErr == nil && v > 0 {
			limit = v
		}
	}
	list, err := s.repo.ListAutomationInvocations(r.Context(), user.ID, autoID, limit)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "定时任务不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "查询执行历史失败")
		return
	}
	if list == nil {
		list = []model.AutomationInvocation{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"invocations": list,
	})
}
