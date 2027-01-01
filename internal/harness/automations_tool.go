package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/automationutil"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

// executeAutomationTool 执行内置 sandbox_automation 工具，支持模型在对话中自建、列出、暂停、恢复与删除定时任务。
func (s *Server) executeAutomationTool(
	ctx context.Context,
	sbxSess *sandboxSession,
	sandboxID string,
	tc model.ToolCall,
) (output string, summary string) {
	if sbxSess == nil || sbxSess.user.ID <= 0 {
		return toolErrorJSON("无法识别当前对话用户身份，不能操作定时任务"), "缺少用户身份"
	}

	rawArgs := strings.TrimSpace(tc.Function.Arguments)
	if rawArgs == "" {
		rawArgs = "{}"
	}

	var args struct {
		Action              string          `json:"action"`
		AutomationID        string          `json:"automation_id"`
		Name                string          `json:"name"`
		ScheduleType        string          `json:"schedule_type"`
		CronExpression      string          `json:"cron_expression"`
		Timezone            string          `json:"timezone"`
		RunAt               json.RawMessage `json:"run_at"`
		Prompt              string          `json:"prompt"`
		TargetType          string          `json:"target_type"`
		ReuseCurrentSandbox *bool           `json:"reuse_current_sandbox"`
		NotifyPolicy        string          `json:"notify_policy"`
	}
	if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
		return toolErrorJSON("解析 sandbox_automation 参数失败: " + err.Error()), "参数解析失败"
	}

	action := strings.ToLower(strings.TrimSpace(args.Action))
	if action == "" {
		return toolErrorJSON("缺少必填参数 action（可选值：create、list、pause、resume、delete）"), "缺少 action"
	}

	// 防递归繁殖死循环护栏：后台无人值守定时执行期间仅允许只读 list，禁止创建或变更定时任务。
	if isAutomationUnattendedContext(ctx) && action != "list" {
		return toolErrorJSON("无人值守定时任务运行期间禁止递归创建或修改定时任务"), "已拦截递归调度"
	}

	userID := sbxSess.user.ID

	switch action {
	case "list":
		list, err := s.repo.ListAutomations(ctx, userID)
		if err != nil {
			return toolErrorJSON("查询定时任务列表失败: " + err.Error()), "查询失败"
		}
		items := make([]map[string]any, 0, len(list))
		for _, item := range list {
			items = append(items, compactAutomationView(item))
		}
		encoded, _ := json.Marshal(map[string]any{
			"status":      "ok",
			"count":       len(items),
			"automations": items,
		})
		return string(encoded), fmt.Sprintf("共查询到 %d 个定时任务", len(items))

	case "create":
		runAt, err := automationutil.ParseFlexibleTime(args.RunAt)
		if err != nil {
			return toolErrorJSON(err.Error()), "预约时间无效"
		}

		name := strings.TrimSpace(args.Name)
		if name == "" {
			name = automationutil.DeriveNameFromPrompt(args.Prompt)
		}
		tz := strings.TrimSpace(args.Timezone)
		if tz == "" {
			tz = "Asia/Shanghai"
		}
		targetType := strings.TrimSpace(args.TargetType)
		if targetType == "" {
			targetType = string(model.AutomationTargetNewSession)
		}

		reuseSandbox := true
		if args.ReuseCurrentSandbox != nil {
			reuseSandbox = *args.ReuseCurrentSandbox
		}
		boundSandboxID := ""
		if reuseSandbox {
			candidate := strings.TrimSpace(sandboxID)
			if candidate == "" {
				candidate = strings.TrimSpace(sbxSess.BoundSandboxID())
			}
			// 仅当该沙箱记录真实登记于账本且归属当前用户时才自动绑定，避免已销毁或瞬态沙箱导致校验失败。
			if candidate != "" {
				if sb, sbErr := s.repo.GetSandbox(ctx, candidate); sbErr == nil && sb != nil && sb.UserID == userID {
					boundSandboxID = candidate
				}
			}
		}

		auto, err := automationutil.BuildForCreate(ctx, s.repo, userID, sbxSess.channelID, automationutil.CreateInput{
			ID:             "auto_" + randomHex(12),
			ChannelID:      sbxSess.channelID,
			AgentID:        sbxSess.agentID,
			Name:           name,
			ScheduleType:   args.ScheduleType,
			CronExpression: args.CronExpression,
			Timezone:       tz,
			RunAt:          runAt,
			TargetType:     targetType,
			SandboxID:      boundSandboxID,
			Prompt:         args.Prompt,
			Status:         string(model.AutomationActive),
			NotifyPolicy:   args.NotifyPolicy,
			CreatedByTool:  true,
		}, time.Now().UTC())
		if err != nil {
			return toolErrorJSON(err.Error()), "创建校验失败"
		}

		created, err := s.repo.CreateAutomation(ctx, auto)
		if err != nil {
			return toolErrorJSON("保存定时任务失败: " + err.Error()), "保存失败"
		}
		encoded, _ := json.Marshal(map[string]any{
			"status":     "ok",
			"automation": compactAutomationView(*created),
		})
		return string(encoded), fmt.Sprintf("已创建定时任务 %s", created.Name)

	case "pause", "resume":
		autoID := strings.TrimSpace(args.AutomationID)
		if autoID == "" {
			return toolErrorJSON("缺少必填参数 automation_id"), "缺少任务 ID"
		}
		existing, err := s.repo.GetAutomation(ctx, userID, autoID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return toolErrorJSON("未找到指定的定时任务: " + autoID), "任务不存在"
			}
			return toolErrorJSON("查询定时任务失败: " + err.Error()), "查询失败"
		}
		nextStatus := string(model.AutomationPaused)
		actionLabel := "已暂停定时任务"
		if action == "resume" {
			nextStatus = string(model.AutomationActive)
			actionLabel = "已恢复定时任务"
		}
		updated, err := automationutil.ApplyUpdate(ctx, s.repo, existing, automationutil.UpdatePatch{
			Status: &nextStatus,
		}, time.Now().UTC())
		if err != nil {
			return toolErrorJSON(err.Error()), "更新状态失败"
		}
		saved, err := s.repo.UpdateAutomation(ctx, updated)
		if err != nil {
			return toolErrorJSON("更新定时任务状态失败: " + err.Error()), "保存失败"
		}
		encoded, _ := json.Marshal(map[string]any{
			"status":     "ok",
			"automation": compactAutomationView(*saved),
		})
		return string(encoded), fmt.Sprintf("%s %s", actionLabel, saved.Name)

	case "delete":
		autoID := strings.TrimSpace(args.AutomationID)
		if autoID == "" {
			return toolErrorJSON("缺少必填参数 automation_id"), "缺少任务 ID"
		}
		if err := s.repo.DeleteAutomation(ctx, userID, autoID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return toolErrorJSON("未找到指定的定时任务: " + autoID), "任务不存在"
			}
			return toolErrorJSON("删除定时任务失败: " + err.Error()), "删除失败"
		}
		encoded, _ := json.Marshal(map[string]any{
			"status":        "ok",
			"automation_id": autoID,
			"deleted":       true,
		})
		return string(encoded), fmt.Sprintf("已删除定时任务 %s", autoID)

	default:
		return toolErrorJSON("不支持的 action 操作，可选值：create、list、pause、resume、delete"), "未知操作"
	}
}

func compactAutomationView(a model.AgentAutomation) map[string]any {
	view := map[string]any{
		"id":              a.ID,
		"name":            a.Name,
		"type":            a.ScheduleType,
		"timezone":        a.Timezone,
		"target_type":     a.TargetType,
		"status":          a.Status,
		"notify_policy":   a.NotifyPolicy,
		"created_by_tool": a.CreatedByTool,
	}
	if a.CronExpression != "" {
		view["expression"] = a.CronExpression
	}
	if a.RunAt != nil {
		view["run_at"] = a.RunAt.UTC().Format(time.RFC3339)
	}
	if a.NextRunAt != nil {
		view["next_run_at"] = a.NextRunAt.UTC().Format(time.RFC3339)
	}
	if a.LastRunAt != nil {
		view["last_run_at"] = a.LastRunAt.UTC().Format(time.RFC3339)
	}
	if a.LastStatus != "" {
		view["last_status"] = a.LastStatus
	}
	if a.SandboxID != "" {
		view["sandbox_id"] = a.SandboxID
	}
	if a.AgentID != "" {
		view["agent_id"] = a.AgentID
	}
	return view
}
