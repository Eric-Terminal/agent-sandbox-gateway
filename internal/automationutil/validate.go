// Package automationutil 提供定时与预约任务（Automations）的统一参数校验、时间解析与计划重算逻辑，
// 供 OpenAI 数据面 API、内置 AI 工具与 Web 控制面共同复用。
package automationutil

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/cronexpr"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

const (
	// MaxAutomationsPerUser 限制单个用户最多保留的定时任务数量，防止滥用配额。
	MaxAutomationsPerUser = 20
	// MinPeriodicInterval 限制周期定时任务的最短触发间隔，防止高频 Cron 刷爆上游配额。
	MinPeriodicInterval = 5 * time.Minute
	// MaxPromptBytes 限制单条任务指令的最大字节长度。
	MaxPromptBytes = 32768
	// MaxNameRunes 限制任务名称的最大字符长度。
	MaxNameRunes = 80
)

// ErrAlreadyRunning 表示定时任务当前已有正在运行的实例，手动并发触发需返回 409 Conflict。
var ErrAlreadyRunning = errors.New("该定时任务当前正在运行中，请稍后再试")

// ValidationError 表示参数校验或归属检查失败时携带 HTTP 状态码与结构化错误码的错误。
type ValidationError struct {
	Status  int
	Code    string
	Message string
}

func (e *ValidationError) Error() string {
	return e.Message
}

func badRequest(code, msg string) error {
	return &ValidationError{
		Status:  http.StatusBadRequest,
		Code:    code,
		Message: msg,
	}
}

func serverErr(code, msg string) error {
	return &ValidationError{
		Status:  http.StatusInternalServerError,
		Code:    code,
		Message: msg,
	}
}

// CreateInput 封装创建定时任务所需的归一化入参。
type CreateInput struct {
	ID              string
	ChannelID       int64
	AgentID         string
	Model           string
	Name            string
	ScheduleType    string
	CronExpression  string
	Timezone        string
	RunAt           *time.Time
	TargetType      string
	TargetSessionID string
	SandboxID       string
	Prompt          string
	Status          string
	NotifyPolicy    string
	CreatedByTool   bool
}

// UpdatePatch 封装部分更新定时任务的可选字段，nil 表示保持原值不变。
type UpdatePatch struct {
	ChannelID       *int64
	AgentID         *string
	Model           *string
	Name            *string
	ScheduleType    *string
	CronExpression  *string
	Timezone        *string
	RunAt           *time.Time
	RunAtSet        bool
	TargetType      *string
	TargetSessionID *string
	SandboxID       *string
	Prompt          *string
	Status          *string
	NotifyPolicy    *string
}

// ParseFlexibleTime 解析 RFC3339 时间字符串或 Unix 秒数（整数/浮点数），统一转换为 UTC。
func ParseFlexibleTime(raw json.RawMessage) (*time.Time, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return nil, fmt.Errorf("run_at 时间字符串格式无效: %w", err)
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return nil, nil
		}
		if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			u := t.UTC()
			return &u, nil
		}
		if sec, err := strconv.ParseInt(s, 10, 64); err == nil && sec > 0 {
			u := time.Unix(sec, 0).UTC()
			return &u, nil
		}
		return nil, errors.New("run_at 必须为 RFC3339 时间字符串或 Unix 秒时间戳")
	}

	var num float64
	if err := json.Unmarshal(trimmed, &num); err != nil || math.IsNaN(num) || math.IsInf(num, 0) || num <= 0 {
		return nil, errors.New("run_at 必须为 RFC3339 时间字符串或有效的 Unix 秒时间戳")
	}
	sec, frac := math.Modf(num)
	u := time.Unix(int64(sec), int64(frac*float64(time.Second))).UTC()
	return &u, nil
}

// DeriveNameFromPrompt 在内置工具未提供任务名称时，自动截取 prompt 前 24 个字符作为可读名称。
func DeriveNameFromPrompt(prompt string) string {
	clean := strings.Join(strings.Fields(strings.TrimSpace(prompt)), " ")
	if clean == "" {
		return "未命名定时任务"
	}
	runes := []rune(clean)
	if len(runes) > 24 {
		return string(runes[:24])
	}
	return clean
}

// BuildForCreate 校验单用户配额与全部字段并构造可直接持久化的 AgentAutomation。
func BuildForCreate(
	ctx context.Context,
	repo store.Repository,
	userID int64,
	defaultChannelID int64,
	in CreateInput,
	now time.Time,
) (*model.AgentAutomation, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	existing, err := repo.ListAutomations(ctx, userID)
	if err != nil {
		return nil, serverErr("list_automations_failed", "查询现有定时任务数量失败: "+err.Error())
	}
	if len(existing) >= MaxAutomationsPerUser {
		return nil, badRequest("automation_quota_exceeded", fmt.Sprintf("单用户最多只能创建 %d 个定时任务，请先删除不再使用的任务", MaxAutomationsPerUser))
	}

	status := model.AutomationStatus(strings.ToLower(strings.TrimSpace(in.Status)))
	if status == "" {
		status = model.AutomationActive
	}
	if status != model.AutomationActive && status != model.AutomationPaused {
		return nil, badRequest("invalid_status", "创建任务时 status 仅支持 active 或 paused")
	}

	channelID := in.ChannelID
	if channelID <= 0 {
		channelID = defaultChannelID
	}

	candidate := &model.AgentAutomation{
		ID:              strings.TrimSpace(in.ID),
		UserID:          userID,
		ChannelID:       channelID,
		AgentID:         strings.TrimSpace(in.AgentID),
		Model:           strings.TrimSpace(in.Model),
		Name:            strings.TrimSpace(in.Name),
		ScheduleType:    model.AutomationScheduleType(strings.ToLower(strings.TrimSpace(in.ScheduleType))),
		CronExpression:  strings.TrimSpace(in.CronExpression),
		Timezone:        strings.TrimSpace(in.Timezone),
		RunAt:           cloneTimePtr(in.RunAt),
		TargetType:      model.AutomationTargetType(strings.ToLower(strings.TrimSpace(in.TargetType))),
		TargetSessionID: strings.TrimSpace(in.TargetSessionID),
		SandboxID:       strings.TrimSpace(in.SandboxID),
		Prompt:          strings.TrimSpace(in.Prompt),
		Status:          status,
		NotifyPolicy:    strings.ToLower(strings.TrimSpace(in.NotifyPolicy)),
		CreatedByTool:   in.CreatedByTool,
		CreatedAt:       now,
		UpdatedAt:       now,
	}

	if err := validateAndNormalize(ctx, repo, candidate, now); err != nil {
		return nil, err
	}
	return candidate, nil
}

// ApplyUpdate 将部分更新补丁合并至既有任务、校验全部约束并重新计算 NextRunAt。
func ApplyUpdate(
	ctx context.Context,
	repo store.Repository,
	existing *model.AgentAutomation,
	patch UpdatePatch,
	now time.Time,
) (*model.AgentAutomation, error) {
	if existing == nil {
		return nil, badRequest("automation_not_found", "定时任务不存在")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	updated := *existing
	updated.RunAt = cloneTimePtr(existing.RunAt)
	updated.NextRunAt = cloneTimePtr(existing.NextRunAt)
	updated.LastRunAt = cloneTimePtr(existing.LastRunAt)

	if patch.ChannelID != nil {
		updated.ChannelID = *patch.ChannelID
	}
	if patch.AgentID != nil {
		updated.AgentID = strings.TrimSpace(*patch.AgentID)
	}
	if patch.Model != nil {
		updated.Model = strings.TrimSpace(*patch.Model)
	}
	if patch.Name != nil {
		updated.Name = strings.TrimSpace(*patch.Name)
	}
	if patch.ScheduleType != nil {
		updated.ScheduleType = model.AutomationScheduleType(strings.ToLower(strings.TrimSpace(*patch.ScheduleType)))
	}
	if patch.CronExpression != nil {
		updated.CronExpression = strings.TrimSpace(*patch.CronExpression)
	}
	if patch.Timezone != nil {
		updated.Timezone = strings.TrimSpace(*patch.Timezone)
	}
	if patch.RunAtSet {
		updated.RunAt = cloneTimePtr(patch.RunAt)
	}
	if patch.TargetType != nil {
		updated.TargetType = model.AutomationTargetType(strings.ToLower(strings.TrimSpace(*patch.TargetType)))
	}
	if patch.TargetSessionID != nil {
		updated.TargetSessionID = strings.TrimSpace(*patch.TargetSessionID)
	}
	if patch.SandboxID != nil {
		updated.SandboxID = strings.TrimSpace(*patch.SandboxID)
	}
	if patch.Prompt != nil {
		updated.Prompt = strings.TrimSpace(*patch.Prompt)
	}
	if patch.Status != nil {
		st := model.AutomationStatus(strings.ToLower(strings.TrimSpace(*patch.Status)))
		if st != model.AutomationActive && st != model.AutomationPaused && st != model.AutomationCompleted {
			return nil, badRequest("invalid_status", "不支持的任务状态，仅支持 active、paused 或 completed")
		}
		updated.Status = st
	}
	if patch.NotifyPolicy != nil {
		updated.NotifyPolicy = strings.ToLower(strings.TrimSpace(*patch.NotifyPolicy))
	}

	if err := validateAndNormalize(ctx, repo, &updated, now); err != nil {
		return nil, err
	}
	updated.UpdatedAt = now
	return &updated, nil
}

func validateAndNormalize(ctx context.Context, repo store.Repository, auto *model.AgentAutomation, now time.Time) error {
	// 1. 校验任务名称与指令文本
	auto.Name = strings.TrimSpace(auto.Name)
	nameRunes := utf8.RuneCountInString(auto.Name)
	if nameRunes < 1 || nameRunes > MaxNameRunes {
		return badRequest("invalid_name", fmt.Sprintf("任务名称长度须在 1 到 %d 个字符之间", MaxNameRunes))
	}

	auto.Prompt = strings.TrimSpace(auto.Prompt)
	if auto.Prompt == "" {
		return badRequest("missing_prompt", "任务执行指令 prompt 不能为空")
	}
	if len(auto.Prompt) > MaxPromptBytes {
		return badRequest("prompt_too_large", fmt.Sprintf("任务执行指令 prompt 不能超过 %d 字节", MaxPromptBytes))
	}

	// 2. 校验或自动选定原 API 渠道归属（允许用户自有渠道及管理员开放的公共共享渠道）
	var channel *model.UpstreamChannel
	if auto.ChannelID <= 0 {
		channels, err := repo.ListAvailableChannelsForUser(ctx, auto.UserID)
		if err != nil {
			return serverErr("list_channels_failed", "查询可用原 API 渠道失败: "+err.Error())
		}
		if len(channels) == 0 {
			return badRequest("missing_channel", "请先在控制台至少添加一个原 API 渠道")
		}
		ch := channels[0]
		channel = &ch
		auto.ChannelID = ch.ID
	} else {
		ch, err := repo.GetAccessibleUpstreamChannel(ctx, auto.UserID, auto.ChannelID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return badRequest("channel_not_found", "指定的原 API 渠道不存在或无权访问")
			}
			return serverErr("get_channel_failed", "查询原 API 渠道失败: "+err.Error())
		}
		channel = ch
	}

	// 2.5 校验并归一化通知推送策略
	auto.NotifyPolicy = strings.ToLower(strings.TrimSpace(auto.NotifyPolicy))
	if auto.NotifyPolicy == "" {
		auto.NotifyPolicy = "always"
	}
	switch auto.NotifyPolicy {
	case "always", "on_failure", "never":
	default:
		return badRequest("invalid_notify_policy", "不支持的通知策略 notify_policy，仅支持 always、on_failure 或 never")
	}

	// 3. 校验可选 Agent 角色归属
	var agentModel string
	if auto.AgentID != "" {
		ag, err := repo.GetAgentProfile(ctx, auto.UserID, auto.AgentID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return badRequest("agent_not_found", "指定的 Agent 角色不存在或无权访问")
			}
			return serverErr("get_agent_failed", "查询 Agent 角色失败: "+err.Error())
		}
		agentModel = strings.TrimSpace(ag.Model)
	}

	// 4. 校验至少具备一个有效模型来源
	if strings.TrimSpace(auto.Model) == "" && agentModel == "" && strings.TrimSpace(channel.DefaultModel) == "" {
		return badRequest("missing_model", "请指定模型名称，或在所选原 API / Agent 角色中配置默认模型")
	}

	// 5. 校验执行目标类型与目标会话归属
	if auto.TargetType == "" {
		auto.TargetType = model.AutomationTargetNewSession
	}
	if auto.TargetType != model.AutomationTargetNewSession && auto.TargetType != model.AutomationTargetExistingSession {
		return badRequest("invalid_target_type", "不支持的执行目标类型，仅支持 new_session 或 existing_session")
	}
	if auto.TargetSessionID != "" {
		if _, err := repo.GetAgentSession(ctx, auto.UserID, auto.TargetSessionID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return badRequest("session_not_found", "指定的目标会话不存在或无权访问")
			}
			return serverErr("get_session_failed", "校验目标会话失败: "+err.Error())
		}
	}

	// 6. 校验可选沙箱归属
	if auto.SandboxID != "" {
		sb, err := repo.GetSandbox(ctx, auto.SandboxID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return badRequest("sandbox_not_found", "指定的沙箱不存在或无权访问")
			}
			return serverErr("get_sandbox_failed", "校验沙箱归属失败: "+err.Error())
		}
		if sb.UserID != auto.UserID {
			return badRequest("sandbox_not_found", "指定的沙箱不存在或无权访问")
		}
	}

	// 7. 校验定时计划并计算下次触发时间
	switch auto.ScheduleType {
	case model.AutomationPeriodic:
		if auto.CronExpression == "" {
			return badRequest("missing_expression", "周期定时任务必须提供 5 段 Cron 表达式")
		}
		if auto.Timezone == "" {
			auto.Timezone = "UTC"
		}
		sched, err := cronexpr.Parse(auto.CronExpression, auto.Timezone)
		if err != nil {
			return badRequest("invalid_cron", "Cron 表达式或时区无效: "+err.Error())
		}
		if err := sched.ValidateMinInterval(now, MinPeriodicInterval); err != nil {
			return badRequest("cron_interval_too_short", "周期定时任务的触发间隔不能小于 5 分钟")
		}
		auto.Timezone = sched.Timezone()
		auto.RunAt = nil

		if auto.Status == model.AutomationActive {
			next, ok := sched.Next(now)
			if !ok {
				return badRequest("cron_no_future_run", "Cron 表达式没有未来的有效触发时间")
			}
			auto.NextRunAt = &next
		} else {
			auto.NextRunAt = nil
		}

	case model.AutomationOneTime:
		if auto.RunAt == nil || auto.RunAt.IsZero() {
			return badRequest("missing_run_at", "单次预约任务必须提供执行时间 run_at")
		}
		if auto.Timezone == "" {
			auto.Timezone = "UTC"
		} else if _, err := time.LoadLocation(auto.Timezone); err != nil {
			return badRequest("invalid_timezone", fmt.Sprintf("无效的时区 %q", auto.Timezone))
		}
		runAtUTC := auto.RunAt.UTC()
		auto.RunAt = &runAtUTC
		auto.CronExpression = ""

		if auto.Status == model.AutomationActive {
			if !runAtUTC.After(now.Add(-30 * time.Second)) {
				return badRequest("run_at_in_past", "单次预约执行时间必须晚于当前时间")
			}
			next := runAtUTC
			auto.NextRunAt = &next
		} else {
			auto.NextRunAt = nil
		}

	default:
		return badRequest("invalid_schedule_type", "不支持的计划类型，仅支持 periodic 或 one_time")
	}

	return nil
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	cp := t.UTC()
	return &cp
}
