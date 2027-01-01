package harness

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/automationutil"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/cronexpr"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

const (
	automationSchedulerInterval = 15 * time.Second
	automationTickBatchLimit    = 32
	automationPreviewMaxRunes   = 500
)

type automationUnattendedCtxKey struct{}

// withAutomationUnattendedContext 标记当前执行上下文来自后台无人值守定时任务，供内置工具实施防递归调度拦截。
func withAutomationUnattendedContext(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, automationUnattendedCtxKey{}, true)
}

// isAutomationUnattendedContext 判断当前执行上下文是否处于后台无人值守定时任务运行期。
func isAutomationUnattendedContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(automationUnattendedCtxKey{}).(bool)
	return v
}

// StartAutomationScheduler 启动后台 Cron 轮询调度协程，每 15 秒扫描到期定时任务并响应 ctx.Done() 优雅退出。
func (s *Server) StartAutomationScheduler(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.bgWg.Add(1)
	go func() {
		defer s.bgWg.Done()
		ticker := time.NewTicker(automationSchedulerInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.RunSchedulerTick(ctx, time.Now().UTC())
			}
		}
	}()
}

// RunSchedulerTick 执行单次确定性到期扫描与任务派发，返回本次成功派发（或跳过落库）的到期任务数；可供单元测试直接推进时间验证。
func (s *Server) RunSchedulerTick(ctx context.Context, now time.Time) int {
	if ctx == nil {
		ctx = context.Background()
	}
	nowUTC := now.UTC()

	dueList, err := s.repo.ListDueAutomations(ctx, nowUTC, automationTickBatchLimit)
	if err != nil {
		slog.Warn("扫描到期定时任务失败", "err", err)
		return 0
	}

	dispatched := 0
	for i := range dueList {
		if ctx.Err() != nil {
			break
		}
		auto := dueList[i]

		// 立即推进并持久化下一次触发时刻，防止下一轮 tick 在后台执行尚未结束前重复捞出同一任务。
		switch auto.ScheduleType {
		case model.AutomationPeriodic:
			sched, pErr := cronexpr.Parse(auto.CronExpression, auto.Timezone)
			if pErr != nil {
				auto.Status = model.AutomationPaused
				auto.NextRunAt = nil
				auto.LastStatus = "failed"
				auto.LastError = "Cron 表达式无效，已自动暂停: " + pErr.Error()
				_, _ = s.repo.UpdateAutomation(ctx, &auto)
				continue
			}
			next, ok := sched.Next(nowUTC)
			if !ok {
				auto.Status = model.AutomationPaused
				auto.NextRunAt = nil
				auto.LastStatus = "failed"
				auto.LastError = "Cron 表达式没有未来的有效触发时间，已自动暂停"
				_, _ = s.repo.UpdateAutomation(ctx, &auto)
				continue
			}
			auto.NextRunAt = &next
			if _, uErr := s.repo.UpdateAutomation(ctx, &auto); uErr != nil {
				slog.Warn("推进周期定时任务下次触发时刻失败", "automation_id", auto.ID, "err", uErr)
				continue
			}

		case model.AutomationOneTime:
			auto.NextRunAt = nil
			if _, uErr := s.repo.UpdateAutomation(ctx, &auto); uErr != nil {
				slog.Warn("清空单次预约任务下次触发时刻失败", "automation_id", auto.ID, "err", uErr)
				continue
			}

		default:
			continue
		}

		if _, dErr := s.dispatchAutomationExecution(ctx, &auto, "scheduled", nowUTC); dErr != nil {
			slog.Warn("派发定时任务执行失败", "automation_id", auto.ID, "err", dErr)
			continue
		}
		dispatched++
	}
	return dispatched
}

// TriggerAutomation 手动或编程式立即触发指定定时任务，供 /v1/agents/automations/{id}/invocations 与 Web 控制面共用。
func (s *Server) TriggerAutomation(
	ctx context.Context,
	userID int64,
	automationID string,
	triggerSource string,
) (*model.AutomationInvocation, error) {
	auto, err := s.repo.GetAutomation(ctx, userID, strings.TrimSpace(automationID))
	if err != nil {
		return nil, err
	}
	src := strings.TrimSpace(triggerSource)
	if src == "" {
		src = "manual"
	}
	return s.dispatchAutomationExecution(ctx, auto, src, time.Now().UTC())
}

func (s *Server) dispatchAutomationExecution(
	ctx context.Context,
	auto *model.AgentAutomation,
	triggerSource string,
	now time.Time,
) (*model.AutomationInvocation, error) {
	nowUTC := now.UTC()

	// 单任务防重叠互斥检查
	s.autoMu.Lock()
	if s.runningAutos == nil {
		s.runningAutos = make(map[string]bool)
	}
	alreadyRunning := s.runningAutos[auto.ID]
	if !alreadyRunning {
		s.runningAutos[auto.ID] = true
	}
	s.autoMu.Unlock()

	if alreadyRunning {
		if triggerSource == "manual" {
			return nil, automationutil.ErrAlreadyRunning
		}
		// 定时触发遇到上一次仍未结束时记录 skipped 并直接返回
		finishedAt := nowUTC
		skippedInv := &model.AutomationInvocation{
			ID:            "inv_" + randomHex(12),
			AutomationID:  auto.ID,
			UserID:        auto.UserID,
			TriggerSource: triggerSource,
			SandboxID:     auto.SandboxID,
			Status:        "skipped",
			ErrorText:     "上一次触发仍在执行中，本次自动跳过",
			StartedAt:     nowUTC,
			FinishedAt:    &finishedAt,
		}
		created, err := s.repo.CreateAutomationInvocation(ctx, skippedInv)
		if err != nil {
			return nil, err
		}
		autoCopy := *auto
		autoCopy.LastRunAt = &nowUTC
		autoCopy.LastStatus = "skipped"
		autoCopy.LastError = skippedInv.ErrorText
		_, _ = s.repo.UpdateAutomation(ctx, &autoCopy)
		return created, nil
	}

	releaseRunning := func() {
		s.autoMu.Lock()
		delete(s.runningAutos, auto.ID)
		s.autoMu.Unlock()
	}

	inv := &model.AutomationInvocation{
		ID:            "inv_" + randomHex(12),
		AutomationID:  auto.ID,
		UserID:        auto.UserID,
		TriggerSource: triggerSource,
		SandboxID:     auto.SandboxID,
		Status:        "running",
		StartedAt:     nowUTC,
	}
	createdInv, err := s.repo.CreateAutomationInvocation(ctx, inv)
	if err != nil {
		releaseRunning()
		return nil, err
	}

	autoCopy := *auto
	autoCopy.LastRunAt = &nowUTC
	autoCopy.LastStatus = "running"
	autoCopy.LastError = ""
	if _, err := s.repo.UpdateAutomation(ctx, &autoCopy); err != nil {
		slog.Warn("更新定时任务运行中状态失败", "automation_id", auto.ID, "err", err)
	}

	bgCtx, cancel := context.WithCancel(context.Background())
	cancelKey := "auto_" + createdInv.ID
	s.registerBackgroundCancel(cancelKey, cancel)

	invCopy := *createdInv
	s.bgWg.Add(1)
	go func() {
		defer s.bgWg.Done()
		defer s.unregisterBackgroundCancel(cancelKey)
		defer cancel()
		defer releaseRunning()

		s.runAutomationUnattended(bgCtx, autoCopy, invCopy, triggerSource)
	}()

	return createdInv, nil
}

func (s *Server) runAutomationUnattended(
	runCtx context.Context,
	auto model.AgentAutomation,
	inv model.AutomationInvocation,
	triggerSource string,
) {
	finalize := func(status, sessionID, turnID, sandboxID, preview, errText string, writeBackSession bool) {
		dbCtx, dbCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer dbCancel()

		finishedAt := time.Now().UTC()
		inv.SessionID = sessionID
		inv.TurnID = turnID
		inv.SandboxID = sandboxID
		inv.Status = status
		inv.OutputPreview = preview
		inv.ErrorText = errText
		inv.FinishedAt = &finishedAt
		_ = s.repo.UpdateAutomationInvocation(dbCtx, &inv)

		// 重新读取最新任务记录，防止覆盖用户在执行期间修改的计划/名称/暂停状态。
		latest, gErr := s.repo.GetAutomation(dbCtx, auto.UserID, auto.ID)
		if gErr != nil || latest == nil {
			return
		}
		latest.LastStatus = status
		latest.LastError = errText
		if writeBackSession && latest.TargetType == model.AutomationTargetExistingSession && latest.TargetSessionID == "" && sessionID != "" {
			latest.TargetSessionID = sessionID
		}
		if latest.TargetType == model.AutomationTargetExistingSession && latest.SandboxID == "" && sandboxID != "" {
			latest.SandboxID = sandboxID
		}
		if latest.ScheduleType == model.AutomationOneTime && triggerSource == "scheduled" {
			latest.Status = model.AutomationCompleted
			latest.NextRunAt = nil
		}
		savedAuto, _ := s.repo.UpdateAutomation(dbCtx, latest)

		if status == "completed" || status == "failed" {
			if fnPtr := s.automationNotifier.Load(); fnPtr != nil && *fnPtr != nil {
				notifyFn := *fnPtr
				autoSnap := *latest
				if savedAuto != nil {
					autoSnap = *savedAuto
				}
				invSnap := inv
				s.bgWg.Add(1)
				go func() {
					defer s.bgWg.Done()
					nCtx, nCancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer nCancel()
					notifyFn(nCtx, autoSnap, invSnap)
				}()
			}
		}
	}

	user, err := s.repo.GetUserByID(runCtx, auto.UserID)
	if err != nil {
		finalize("failed", "", "", auto.SandboxID, "", "读取所属用户失败: "+err.Error(), false)
		return
	}
	if user.Status != model.StatusActive {
		finalize("failed", "", "", auto.SandboxID, "", "所属用户未处于激活状态，已取消本次定时执行", false)
		return
	}

	channel, err := s.repo.GetAccessibleUpstreamChannel(runCtx, user.ID, auto.ChannelID)
	if err != nil {
		finalize("failed", "", "", auto.SandboxID, "", "读取绑定的原 API 渠道失败: "+err.Error(), false)
		return
	}
	if quotaErr := s.checkUsageQuotas(runCtx, user, channel, nil); quotaErr != nil {
		finalize("failed", "", "", auto.SandboxID, "", quotaErr.Message, false)
		return
	}
	if strings.TrimSpace(channel.BaseURL) == "" {
		finalize("failed", "", "", auto.SandboxID, "", "绑定的原 API 渠道未配置 Base URL", false)
		return
	}
	if strings.TrimSpace(channel.EncryptedAPIKey) == "" {
		finalize("failed", "", "", auto.SandboxID, "", "绑定的原 API 渠道未配置上游 API Key，无法无人值守执行", false)
		return
	}
	plainKey, err := s.vault.DecryptString(channel.EncryptedAPIKey)
	if err != nil {
		finalize("failed", "", "", auto.SandboxID, "", "解密上游渠道密钥失败: "+err.Error(), false)
		return
	}

	auth := model.ResolvedAuth{
		User:                *user,
		Channel:             *channel,
		DefaultAgentID:      auto.AgentID,
		PlainUpstreamAPIKey: plainKey,
	}

	agentCtx, err := s.resolveAgentContext(runCtx, &auth, auto.AgentID, auto.Model)
	if err != nil {
		finalize("failed", "", "", auto.SandboxID, "", "解析 Agent 上下文失败: "+err.Error(), false)
		return
	}
	if agentCtx.EffectiveModel == "" {
		finalize("failed", "", "", auto.SandboxID, "", "未指定有效模型且渠道未配置默认模型", false)
		return
	}

	resolvedEnv, envErr := s.resolveRequestSandboxEnvWithAgent(runCtx, user.ID, nil, nil, agentCtx.AgentEnv)
	if envErr != nil {
		finalize("failed", "", "", auto.SandboxID, "", "加载沙箱环境变量失败: "+envErr.Message, false)
		return
	}

	agentID := ""
	if agentCtx.Agent != nil {
		agentID = agentCtx.Agent.ID
	}

	// 获取或创建关联的持久化 AgentSession，方便客户端实时流式观看或事后回看执行轨迹。
	var sess *model.AgentSession
	createdNewSession := false
	if auto.TargetType == model.AutomationTargetExistingSession && auto.TargetSessionID != "" {
		if existingSess, sErr := s.repo.GetAgentSession(runCtx, user.ID, auto.TargetSessionID); sErr == nil && existingSess != nil {
			sess = existingSess
		} else if sErr != nil && !errors.Is(sErr, store.ErrNotFound) {
			finalize("failed", "", "", auto.SandboxID, "", "加载目标会话失败: "+sErr.Error(), false)
			return
		}
	}
	if sess == nil {
		now := time.Now().UTC()
		createdSess, cErr := s.repo.CreateAgentSession(runCtx, &model.AgentSession{
			ID:           "sess_" + randomHex(12),
			UserID:       user.ID,
			ChannelID:    channel.ID,
			AgentID:      agentID,
			SandboxID:    auto.SandboxID,
			Model:        agentCtx.EffectiveModel,
			Instructions: agentCtx.Instructions,
			Title:        "[定时] " + auto.Name,
			Status:       model.SessionIdle,
			Messages:     []model.ChatMessage{},
			LastSeq:      0,
			CreatedAt:    now,
			UpdatedAt:    now,
		})
		if cErr != nil {
			finalize("failed", "", "", auto.SandboxID, "", "创建定时执行会话失败: "+cErr.Error(), false)
			return
		}
		sess = createdSess
		createdNewSession = true
	}

	rt := s.sessions.getOrCreate(sess.ID)
	turnID := "turn_" + randomHex(8)
	turnCtx, turnCancel := context.WithCancel(withAutomationUnattendedContext(runCtx))

	if !rt.tryBeginTurn(turnID, turnCancel) {
		turnCancel()
		finalize("skipped", sess.ID, "", sess.SandboxID, "", "目标会话当前正在运行中，本次定时触发已跳过", createdNewSession)
		return
	}

	// 抢占会话成功：写入 running 状态并预先回填 invocation 的 session_id / turn_id，便于前端实时查看执行流。
	sessCopy := *sess
	sessCopy.Messages = append([]model.ChatMessage(nil), sess.Messages...)
	sessCopy.Status = model.SessionRunning
	sessCopy.UpdatedAt = time.Now().UTC()
	{
		dbCtx, dbCancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.repo.UpdateAgentSession(dbCtx, &sessCopy)
		inv.SessionID = sessCopy.ID
		inv.TurnID = turnID
		_ = s.repo.UpdateAutomationInvocation(dbCtx, &inv)
		dbCancel()
	}

	func() {
		defer turnCancel()
		defer rt.finishTurn()

		inputMsgs := []model.ChatMessage{
			{
				Role:    "user",
				Content: mustJSONString(auto.Prompt),
			},
		}
		s.runAgentSessionTurn(
			turnCtx,
			rt,
			&sessCopy,
			&auth,
			turnID,
			inputMsgs,
			nil,
			resolvedEnv,
			agentCtx.Skills,
			s.cfg.PublicBaseURL,
		)
	}()

	dbCtx, dbCancel := context.WithTimeout(context.Background(), 5*time.Second)
	updatedSess, gErr := s.repo.GetAgentSession(dbCtx, user.ID, sessCopy.ID)
	dbCancel()
	if gErr != nil || updatedSess == nil {
		updatedSess = &sessCopy
	}

	sandboxID := updatedSess.SandboxID
	if sandboxID == "" {
		sandboxID = auto.SandboxID
	}
	preview := extractLastAssistantPreview(updatedSess.Messages, automationPreviewMaxRunes)

	if updatedSess.Status == model.SessionFailed || updatedSess.Status == model.SessionCancelled {
		errText := "定时任务执行失败"
		if updatedSess.Status == model.SessionCancelled {
			errText = "定时任务执行被取消"
		}
		finalize("failed", updatedSess.ID, turnID, sandboxID, preview, errText, createdNewSession)
		return
	}

	finalize("completed", updatedSess.ID, turnID, sandboxID, preview, "", createdNewSession)
}

func extractLastAssistantPreview(msgs []model.ChatMessage, maxRunes int) string {
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role != "assistant" {
			continue
		}
		text := strings.TrimSpace(extractCanonicalText(msgs[i].Content))
		if text == "" {
			continue
		}
		runes := []rune(text)
		if maxRunes > 0 && len(runes) > maxRunes {
			return string(runes[:maxRunes])
		}
		return text
	}
	return ""
}
