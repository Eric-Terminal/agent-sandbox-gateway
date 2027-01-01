package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

// sessionHub 管理所有活跃 AgentSession 的后台协程取消句柄、插话队列与实时事件订阅通道。
type sessionHub struct {
	mu       sync.Mutex
	runtimes map[string]*sessionRuntime
}

func newSessionHub() *sessionHub {
	return &sessionHub{
		runtimes: make(map[string]*sessionRuntime),
	}
}

func (h *sessionHub) getOrCreate(sessionID string) *sessionRuntime {
	h.mu.Lock()
	defer h.mu.Unlock()
	rt, ok := h.runtimes[sessionID]
	if !ok {
		rt = &sessionRuntime{
			subs: make(map[int]chan model.AgentSessionEvent),
		}
		h.runtimes[sessionID] = rt
	}
	return rt
}

func (h *sessionHub) remove(sessionID string) {
	h.mu.Lock()
	rt, ok := h.runtimes[sessionID]
	delete(h.runtimes, sessionID)
	h.mu.Unlock()
	if ok && rt != nil {
		rt.cancelTurn()
	}
}

func (h *sessionHub) cancelAll() {
	h.mu.Lock()
	rts := make([]*sessionRuntime, 0, len(h.runtimes))
	for _, rt := range h.runtimes {
		rts = append(rts, rt)
	}
	h.mu.Unlock()
	for _, rt := range rts {
		rt.cancelTurn()
	}
}

type sessionRuntime struct {
	mu            sync.Mutex
	running       bool
	turnID        string
	cancel        context.CancelFunc
	steeringQueue []string
	nextSubID     int
	subs          map[int]chan model.AgentSessionEvent
}

func (rt *sessionRuntime) tryBeginTurn(turnID string, cancel context.CancelFunc) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.running {
		return false
	}
	rt.running = true
	rt.turnID = turnID
	rt.cancel = cancel
	rt.steeringQueue = nil
	return true
}

func (rt *sessionRuntime) finishTurn() {
	rt.mu.Lock()
	rt.running = false
	rt.turnID = ""
	rt.cancel = nil
	rt.steeringQueue = nil
	rt.mu.Unlock()
}

func (rt *sessionRuntime) isRunning() bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.running
}

func (rt *sessionRuntime) enqueueSteering(content string) (turnID string, ok bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if !rt.running {
		return "", false
	}
	rt.steeringQueue = append(rt.steeringQueue, content)
	return rt.turnID, true
}

func (rt *sessionRuntime) drainSteering() []string {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if len(rt.steeringQueue) == 0 {
		return nil
	}
	out := append([]string(nil), rt.steeringQueue...)
	rt.steeringQueue = nil
	return out
}

func (rt *sessionRuntime) cancelTurn() bool {
	rt.mu.Lock()
	cancel := rt.cancel
	wasRunning := rt.running
	rt.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return wasRunning
}

func (rt *sessionRuntime) subscribe() (int, chan model.AgentSessionEvent) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.nextSubID++
	id := rt.nextSubID
	ch := make(chan model.AgentSessionEvent, 256)
	rt.subs[id] = ch
	return id, ch
}

func (rt *sessionRuntime) unsubscribe(id int) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	delete(rt.subs, id)
}

func (rt *sessionRuntime) publish(ev model.AgentSessionEvent) {
	rt.mu.Lock()
	subs := make([]chan model.AgentSessionEvent, 0, len(rt.subs))
	for _, ch := range rt.subs {
		subs = append(subs, ch)
	}
	rt.mu.Unlock()

	for _, ch := range subs {
		select {
		case ch <- ev:
		default:
			// 慢消费者通道满时不阻塞后台执行，SSE 读取端会按 seq 自动从数据库补齐缺失事件
		}
	}
}

func isTerminalSessionEvent(eventType string) bool {
	switch eventType {
	case "turn.completed", "turn.failed", "turn.cancelled":
		return true
	default:
		return false
	}
}

// emitSessionEvent 将事件持久化写入数据库并实时广播至该会话的所有内存订阅者。
func (s *Server) emitSessionEvent(
	rt *sessionRuntime,
	sessionID, turnID, eventType string,
	payload any,
) (*model.AgentSessionEvent, error) {
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		rawPayload = []byte("{}")
	}
	dbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ev, err := s.repo.AppendAgentSessionEvent(dbCtx, sessionID, turnID, eventType, rawPayload)
	if err != nil {
		return nil, err
	}
	if rt != nil && ev != nil {
		rt.publish(*ev)
	}
	return ev, nil
}

// startAgentSessionTurn 原子抢占会话执行权并启动独立于客户端 HTTP 连接的后台 Turn 协程。
func (s *Server) startAgentSessionTurn(
	sess *model.AgentSession,
	auth *model.ResolvedAuth,
	inputMsgs []model.ChatMessage,
	fileIDs []string,
	resolvedEnv resolvedSandboxEnv,
	skills []model.Skill,
	publicBaseURL string,
) (string, error) {
	rt := s.sessions.getOrCreate(sess.ID)
	turnID := "turn_" + randomHex(8)
	turnCtx, cancel := context.WithCancel(context.Background())

	if !rt.tryBeginTurn(turnID, cancel) {
		cancel()
		return "", errors.New("当前会话正在运行中，请使用 steering 插话或 cancel 取消")
	}

	sessCopy := *sess
	sessCopy.Messages = append([]model.ChatMessage(nil), sess.Messages...)
	sessCopy.Status = model.SessionRunning
	sessCopy.UpdatedAt = time.Now()

	dbCtx, dbCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := s.repo.UpdateAgentSession(dbCtx, &sessCopy); err != nil {
		dbCancel()
		rt.finishTurn()
		cancel()
		return "", fmt.Errorf("更新会话运行状态失败: %w", err)
	}
	dbCancel()

	authCopy := *auth
	inCopy := append([]model.ChatMessage(nil), inputMsgs...)
	filesCopy := append([]string(nil), fileIDs...)
	skillsCopy := append([]model.Skill(nil), skills...)

	s.bgWg.Add(1)
	go func() {
		defer s.bgWg.Done()
		defer cancel()
		defer rt.finishTurn()

		s.runAgentSessionTurn(
			turnCtx,
			rt,
			&sessCopy,
			&authCopy,
			turnID,
			inCopy,
			filesCopy,
			resolvedEnv,
			skillsCopy,
			publicBaseURL,
		)
	}()

	return turnID, nil
}

// runAgentSessionTurn 执行单轮持久化后台 Agent 循环：流式推送思考/文本/工具事件、每步工具后应用插话并支持实时中断。
func (s *Server) runAgentSessionTurn(
	ctx context.Context,
	rt *sessionRuntime,
	sess *model.AgentSession,
	auth *model.ResolvedAuth,
	turnID string,
	inputMsgs []model.ChatMessage,
	fileIDs []string,
	resolvedEnv resolvedSandboxEnv,
	skills []model.Skill,
	publicBaseURL string,
) {
	sbxSess := newSandboxSessionWithSkills(s, auth.User, sess.SandboxID, skills)
	sbxSess.bindAutomationContext(auth.Channel.ID, sess.AgentID)
	ctx, trk := s.beginTrackedCall(ctx, auth, "agent_session", sess.Model, true, sbxSess)
	defer trk.Finish(ctx)

	saveSessionState := func(status model.AgentSessionStatus) {
		sess.Status = status
		if bid := sbxSess.BoundSandboxID(); bid != "" {
			sess.SandboxID = bid
		}
		sess.UpdatedAt = time.Now()
		dbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.repo.UpdateAgentSession(dbCtx, sess)
	}

	finishCancelled := func() {
		trk.MarkCanceled()
		saveSessionState(model.SessionCancelled)
		_, _ = s.emitSessionEvent(rt, sess.ID, turnID, "turn.cancelled", map[string]any{
			"reason":     "当前任务已被取消",
			"sandbox_id": sbxSess.BoundSandboxID(),
		})
	}

	finishFailed := func(msg string) {
		trk.MarkError()
		saveSessionState(model.SessionFailed)
		_, _ = s.emitSessionEvent(rt, sess.ID, turnID, "turn.failed", map[string]any{
			"error":      msg,
			"sandbox_id": sbxSess.BoundSandboxID(),
		})
	}

	_, _ = s.emitSessionEvent(rt, sess.ID, turnID, "turn.started", map[string]any{
		"turn_id":    turnID,
		"model":      sess.Model,
		"sandbox_id": sess.SandboxID,
	})

	processedInput, err := s.ingestMessagesAttachments(ctx, auth.User.ID, sbxSess, inputMsgs, fileIDs)
	if err != nil {
		if errors.Is(ctx.Err(), context.Canceled) {
			finishCancelled()
			return
		}
		finishFailed(err.Error())
		return
	}

	for _, m := range processedInput {
		sess.Messages = append(sess.Messages, m)
		if m.Role == "user" {
			_, _ = s.emitSessionEvent(rt, sess.ID, turnID, "message.user", map[string]any{
				"content": extractCanonicalText(m.Content),
			})
		}
	}

	buildUpstreamMessages := func() []model.ChatMessage {
		msgs := append([]model.ChatMessage(nil), sess.Messages...)
		if strings.TrimSpace(sess.Instructions) != "" {
			msgs = prependInstructions(msgs, strings.TrimSpace(sess.Instructions))
		}
		msgs = InjectSandboxSystemPrompt(msgs, resolvedEnv.SortedKeys...)
		msgs = injectSkillsCatalogPrompt(msgs, skills)
		return msgs
	}

	applySteeringIfAny := func() bool {
		queued := rt.drainSteering()
		if len(queued) == 0 {
			return false
		}
		for _, text := range queued {
			sess.Messages = append(sess.Messages, model.ChatMessage{
				Role:    "user",
				Content: mustJSONString(text),
			})
			_, _ = s.emitSessionEvent(rt, sess.ID, turnID, "steering.applied", map[string]any{
				"content": text,
			})
		}
		return true
	}

	currentTools := MergeToolDefinitions(nil)
	maxSteps := s.cfg.Harness.MaxToolSteps
	var lastAssistantText string

	for stepIdx := 0; stepIdx <= maxSteps; stepIdx++ {
		if ctx.Err() != nil {
			finishCancelled()
			return
		}

		// 每步向模型发起请求前排空插话队列，确保用户在工具执行期间插入的指令立即进入上下文
		applySteeringIfAny()

		upstreamMsgs := buildUpstreamMessages()
		payload, err := buildUpstreamPayload(nil, sess.Model, upstreamMsgs, currentTools, true)
		if err != nil {
			finishFailed("构造上游请求失败: " + err.Error())
			return
		}

		stepRes, err := s.callUpstreamStream(ctx, auth, payload, func(_ upstreamChunkMeta, contentDelta, reasoningDelta string) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if reasoningDelta != "" {
				_, _ = s.emitSessionEvent(rt, sess.ID, turnID, "reasoning.delta", map[string]any{
					"delta": reasoningDelta,
				})
			}
			if contentDelta != "" {
				_, _ = s.emitSessionEvent(rt, sess.ID, turnID, "output_text.delta", map[string]any{
					"delta": contentDelta,
				})
			}
			return nil
		})
		if err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				finishCancelled()
				return
			}
			finishFailed(formatUpstreamErr(err))
			return
		}

		if len(stepRes.ToolCalls) == 0 {
			lastAssistantText = stepRes.Content
			sess.Messages = append(sess.Messages, model.ChatMessage{
				Role:    "assistant",
				Content: mustJSONString(stepRes.Content),
			})
			// 若在最后输出期间收到新插话且未超步数上限，继续响应插话而不提前结束
			if stepIdx < maxSteps && applySteeringIfAny() {
				continue
			}
			saveSessionState(model.SessionCompleted)
			_, _ = s.emitSessionEvent(rt, sess.ID, turnID, "turn.completed", map[string]any{
				"output_text": lastAssistantText,
				"sandbox_id":  sbxSess.BoundSandboxID(),
			})
			return
		}

		builtinCalls, _ := splitToolCalls(stepRes.ToolCalls)
		if len(builtinCalls) == 0 {
			lastAssistantText = stepRes.Content
			sess.Messages = append(sess.Messages, model.ChatMessage{
				Role:      "assistant",
				Content:   optionalJSONString(stepRes.Content),
				ToolCalls: stepRes.ToolCalls,
			})
			saveSessionState(model.SessionCompleted)
			_, _ = s.emitSessionEvent(rt, sess.ID, turnID, "turn.completed", map[string]any{
				"output_text": lastAssistantText,
				"sandbox_id":  sbxSess.BoundSandboxID(),
			})
			return
		}

		if stepIdx >= maxSteps {
			sess.Messages = append(sess.Messages, model.ChatMessage{
				Role:      "assistant",
				Content:   optionalJSONString(stepRes.Content),
				ToolCalls: builtinCalls,
			})
			for _, tc := range builtinCalls {
				sess.Messages = append(sess.Messages, model.ChatMessage{
					Role:       "tool",
					ToolCallID: tc.ID,
					Name:       tc.Function.Name,
					Content:    mustJSONString(toolErrorJSON("已达到单轮最大工具调用步数上限，请立即停止调用工具并总结当前结果")),
				})
			}
			currentTools = nil
			continue
		}

		sandboxID, err := s.ensureSandboxForBuiltinCalls(ctx, sbxSess, builtinCalls)
		if err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				finishCancelled()
				return
			}
			finishFailed("获取或启动沙箱失败: " + err.Error())
			return
		}

		sess.Messages = append(sess.Messages, model.ChatMessage{
			Role:      "assistant",
			Content:   optionalJSONString(stepRes.Content),
			ToolCalls: builtinCalls,
		})

		for _, tc := range builtinCalls {
			if ctx.Err() != nil {
				finishCancelled()
				return
			}
			_, _ = s.emitSessionEvent(rt, sess.ID, turnID, "tool.call", map[string]any{
				"call_id":   tc.ID,
				"name":      tc.Function.Name,
				"arguments": tc.Function.Arguments,
			})
			toolOutput, summary := s.execBuiltinToolTracked(ctx, sbxSess, sandboxID, publicBaseURL, resolvedEnv.EnvPairs, tc)
			if ctx.Err() != nil {
				finishCancelled()
				return
			}
			_, _ = s.emitSessionEvent(rt, sess.ID, turnID, "tool.output", map[string]any{
				"call_id": tc.ID,
				"name":    tc.Function.Name,
				"output":  toolOutput,
				"summary": summary,
			})
			sess.Messages = append(sess.Messages, model.ChatMessage{
				Role:       "tool",
				ToolCallID: tc.ID,
				Name:       tc.Function.Name,
				Content:    mustJSONString(toolOutput),
			})
		}
	}

	saveSessionState(model.SessionCompleted)
	_, _ = s.emitSessionEvent(rt, sess.ID, turnID, "turn.completed", map[string]any{
		"output_text": lastAssistantText,
		"sandbox_id":  sbxSess.BoundSandboxID(),
	})
}
