package harness

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

const maxRequestBodyBytes = 32 * 1024 * 1024

// chatCompletionRequest 解析网关核心控制字段，其余未知字段由 rawMap 原样透传。
type chatCompletionRequest struct {
	Model    string                 `json:"model"`
	Messages []model.ChatMessage    `json:"messages"`
	Tools    []model.ToolDefinition `json:"tools,omitempty"`
	Stream   bool                   `json:"stream,omitempty"`
}

// sseWriter 对单个长连接 SSE 输出提供互斥锁保护与安全心跳管理，防止多协程写 ResponseWriter 触发竞态。
type sseWriter struct {
	mu      sync.Mutex
	w       http.ResponseWriter
	flusher http.Flusher
	closed  bool
}

func newSSEWriter(w http.ResponseWriter) *sseWriter {
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	return &sseWriter{w: w, flusher: flusher}
}

func (sw *sseWriter) WriteComment(comment string) error {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.closed {
		return nil
	}
	if _, err := fmt.Fprintf(sw.w, ": %s\n\n", comment); err != nil {
		return err
	}
	if sw.flusher != nil {
		sw.flusher.Flush()
	}
	return nil
}

func (sw *sseWriter) WriteData(payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.closed {
		return nil
	}
	if _, err := fmt.Fprintf(sw.w, "data: %s\n\n", b); err != nil {
		return err
	}
	if sw.flusher != nil {
		sw.flusher.Flush()
	}
	return nil
}

func (sw *sseWriter) WriteNamedEvent(event string, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.closed {
		return nil
	}
	if _, err := fmt.Fprintf(sw.w, "event: %s\ndata: %s\n\n", event, b); err != nil {
		return err
	}
	if sw.flusher != nil {
		sw.flusher.Flush()
	}
	return nil
}

func (sw *sseWriter) WriteDone() error {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	if sw.closed {
		return nil
	}
	if _, err := io.WriteString(sw.w, "data: [DONE]\n\n"); err != nil {
		return err
	}
	if sw.flusher != nil {
		sw.flusher.Flush()
	}
	return nil
}

// StartHeartbeat 启动周期性 ": ping\n\n" 保活协程，返回的 stop 函数会等待协程完全退出以消除 handler 返回后的并发写入。
func (sw *sseWriter) StartHeartbeat(ctx context.Context, interval time.Duration) func() {
	if interval <= 0 {
		interval = 5 * time.Second
	}
	stopCh := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			case <-ticker.C:
				if err := sw.WriteComment("ping"); err != nil {
					return
				}
			}
		}
	}()

	var once sync.Once
	return func() {
		once.Do(func() {
			close(stopCh)
			wg.Wait()
			sw.mu.Lock()
			sw.closed = true
			sw.mu.Unlock()
		})
	}
}

// handleChatCompletions 实现 OpenAI /v1/chat/completions 流式与非流式闭环引擎。
func (s *Server) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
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

	var req chatCompletionRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_json", "请求体 JSON 格式错误: "+err.Error())
		return
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(rawBody, &rawMap); err != nil {
		rawMap = make(map[string]json.RawMessage)
	}

	metaExt, err := extractRequestMetaExtensions(rawMap)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_extension", err.Error())
		return
	}
	agentCtx, err := s.resolveAgentContext(r.Context(), auth, metaExt.AgentID, req.Model)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_agent", err.Error())
		return
	}
	req.Model = agentCtx.EffectiveModel
	if req.Model == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "missing_model", "请求缺少 model 参数且渠道未配置默认模型")
		return
	}
	if len(req.Messages) == 0 {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "missing_messages", "messages 不能为空")
		return
	}

	resolvedEnv, envErr := s.resolveRequestSandboxEnvWithAgent(r.Context(), auth.User.ID, r, rawMap, agentCtx.AgentEnv)
	if envErr != nil {
		writeOpenAIError(w, envErr.Status, envErr.Type, envErr.Code, envErr.Message)
		return
	}

	rehydrated, err := s.RehydrateConversation(r.Context(), auth.User.ID, auth.Channel.ID, req.Messages, r.Header.Get("X-Sandbox-ID"))
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "rehydrate_failed", err.Error())
		return
	}

	sbxSess := newSandboxSessionWithSkills(s, auth.User, rehydrated.PreferredSandboxID, agentCtx.Skills)
	sbxSess.bindAutomationContext(auth.Channel.ID, agentProfileID(agentCtx.Agent))
	ingestedMsgs, err := s.ingestMessagesAttachments(r.Context(), auth.User.ID, sbxSess, rehydrated.Messages, metaExt.FileIDs)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "attachment_ingest_failed", err.Error())
		return
	}
	if agentCtx.Instructions != "" {
		ingestedMsgs = prependInstructions(ingestedMsgs, agentCtx.Instructions)
	}
	upstreamMsgs := injectSkillsCatalogPrompt(InjectSandboxSystemPrompt(ingestedMsgs, resolvedEnv.SortedKeys...), agentCtx.Skills)
	mergedTools := MergeToolDefinitions(req.Tools)

	if req.Stream {
		s.serveChatCompletionsStream(w, r, auth, req, rawMap, upstreamMsgs, mergedTools, sbxSess, resolvedEnv.EnvPairs)
		return
	}
	s.serveChatCompletionsNonStream(w, r, auth, req, rawMap, upstreamMsgs, mergedTools, sbxSess, resolvedEnv.EnvPairs)
}

// sandboxSession 封装单次对话内的沙箱懒加载、复用与技能包自动挂载状态，纯闲聊场景下绝不创建沙箱容器。
type sandboxSession struct {
	server        *Server
	user          model.User
	channelID     int64
	agentID       string
	preferredID   string
	acquiredID    string
	everBoundID   string
	sandboxLoaded bool
	skills        []model.Skill
	skillsMounted bool
	tools         toolUsageCounter
}

func newSandboxSessionWithSkills(s *Server, user model.User, preferredID string, skills []model.Skill) *sandboxSession {
	return &sandboxSession{
		server:      s,
		user:        user,
		preferredID: strings.TrimSpace(preferredID),
		everBoundID: strings.TrimSpace(preferredID),
		skills:      skills,
	}
}

func (ss *sandboxSession) Ensure(ctx context.Context) (string, error) {
	if ss.sandboxLoaded && ss.acquiredID != "" {
		return ss.acquiredID, nil
	}
	info, err := ss.server.sbx.Acquire(ctx, ss.user.ID, ss.user.MaxConcurrentSandboxes, ss.preferredID)
	if err != nil {
		return "", err
	}
	ss.acquiredID = info.ID
	ss.everBoundID = info.ID
	ss.sandboxLoaded = true
	if !ss.skillsMounted && len(ss.skills) > 0 {
		ss.server.mountSkillsToSandbox(ctx, info.ID, ss.skills)
		ss.skillsMounted = true
	}
	return info.ID, nil
}

func (ss *sandboxSession) BoundSandboxID() string {
	return ss.everBoundID
}

// splitToolCalls 将模型本步发起的 tool_calls 拆分为网关内置 sandbox_* 调用与客户端外部工具调用。
func splitToolCalls(calls []model.ToolCall) (builtin []model.ToolCall, external []model.ToolCall) {
	for _, tc := range calls {
		if IsBuiltinTool(tc.Function.Name) {
			builtin = append(builtin, tc)
		} else {
			external = append(external, tc)
		}
	}
	return builtin, external
}

// persistChatTrajectory 在本轮已关联沙箱时，基于客户端视角前缀落库 AnchorHash 与服务端完整展开轨迹。
func (s *Server) persistChatTrajectory(
	ctx context.Context,
	auth *model.ResolvedAuth,
	clientMsgs []model.ChatMessage,
	finalAssistant model.ChatMessage,
	expandedTurn []model.ChatMessage,
	sandboxID string,
) {
	if sandboxID == "" {
		return
	}
	clientView := make([]model.ChatMessage, 0, len(clientMsgs)+1)
	clientView = append(clientView, clientMsgs...)
	clientView = append(clientView, finalAssistant)

	anchorHash := ComputeAnchorHash(auth.User.ID, auth.Channel.ID, clientView)
	if len(expandedTurn) == 0 {
		expandedTurn = []model.ChatMessage{finalAssistant}
	}
	_ = s.repo.SaveTurnTrajectory(ctx, &model.TurnTrajectory{
		AnchorHash:       anchorHash,
		UserID:           auth.User.ID,
		ChannelID:        auth.Channel.ID,
		SandboxID:        sandboxID,
		ExpandedMessages: expandedTurn,
		CreatedAt:        time.Now(),
	})
}

func (s *Server) serveChatCompletionsStream(
	w http.ResponseWriter,
	r *http.Request,
	auth *model.ResolvedAuth,
	req chatCompletionRequest,
	rawMap map[string]json.RawMessage,
	upstreamMsgs []model.ChatMessage,
	mergedTools []model.ToolDefinition,
	sbxSess *sandboxSession,
	sandboxEnv []string,
) {
	ctx := r.Context()
	trk := s.beginCallTrack(auth.User.ID, "chat_completions", req.Model, true, sbxSess)
	defer trk.Finish(ctx)
	publicBaseURL := s.resolvePublicBaseURL(r)
	if bid := sbxSess.BoundSandboxID(); bid != "" {
		w.Header().Set("X-Sandbox-ID", bid)
	}
	sw := newSSEWriter(w)
	stopHeartbeat := sw.StartHeartbeat(ctx, time.Duration(s.cfg.Harness.SSEHeartbeatSeconds)*time.Second)
	defer stopHeartbeat()

	streamID := "chatcmpl-" + randomHex(12)
	created := time.Now().Unix()

	var expandedTurn []model.ChatMessage
	var finalContentBuf strings.Builder
	var lastUsage json.RawMessage
	maxSteps := s.cfg.Harness.MaxToolSteps
	sendRoleSent := false

	emitDelta := func(modelName, contentDelta, reasoningDelta string) error {
		delta := map[string]any{}
		if !sendRoleSent {
			delta["role"] = "assistant"
			sendRoleSent = true
		}
		if contentDelta != "" {
			delta["content"] = contentDelta
		}
		if reasoningDelta != "" {
			delta["reasoning_content"] = reasoningDelta
		}
		return sw.WriteData(map[string]any{
			"id":      streamID,
			"object":  "chat.completion.chunk",
			"created": created,
			"model":   modelName,
			"choices": []map[string]any{
				{
					"index":         0,
					"delta":         delta,
					"finish_reason": nil,
				},
			},
		})
	}

	emitStreamError := func(msg string) {
		trk.MarkError()
		_ = sw.WriteData(openAIErrorEnvelope{
			Error: openAIErrorBody{
				Message: msg,
				Type:    "server_error",
			},
		})
		_ = sw.WriteDone()
	}

	currentTools := mergedTools
	for stepIdx := 0; stepIdx <= maxSteps; stepIdx++ {
		payload, err := buildUpstreamPayload(rawMap, req.Model, upstreamMsgs, currentTools, true)
		if err != nil {
			emitStreamError("构造上游请求失败: " + err.Error())
			return
		}

		stepModel := req.Model
		stepRes, err := s.callUpstreamStream(ctx, auth, payload, func(meta upstreamChunkMeta, contentDelta, reasoningDelta string) error {
			if meta.Model != "" {
				stepModel = meta.Model
			}
			return emitDelta(stepModel, contentDelta, reasoningDelta)
		})
		if err != nil {
			emitStreamError(formatUpstreamErr(err))
			return
		}
		if stepRes.Model != "" {
			stepModel = stepRes.Model
		}
		if len(stepRes.Usage) > 0 {
			lastUsage = stepRes.Usage
		}

		// 没有工具调用：本轮正式收尾
		if len(stepRes.ToolCalls) == 0 {
			finalContentBuf.WriteString(stepRes.Content)
			finalAssistant := model.ChatMessage{
				Role:    "assistant",
				Content: mustJSONString(finalContentBuf.String()),
			}
			expandedTurn = append(expandedTurn, finalAssistant)
			s.persistChatTrajectory(ctx, auth, req.Messages, finalAssistant, expandedTurn, sbxSess.BoundSandboxID())

			finishReason := stepRes.FinishReason
			if finishReason == "" || finishReason == "tool_calls" {
				finishReason = "stop"
			}
			finalChunk := map[string]any{
				"id":      streamID,
				"object":  "chat.completion.chunk",
				"created": created,
				"model":   stepModel,
				"choices": []map[string]any{
					{
						"index":         0,
						"delta":         map[string]any{},
						"finish_reason": finishReason,
					},
				},
			}
			if len(lastUsage) > 0 && string(lastUsage) != "null" {
				finalChunk["usage"] = lastUsage
			}
			_ = sw.WriteData(finalChunk)
			_ = sw.WriteDone()
			return
		}

		builtinCalls, externalCalls := splitToolCalls(stepRes.ToolCalls)

		// 纯外部客户端工具调用：不拦截，原样流式透传 tool_calls 给客户端执行
		if len(builtinCalls) == 0 {
			_ = emitExternalToolCallsStream(sw, streamID, created, stepModel, !sendRoleSent, externalCalls, lastUsage)
			return
		}

		// 达到最大内置工具步数限制：不再调用沙箱，喂入超限提示并剥离 tools 引导模型总结收尾
		if stepIdx >= maxSteps {
			assistantMsg := model.ChatMessage{
				Role:      "assistant",
				Content:   optionalJSONString(stepRes.Content),
				ToolCalls: builtinCalls,
			}
			upstreamMsgs = append(upstreamMsgs, assistantMsg)
			expandedTurn = append(expandedTurn, assistantMsg)
			for _, tc := range builtinCalls {
				limitMsg := model.ChatMessage{
					Role:       "tool",
					ToolCallID: tc.ID,
					Name:       tc.Function.Name,
					Content:    mustJSONString(toolErrorJSON("已达到单轮最大工具调用步数上限，请立即停止调用工具并总结当前结果")),
				}
				upstreamMsgs = append(upstreamMsgs, limitMsg)
				expandedTurn = append(expandedTurn, limitMsg)
			}
			_ = emitDelta(stepModel, "", "\n> ⚠️ 已达到最大工具执行步数上限，正在生成总结...\n")
			currentTools = nil
			continue
		}

		sandboxID, err := s.ensureSandboxForBuiltinCalls(ctx, sbxSess, builtinCalls)
		if err != nil {
			emitStreamError("获取或启动沙箱失败: " + err.Error())
			return
		}

		assistantMsg := model.ChatMessage{
			Role:      "assistant",
			Content:   optionalJSONString(stepRes.Content),
			ToolCalls: builtinCalls,
		}
		upstreamMsgs = append(upstreamMsgs, assistantMsg)
		expandedTurn = append(expandedTurn, assistantMsg)

		for _, tc := range builtinCalls {
			_ = emitDelta(stepModel, "", fmt.Sprintf("\n> 🛠️ 执行 %s ...\n", tc.Function.Name))
			toolOutput, summary := s.execBuiltinToolTracked(ctx, sbxSess, sandboxID, publicBaseURL, sandboxEnv, tc)
			_ = emitDelta(stepModel, "", fmt.Sprintf("> ✅ %s：%s\n", tc.Function.Name, summary))

			toolMsg := model.ChatMessage{
				Role:       "tool",
				ToolCallID: tc.ID,
				Name:       tc.Function.Name,
				Content:    mustJSONString(toolOutput),
			}
			upstreamMsgs = append(upstreamMsgs, toolMsg)
			expandedTurn = append(expandedTurn, toolMsg)
		}

		// 若同一轮中既调用了内置沙箱工具又调用了客户端外部工具，在执行完内置工具后将外部工具透传给客户端
		if len(externalCalls) > 0 {
			_ = emitExternalToolCallsStream(sw, streamID, created, stepModel, !sendRoleSent, externalCalls, lastUsage)
			return
		}

		if stepRes.Content != "" {
			finalContentBuf.WriteString(stepRes.Content)
		}
	}
}

func emitExternalToolCallsStream(
	sw *sseWriter,
	streamID string,
	created int64,
	modelName string,
	includeRole bool,
	externalCalls []model.ToolCall,
	usage json.RawMessage,
) error {
	normalized := make([]model.ToolCall, len(externalCalls))
	for i, tc := range externalCalls {
		idx := i
		tc.Index = &idx
		normalized[i] = tc
	}
	delta := map[string]any{
		"tool_calls": normalized,
	}
	if includeRole {
		delta["role"] = "assistant"
	}
	if err := sw.WriteData(map[string]any{
		"id":      streamID,
		"object":  "chat.completion.chunk",
		"created": created,
		"model":   modelName,
		"choices": []map[string]any{
			{
				"index":         0,
				"delta":         delta,
				"finish_reason": nil,
			},
		},
	}); err != nil {
		return err
	}

	endChunk := map[string]any{
		"id":      streamID,
		"object":  "chat.completion.chunk",
		"created": created,
		"model":   modelName,
		"choices": []map[string]any{
			{
				"index":         0,
				"delta":         map[string]any{},
				"finish_reason": "tool_calls",
			},
		},
	}
	if len(usage) > 0 && string(usage) != "null" {
		endChunk["usage"] = usage
	}
	if err := sw.WriteData(endChunk); err != nil {
		return err
	}
	return sw.WriteDone()
}

func (s *Server) serveChatCompletionsNonStream(
	w http.ResponseWriter,
	r *http.Request,
	auth *model.ResolvedAuth,
	req chatCompletionRequest,
	rawMap map[string]json.RawMessage,
	upstreamMsgs []model.ChatMessage,
	mergedTools []model.ToolDefinition,
	sbxSess *sandboxSession,
	sandboxEnv []string,
) {
	ctx := r.Context()
	trk := s.beginCallTrack(auth.User.ID, "chat_completions", req.Model, false, sbxSess)
	defer trk.Finish(ctx)
	fail := func(status int, errType, code, msg string) {
		trk.MarkError()
		writeOpenAIError(w, status, errType, code, msg)
	}
	publicBaseURL := s.resolvePublicBaseURL(r)

	var expandedTurn []model.ChatMessage
	var reasoningTrace strings.Builder
	var lastStep *upstreamStepResult
	currentTools := mergedTools
	maxSteps := s.cfg.Harness.MaxToolSteps

	for stepIdx := 0; stepIdx <= maxSteps; stepIdx++ {
		payload, err := buildUpstreamPayload(rawMap, req.Model, upstreamMsgs, currentTools, false)
		if err != nil {
			fail(http.StatusInternalServerError, "server_error", "build_payload_failed", "构造上游请求失败: "+err.Error())
			return
		}

		stepRes, err := s.callUpstreamNonStream(ctx, auth, payload)
		if err != nil {
			var upErr *upstreamHTTPError
			if errors.As(err, &upErr) {
				fail(upErr.StatusCode, "upstream_error", "upstream_http_error", upErr.Error())
				return
			}
			fail(http.StatusBadGateway, "upstream_error", "upstream_request_failed", err.Error())
			return
		}
		lastStep = stepRes
		if stepRes.ReasoningContent != "" {
			reasoningTrace.WriteString(stepRes.ReasoningContent)
		}

		if len(stepRes.ToolCalls) == 0 {
			finalAssistant := model.ChatMessage{
				Role:    "assistant",
				Content: mustJSONString(stepRes.Content),
			}
			expandedTurn = append(expandedTurn, finalAssistant)
			s.persistChatTrajectory(ctx, auth, req.Messages, finalAssistant, expandedTurn, sbxSess.BoundSandboxID())

			if sbxID := sbxSess.BoundSandboxID(); sbxID != "" {
				w.Header().Set("X-Sandbox-ID", sbxID)
			}
			writeNonStreamChatResponse(w, req.Model, stepRes, reasoningTrace.String(), nil)
			return
		}

		builtinCalls, externalCalls := splitToolCalls(stepRes.ToolCalls)
		if len(builtinCalls) == 0 {
			if sbxID := sbxSess.BoundSandboxID(); sbxID != "" {
				w.Header().Set("X-Sandbox-ID", sbxID)
			}
			writeNonStreamChatResponse(w, req.Model, stepRes, reasoningTrace.String(), externalCalls)
			return
		}

		if stepIdx >= maxSteps {
			assistantMsg := model.ChatMessage{
				Role:      "assistant",
				Content:   optionalJSONString(stepRes.Content),
				ToolCalls: builtinCalls,
			}
			upstreamMsgs = append(upstreamMsgs, assistantMsg)
			expandedTurn = append(expandedTurn, assistantMsg)
			for _, tc := range builtinCalls {
				limitMsg := model.ChatMessage{
					Role:       "tool",
					ToolCallID: tc.ID,
					Name:       tc.Function.Name,
					Content:    mustJSONString(toolErrorJSON("已达到单轮最大工具调用步数上限，请立即停止调用工具并总结当前结果")),
				}
				upstreamMsgs = append(upstreamMsgs, limitMsg)
				expandedTurn = append(expandedTurn, limitMsg)
			}
			currentTools = nil
			continue
		}

		sandboxID, err := s.ensureSandboxForBuiltinCalls(ctx, sbxSess, builtinCalls)
		if err != nil {
			fail(http.StatusTooManyRequests, "sandbox_error", "sandbox_acquire_failed", "获取或启动沙箱失败: "+err.Error())
			return
		}

		assistantMsg := model.ChatMessage{
			Role:      "assistant",
			Content:   optionalJSONString(stepRes.Content),
			ToolCalls: builtinCalls,
		}
		upstreamMsgs = append(upstreamMsgs, assistantMsg)
		expandedTurn = append(expandedTurn, assistantMsg)

		for _, tc := range builtinCalls {
			toolOutput, summary := s.execBuiltinToolTracked(ctx, sbxSess, sandboxID, publicBaseURL, sandboxEnv, tc)
			reasoningTrace.WriteString(fmt.Sprintf("\n> 🛠️ %s：%s\n", tc.Function.Name, summary))
			toolMsg := model.ChatMessage{
				Role:       "tool",
				ToolCallID: tc.ID,
				Name:       tc.Function.Name,
				Content:    mustJSONString(toolOutput),
			}
			upstreamMsgs = append(upstreamMsgs, toolMsg)
			expandedTurn = append(expandedTurn, toolMsg)
		}

		if len(externalCalls) > 0 {
			w.Header().Set("X-Sandbox-ID", sandboxID)
			writeNonStreamChatResponse(w, req.Model, stepRes, reasoningTrace.String(), externalCalls)
			return
		}
	}

	if lastStep != nil {
		if sbxID := sbxSess.BoundSandboxID(); sbxID != "" {
			w.Header().Set("X-Sandbox-ID", sbxID)
		}
		writeNonStreamChatResponse(w, req.Model, lastStep, reasoningTrace.String(), nil)
		return
	}
	fail(http.StatusInternalServerError, "server_error", "empty_response", "上游未返回有效回复")
}

func writeNonStreamChatResponse(
	w http.ResponseWriter,
	fallbackModel string,
	step *upstreamStepResult,
	reasoning string,
	externalCalls []model.ToolCall,
) {
	id := step.ID
	if id == "" {
		id = "chatcmpl-" + randomHex(12)
	}
	modelName := step.Model
	if modelName == "" {
		modelName = fallbackModel
	}
	created := step.Created
	if created == 0 {
		created = time.Now().Unix()
	}

	msg := map[string]any{
		"role":    "assistant",
		"content": step.Content,
	}
	if reasoning != "" {
		msg["reasoning_content"] = reasoning
	}
	finishReason := step.FinishReason
	if len(externalCalls) > 0 {
		msg["tool_calls"] = externalCalls
		finishReason = "tool_calls"
	} else if finishReason == "" || finishReason == "tool_calls" {
		finishReason = "stop"
	}

	resp := map[string]any{
		"id":      id,
		"object":  "chat.completion",
		"created": created,
		"model":   modelName,
		"choices": []map[string]any{
			{
				"index":         0,
				"message":       msg,
				"finish_reason": finishReason,
			},
		},
	}
	if len(step.Usage) > 0 && string(step.Usage) != "null" {
		resp["usage"] = step.Usage
	}
	writeJSON(w, http.StatusOK, resp)
}

func optionalJSONString(s string) json.RawMessage {
	if s == "" {
		return nil
	}
	return mustJSONString(s)
}

func formatUpstreamErr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func randomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}
