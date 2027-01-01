package harness

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

type anthropicInMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type anthropicInTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
}

type anthropicMessagesRequest struct {
	Model         string               `json:"model"`
	MaxTokens     int                  `json:"max_tokens"`
	System        json.RawMessage      `json:"system,omitempty"`
	Messages      []anthropicInMessage `json:"messages"`
	Tools         []anthropicInTool    `json:"tools,omitempty"`
	Stream        bool                 `json:"stream,omitempty"`
	Temperature   *float64             `json:"temperature,omitempty"`
	TopP          *float64             `json:"top_p,omitempty"`
	StopSequences []string             `json:"stop_sequences,omitempty"`
}

// writeAnthropicError 按原生 Anthropic Messages API 错误结构返回响应。
func writeAnthropicError(w http.ResponseWriter, status int, errType, message string) {
	if errType == "" {
		errType = anthropicErrorTypeForStatus(status)
	}
	writeJSON(w, status, map[string]any{
		"type": "error",
		"error": map[string]any{
			"type":    errType,
			"message": message,
		},
	})
}

func anthropicErrorTypeForStatus(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return "authentication_error"
	case http.StatusForbidden:
		return "permission_error"
	case http.StatusNotFound:
		return "not_found_error"
	case http.StatusTooManyRequests:
		return "rate_limit_error"
	case http.StatusBadRequest:
		return "invalid_request_error"
	default:
		return "api_error"
	}
}

// handleAnthropicMessages 实现原生 Anthropic POST /v1/messages 协议接入，完整复用沙箱、轨迹水合与内置工具循环。
func (s *Server) handleAnthropicMessages(w http.ResponseWriter, r *http.Request) {
	auth, authErr := s.authenticate(r)
	if authErr != nil {
		writeAnthropicError(w, authErr.Status, anthropicErrorTypeForStatus(authErr.Status), authErr.Message)
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes))
	if err != nil {
		writeAnthropicError(w, http.StatusBadRequest, "invalid_request_error", "读取请求体失败: "+err.Error())
		return
	}

	var req anthropicMessagesRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeAnthropicError(w, http.StatusBadRequest, "invalid_request_error", "请求体 JSON 格式错误: "+err.Error())
		return
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(rawBody, &rawMap); err != nil {
		rawMap = make(map[string]json.RawMessage)
	}

	metaExt, err := extractRequestMetaExtensions(rawMap)
	if err != nil {
		writeAnthropicError(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}
	agentCtx, err := s.resolveAgentContext(r.Context(), auth, metaExt.AgentID, req.Model)
	if err != nil {
		writeAnthropicError(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}
	req.Model = agentCtx.EffectiveModel
	if req.Model == "" {
		writeAnthropicError(w, http.StatusBadRequest, "invalid_request_error", "请求缺少 model 参数且渠道未配置默认模型")
		return
	}
	if len(req.Messages) == 0 {
		writeAnthropicError(w, http.StatusBadRequest, "invalid_request_error", "messages 不能为空")
		return
	}

	clientMsgs, err := parseAnthropicInputMessages(req.Messages)
	if err != nil {
		writeAnthropicError(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}

	resolvedEnv, envErr := s.resolveRequestSandboxEnvWithAgent(r.Context(), auth.User.ID, r, rawMap, agentCtx.AgentEnv)
	if envErr != nil {
		writeAnthropicError(w, envErr.Status, anthropicErrorTypeForStatus(envErr.Status), envErr.Message)
		return
	}

	rehydrated, err := s.RehydrateConversation(r.Context(), auth.User.ID, auth.Channel.ID, clientMsgs, r.Header.Get("X-Sandbox-ID"))
	if err != nil {
		writeAnthropicError(w, http.StatusInternalServerError, "api_error", err.Error())
		return
	}

	sbxSess := newSandboxSessionWithSkills(s, auth.User, rehydrated.PreferredSandboxID, agentCtx.Skills)
	sbxSess.bindAutomationContext(auth.Channel.ID, agentProfileID(agentCtx.Agent))

	ingestedMsgs, err := s.ingestMessagesAttachments(r.Context(), auth.User.ID, sbxSess, rehydrated.Messages, metaExt.FileIDs)
	if err != nil {
		writeAnthropicError(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}
	if sysText := parseAnthropicSystemPrompt(req.System); sysText != "" {
		ingestedMsgs = prependInstructions(ingestedMsgs, sysText)
	}
	if agentCtx.Instructions != "" {
		ingestedMsgs = prependInstructions(ingestedMsgs, agentCtx.Instructions)
	}

	upstreamMsgs := injectSkillsCatalogPrompt(InjectSandboxSystemPrompt(ingestedMsgs, resolvedEnv.SortedKeys...), agentCtx.Skills)
	clientTools := convertAnthropicClientTools(req.Tools)
	mergedTools := MergeToolDefinitions(clientTools)

	rawExtra := make(map[string]json.RawMessage)
	if req.MaxTokens > 0 {
		b, _ := json.Marshal(req.MaxTokens)
		rawExtra["max_tokens"] = b
	}
	if req.Temperature != nil {
		b, _ := json.Marshal(*req.Temperature)
		rawExtra["temperature"] = b
	}
	if req.TopP != nil {
		b, _ := json.Marshal(*req.TopP)
		rawExtra["top_p"] = b
	}
	if len(req.StopSequences) > 0 {
		b, _ := json.Marshal(req.StopSequences)
		rawExtra["stop"] = b
	}

	if req.Stream {
		s.serveAnthropicMessagesStream(w, r, auth, req, clientMsgs, rawExtra, upstreamMsgs, mergedTools, sbxSess, resolvedEnv.EnvPairs)
		return
	}
	s.serveAnthropicMessagesNonStream(w, r, auth, req, clientMsgs, rawExtra, upstreamMsgs, mergedTools, sbxSess, resolvedEnv.EnvPairs)
}

func (s *Server) serveAnthropicMessagesNonStream(
	w http.ResponseWriter,
	r *http.Request,
	auth *model.ResolvedAuth,
	req anthropicMessagesRequest,
	clientMsgs []model.ChatMessage,
	rawExtra map[string]json.RawMessage,
	upstreamMsgs []model.ChatMessage,
	mergedTools []model.ToolDefinition,
	sbxSess *sandboxSession,
	sandboxEnv []string,
) {
	ctx, trk := s.beginTrackedCall(r.Context(), auth, "anthropic_messages", req.Model, false, sbxSess)
	defer trk.Finish(ctx)
	fail := func(status int, errType, msg string) {
		trk.MarkError()
		writeAnthropicError(w, status, errType, msg)
	}
	publicBaseURL := s.resolvePublicBaseURL(r)

	var expandedTurn []model.ChatMessage
	var reasoningTrace strings.Builder
	var lastStep *upstreamStepResult
	var totalInTok, totalOutTok int64
	currentTools := mergedTools
	maxSteps := s.cfg.Harness.MaxToolSteps

	for stepIdx := 0; stepIdx <= maxSteps; stepIdx++ {
		payload, err := buildUpstreamPayload(rawExtra, req.Model, upstreamMsgs, currentTools, false)
		if err != nil {
			fail(http.StatusInternalServerError, "api_error", "构造上游请求失败: "+err.Error())
			return
		}

		stepRes, err := s.callUpstreamNonStream(ctx, auth, payload)
		if err != nil {
			var upErr *upstreamHTTPError
			if errors.As(err, &upErr) {
				fail(upErr.StatusCode, anthropicErrorTypeForStatus(upErr.StatusCode), upErr.Error())
				return
			}
			fail(http.StatusBadGateway, "api_error", err.Error())
			return
		}
		lastStep = stepRes
		if stepRes.Model != "" {
			trk.SetModel(stepRes.Model)
		}
		pTok, cTok := extractOrEstimateStepTokens(payload, stepRes)
		totalInTok += pTok
		totalOutTok += cTok

		if stepRes.ReasoningContent != "" {
			reasoningTrace.WriteString(stepRes.ReasoningContent)
		}

		if len(stepRes.ToolCalls) == 0 {
			finalAssistant := model.ChatMessage{
				Role:    "assistant",
				Content: mustJSONString(stepRes.Content),
			}
			expandedTurn = append(expandedTurn, finalAssistant)
			s.persistChatTrajectory(ctx, auth, clientMsgs, finalAssistant, expandedTurn, sbxSess.BoundSandboxID())

			if sbxID := sbxSess.BoundSandboxID(); sbxID != "" {
				w.Header().Set("X-Sandbox-ID", sbxID)
			}
			writeAnthropicNonStreamResponse(w, req.Model, stepRes, reasoningTrace.String(), nil, totalInTok, totalOutTok)
			return
		}

		builtinCalls, externalCalls := splitToolCalls(stepRes.ToolCalls)
		if len(builtinCalls) == 0 {
			if sbxID := sbxSess.BoundSandboxID(); sbxID != "" {
				w.Header().Set("X-Sandbox-ID", sbxID)
			}
			writeAnthropicNonStreamResponse(w, req.Model, stepRes, reasoningTrace.String(), externalCalls, totalInTok, totalOutTok)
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
			fail(http.StatusTooManyRequests, "rate_limit_error", "获取或启动沙箱失败: "+err.Error())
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
			if sandboxID != "" {
				w.Header().Set("X-Sandbox-ID", sandboxID)
			}
			writeAnthropicNonStreamResponse(w, req.Model, stepRes, reasoningTrace.String(), externalCalls, totalInTok, totalOutTok)
			return
		}
	}

	if lastStep != nil {
		if sbxID := sbxSess.BoundSandboxID(); sbxID != "" {
			w.Header().Set("X-Sandbox-ID", sbxID)
		}
		writeAnthropicNonStreamResponse(w, req.Model, lastStep, reasoningTrace.String(), nil, totalInTok, totalOutTok)
		return
	}
	fail(http.StatusInternalServerError, "api_error", "上游未返回有效回复")
}

func writeAnthropicNonStreamResponse(
	w http.ResponseWriter,
	fallbackModel string,
	step *upstreamStepResult,
	reasoning string,
	externalCalls []model.ToolCall,
	inputTokens, outputTokens int64,
) {
	msgID := "msg_" + randomHex(12)
	if strings.HasPrefix(step.ID, "msg_") {
		msgID = step.ID
	}
	modelName := step.Model
	if modelName == "" {
		modelName = fallbackModel
	}

	content := make([]map[string]any, 0, 2+len(externalCalls))
	if reasoning != "" {
		content = append(content, map[string]any{
			"type":     "thinking",
			"thinking": reasoning,
		})
	}
	if step.Content != "" || (len(externalCalls) == 0 && len(content) == 0) {
		content = append(content, map[string]any{
			"type": "text",
			"text": step.Content,
		})
	}
	for _, tc := range externalCalls {
		content = append(content, map[string]any{
			"type":  "tool_use",
			"id":    tc.ID,
			"name":  tc.Function.Name,
			"input": parseJSONObjectOrEmpty(tc.Function.Arguments),
		})
	}

	stopReason := "end_turn"
	if len(externalCalls) > 0 {
		stopReason = "tool_use"
	} else if step.FinishReason == "length" {
		stopReason = "max_tokens"
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":            msgID,
		"type":          "message",
		"role":          "assistant",
		"model":         modelName,
		"content":       content,
		"stop_reason":   stopReason,
		"stop_sequence": nil,
		"usage": map[string]int64{
			"input_tokens":  inputTokens,
			"output_tokens": outputTokens,
		},
	})
}

func (s *Server) serveAnthropicMessagesStream(
	w http.ResponseWriter,
	r *http.Request,
	auth *model.ResolvedAuth,
	req anthropicMessagesRequest,
	clientMsgs []model.ChatMessage,
	rawExtra map[string]json.RawMessage,
	upstreamMsgs []model.ChatMessage,
	mergedTools []model.ToolDefinition,
	sbxSess *sandboxSession,
	sandboxEnv []string,
) {
	ctx, trk := s.beginTrackedCall(r.Context(), auth, "anthropic_messages", req.Model, true, sbxSess)
	defer trk.Finish(ctx)
	publicBaseURL := s.resolvePublicBaseURL(r)
	if bid := sbxSess.BoundSandboxID(); bid != "" {
		w.Header().Set("X-Sandbox-ID", bid)
	}
	sw := newSSEWriter(w)
	stopHeartbeat := sw.StartHeartbeat(ctx, time.Duration(s.cfg.Harness.SSEHeartbeatSeconds)*time.Second)
	defer stopHeartbeat()

	msgID := "msg_" + randomHex(12)
	_ = sw.WriteNamedEvent("message_start", map[string]any{
		"type": "message_start",
		"message": map[string]any{
			"id":            msgID,
			"type":          "message",
			"role":          "assistant",
			"model":         req.Model,
			"content":       []any{},
			"stop_reason":   nil,
			"stop_sequence": nil,
			"usage": map[string]int64{
				"input_tokens":  0,
				"output_tokens": 0,
			},
		},
	})

	// 维护 Anthropic SSE 内容块状态机，保证同一时间只有一个开放的 content_block。
	openBlockType := ""
	nextBlockIdx := 0
	currentBlockIdx := -1

	closeActiveBlock := func() {
		if openBlockType == "" {
			return
		}
		_ = sw.WriteNamedEvent("content_block_stop", map[string]any{
			"type":  "content_block_stop",
			"index": currentBlockIdx,
		})
		openBlockType = ""
		currentBlockIdx = -1
	}

	emitThinking := func(delta string) error {
		if delta == "" {
			return nil
		}
		if openBlockType != "thinking" {
			closeActiveBlock()
			currentBlockIdx = nextBlockIdx
			nextBlockIdx++
			openBlockType = "thinking"
			if err := sw.WriteNamedEvent("content_block_start", map[string]any{
				"type":  "content_block_start",
				"index": currentBlockIdx,
				"content_block": map[string]any{
					"type":     "thinking",
					"thinking": "",
				},
			}); err != nil {
				return err
			}
		}
		return sw.WriteNamedEvent("content_block_delta", map[string]any{
			"type":  "content_block_delta",
			"index": currentBlockIdx,
			"delta": map[string]any{
				"type":     "thinking_delta",
				"thinking": delta,
			},
		})
	}

	emitText := func(delta string) error {
		if delta == "" {
			return nil
		}
		if openBlockType != "text" {
			closeActiveBlock()
			currentBlockIdx = nextBlockIdx
			nextBlockIdx++
			openBlockType = "text"
			if err := sw.WriteNamedEvent("content_block_start", map[string]any{
				"type":  "content_block_start",
				"index": currentBlockIdx,
				"content_block": map[string]any{
					"type": "text",
					"text": "",
				},
			}); err != nil {
				return err
			}
		}
		return sw.WriteNamedEvent("content_block_delta", map[string]any{
			"type":  "content_block_delta",
			"index": currentBlockIdx,
			"delta": map[string]any{
				"type": "text_delta",
				"text": delta,
			},
		})
	}

	emitStreamFail := func(msg string) {
		trk.MarkError()
		closeActiveBlock()
		_ = sw.WriteNamedEvent("error", map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    "api_error",
				"message": msg,
			},
		})
	}

	finishStream := func(stopReason string, externalCalls []model.ToolCall, totalOutTok int64) {
		closeActiveBlock()
		for _, tc := range externalCalls {
			idx := nextBlockIdx
			nextBlockIdx++
			_ = sw.WriteNamedEvent("content_block_start", map[string]any{
				"type":  "content_block_start",
				"index": idx,
				"content_block": map[string]any{
					"type":  "tool_use",
					"id":    tc.ID,
					"name":  tc.Function.Name,
					"input": map[string]any{},
				},
			})
			argsJSON := strings.TrimSpace(tc.Function.Arguments)
			if argsJSON == "" {
				argsJSON = "{}"
			}
			_ = sw.WriteNamedEvent("content_block_delta", map[string]any{
				"type":  "content_block_delta",
				"index": idx,
				"delta": map[string]any{
					"type":         "input_json_delta",
					"partial_json": argsJSON,
				},
			})
			_ = sw.WriteNamedEvent("content_block_stop", map[string]any{
				"type":  "content_block_stop",
				"index": idx,
			})
		}
		_ = sw.WriteNamedEvent("message_delta", map[string]any{
			"type": "message_delta",
			"delta": map[string]any{
				"stop_reason":   stopReason,
				"stop_sequence": nil,
			},
			"usage": map[string]int64{
				"output_tokens": totalOutTok,
			},
		})
		_ = sw.WriteNamedEvent("message_stop", map[string]any{"type": "message_stop"})
	}

	var expandedTurn []model.ChatMessage
	var finalContentBuf strings.Builder
	var totalOutTok int64
	currentTools := mergedTools
	maxSteps := s.cfg.Harness.MaxToolSteps

	for stepIdx := 0; stepIdx <= maxSteps; stepIdx++ {
		payload, err := buildUpstreamPayload(rawExtra, req.Model, upstreamMsgs, currentTools, true)
		if err != nil {
			emitStreamFail("构造上游请求失败: " + err.Error())
			return
		}

		stepRes, err := s.callUpstreamStream(ctx, auth, payload, func(_ upstreamChunkMeta, contentDelta, reasoningDelta string) error {
			if reasoningDelta != "" {
				if err := emitThinking(reasoningDelta); err != nil {
					return err
				}
			}
			if contentDelta != "" {
				return emitText(contentDelta)
			}
			return nil
		})
		if err != nil {
			emitStreamFail(formatUpstreamErr(err))
			return
		}
		if stepRes.Model != "" {
			trk.SetModel(stepRes.Model)
		}
		_, cTok := extractOrEstimateStepTokens(payload, stepRes)
		totalOutTok += cTok

		if len(stepRes.ToolCalls) == 0 {
			finalContentBuf.WriteString(stepRes.Content)
			finalAssistant := model.ChatMessage{
				Role:    "assistant",
				Content: mustJSONString(finalContentBuf.String()),
			}
			expandedTurn = append(expandedTurn, finalAssistant)
			s.persistChatTrajectory(ctx, auth, clientMsgs, finalAssistant, expandedTurn, sbxSess.BoundSandboxID())

			stopReason := "end_turn"
			if stepRes.FinishReason == "length" {
				stopReason = "max_tokens"
			}
			finishStream(stopReason, nil, totalOutTok)
			return
		}

		builtinCalls, externalCalls := splitToolCalls(stepRes.ToolCalls)
		if len(builtinCalls) == 0 {
			finishStream("tool_use", externalCalls, totalOutTok)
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
			_ = emitThinking("\n> ⚠️ 已达到最大工具执行步数上限，正在生成总结...\n")
			currentTools = nil
			continue
		}

		sandboxID, err := s.ensureSandboxForBuiltinCalls(ctx, sbxSess, builtinCalls)
		if err != nil {
			emitStreamFail("获取或启动沙箱失败: " + err.Error())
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
			_ = emitThinking(fmt.Sprintf("\n> 🛠️ 执行 %s ...\n", tc.Function.Name))
			toolOutput, summary := s.execBuiltinToolTracked(ctx, sbxSess, sandboxID, publicBaseURL, sandboxEnv, tc)
			_ = emitThinking(fmt.Sprintf("> ✅ %s：%s\n", tc.Function.Name, summary))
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
			finishStream("tool_use", externalCalls, totalOutTok)
			return
		}
		if stepRes.Content != "" {
			finalContentBuf.WriteString(stepRes.Content)
		}
	}

	finishStream("end_turn", nil, totalOutTok)
}
