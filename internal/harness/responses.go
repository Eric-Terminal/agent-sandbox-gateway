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
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

// responsesRequest 兼容 OpenAI /v1/responses 核心字段，支持 previous_response_id 跨轮续接。
type responsesRequest struct {
	Model              string            `json:"model"`
	Input              json.RawMessage   `json:"input"`
	Instructions       string            `json:"instructions,omitempty"`
	PreviousResponseID string            `json:"previous_response_id,omitempty"`
	Tools              []json.RawMessage `json:"tools,omitempty"`
	Stream             bool              `json:"stream,omitempty"`
	Store              *bool             `json:"store,omitempty"`
	Temperature        *float64          `json:"temperature,omitempty"`
	TopP               *float64          `json:"top_p,omitempty"`
	MaxOutputTokens    *int              `json:"max_output_tokens,omitempty"`
}

// responseObject 表示符合 OpenAI Responses API 约定的顶层响应对象。
type responseObject struct {
	ID                 string         `json:"id"`
	Object             string         `json:"object"`
	CreatedAt          int64          `json:"created_at"`
	Status             string         `json:"status"`
	Model              string         `json:"model"`
	PreviousResponseID string         `json:"previous_response_id,omitempty"`
	Output             []responseItem `json:"output"`
	OutputText         string         `json:"output_text"`
	SandboxID          string         `json:"sandbox_id,omitempty"`
}

type responseItem struct {
	ID        string                `json:"id"`
	Type      string                `json:"type"`
	Status    string                `json:"status,omitempty"`
	Role      string                `json:"role,omitempty"`
	Content   []responseContentPart `json:"content,omitempty"`
	CallID    string                `json:"call_id,omitempty"`
	Name      string                `json:"name,omitempty"`
	Arguments string                `json:"arguments,omitempty"`
}

type responseContentPart struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// handleResponses 处理 OpenAI /v1/responses 有状态协议请求，复用内置 5 沙箱工具循环与沙箱会话续接。
func (s *Server) handleResponses(w http.ResponseWriter, r *http.Request) {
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

	var req responsesRequest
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
	ciContainerID, ciFileIDs := extractCodeInterpreterMeta(req.Tools)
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

	inputMsgs, err := parseResponsesInput(req.Input)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_input", err.Error())
		return
	}

	resolvedEnv, envErr := s.resolveRequestSandboxEnvWithAgent(r.Context(), auth.User.ID, r, rawMap, agentCtx.AgentEnv)
	if envErr != nil {
		writeOpenAIError(w, envErr.Status, envErr.Type, envErr.Code, envErr.Message)
		return
	}

	var historyMsgs []model.ChatMessage
	preferredSandboxID := strings.TrimSpace(r.Header.Get("X-Sandbox-ID"))

	if prevID := strings.TrimSpace(req.PreviousResponseID); prevID != "" {
		prevRec, err := s.repo.GetResponseRecord(r.Context(), auth.User.ID, prevID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", "previous_response_not_found", "未找到指定的 previous_response_id 记录")
				return
			}
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "load_previous_response_failed", "读取前序响应记录失败: "+err.Error())
			return
		}
		historyMsgs = append(historyMsgs, prevRec.HistoryMessages...)
		if preferredSandboxID == "" {
			preferredSandboxID = strings.TrimSpace(prevRec.SandboxID)
		}
	}
	if preferredSandboxID == "" && ciContainerID != "" {
		preferredSandboxID = ciContainerID
	}

	sbxSess := newSandboxSessionWithSkills(s, auth.User, preferredSandboxID, agentCtx.Skills)
	sbxSess.bindAutomationContext(auth.Channel.ID, agentProfileID(agentCtx.Agent))
	allFileIDs := dedupeNonEmptyStrings(append(metaExt.FileIDs, ciFileIDs...))
	inputMsgs, err = s.ingestMessagesAttachments(r.Context(), auth.User.ID, sbxSess, inputMsgs, allFileIDs)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "attachment_ingest_failed", err.Error())
		return
	}

	historyMsgs = append(historyMsgs, inputMsgs...)
	if agentCtx.Instructions != "" {
		historyMsgs = prependInstructions(historyMsgs, agentCtx.Instructions)
	}
	if strings.TrimSpace(req.Instructions) != "" {
		historyMsgs = prependInstructions(historyMsgs, strings.TrimSpace(req.Instructions))
	}

	upstreamMsgs := injectSkillsCatalogPrompt(InjectSandboxSystemPrompt(historyMsgs, resolvedEnv.SortedKeys...), agentCtx.Skills)
	clientTools := parseResponsesTools(req.Tools)
	mergedTools := MergeToolDefinitions(clientTools)

	rawExtra := make(map[string]json.RawMessage)
	if req.Temperature != nil {
		b, _ := json.Marshal(*req.Temperature)
		rawExtra["temperature"] = b
	}
	if req.TopP != nil {
		b, _ := json.Marshal(*req.TopP)
		rawExtra["top_p"] = b
	}
	if req.MaxOutputTokens != nil {
		b, _ := json.Marshal(*req.MaxOutputTokens)
		rawExtra["max_tokens"] = b
	}

	shouldStore := req.Store == nil || *req.Store
	respID := "resp_" + randomHex(12)

	if metaExt.Background {
		s.serveResponsesBackground(w, r, auth, req, respID, rawExtra, historyMsgs, upstreamMsgs, mergedTools, sbxSess, resolvedEnv.EnvPairs)
		return
	}
	if req.Stream {
		s.serveResponsesStream(w, r, auth, req, respID, rawExtra, historyMsgs, upstreamMsgs, mergedTools, sbxSess, resolvedEnv.EnvPairs, shouldStore)
		return
	}
	s.serveResponsesNonStream(w, r, auth, req, respID, rawExtra, historyMsgs, upstreamMsgs, mergedTools, sbxSess, resolvedEnv.EnvPairs, shouldStore)
}

func (s *Server) serveResponsesNonStream(
	w http.ResponseWriter,
	r *http.Request,
	auth *model.ResolvedAuth,
	req responsesRequest,
	respID string,
	rawExtra map[string]json.RawMessage,
	historyMsgs []model.ChatMessage,
	upstreamMsgs []model.ChatMessage,
	mergedTools []model.ToolDefinition,
	sbxSess *sandboxSession,
	sandboxEnv []string,
	shouldStore bool,
) {
	ctx := r.Context()
	trk := s.beginCallTrack(auth.User.ID, "responses", req.Model, false, sbxSess)
	defer trk.Finish(ctx)
	fail := func(status int, errType, code, msg string) {
		trk.MarkError()
		writeOpenAIError(w, status, errType, code, msg)
	}
	publicBaseURL := s.resolvePublicBaseURL(r)
	currentTools := mergedTools
	maxSteps := s.cfg.Harness.MaxToolSteps

	var outputText string
	var externalCalls []model.ToolCall
	finalModel := req.Model

	for stepIdx := 0; stepIdx <= maxSteps; stepIdx++ {
		payload, err := buildUpstreamPayload(rawExtra, req.Model, upstreamMsgs, currentTools, false)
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
		if stepRes.Model != "" {
			finalModel = stepRes.Model
			trk.SetModel(finalModel)
		}

		if len(stepRes.ToolCalls) == 0 {
			outputText = stepRes.Content
			historyMsgs = append(historyMsgs, model.ChatMessage{
				Role:    "assistant",
				Content: mustJSONString(outputText),
			})
			break
		}

		builtinCalls, extCalls := splitToolCalls(stepRes.ToolCalls)
		if len(builtinCalls) == 0 {
			outputText = stepRes.Content
			externalCalls = extCalls
			historyMsgs = append(historyMsgs, model.ChatMessage{
				Role:      "assistant",
				Content:   optionalJSONString(stepRes.Content),
				ToolCalls: extCalls,
			})
			break
		}

		if stepIdx >= maxSteps {
			assistantMsg := model.ChatMessage{
				Role:      "assistant",
				Content:   optionalJSONString(stepRes.Content),
				ToolCalls: builtinCalls,
			}
			upstreamMsgs = append(upstreamMsgs, assistantMsg)
			historyMsgs = append(historyMsgs, assistantMsg)
			for _, tc := range builtinCalls {
				limitMsg := model.ChatMessage{
					Role:       "tool",
					ToolCallID: tc.ID,
					Name:       tc.Function.Name,
					Content:    mustJSONString(toolErrorJSON("已达到单轮最大工具调用步数上限，请立即停止调用工具并总结当前结果")),
				}
				upstreamMsgs = append(upstreamMsgs, limitMsg)
				historyMsgs = append(historyMsgs, limitMsg)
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
		historyMsgs = append(historyMsgs, assistantMsg)

		for _, tc := range builtinCalls {
			toolOutput, _ := s.execBuiltinToolTracked(ctx, sbxSess, sandboxID, publicBaseURL, sandboxEnv, tc)
			toolMsg := model.ChatMessage{
				Role:       "tool",
				ToolCallID: tc.ID,
				Name:       tc.Function.Name,
				Content:    mustJSONString(toolOutput),
			}
			upstreamMsgs = append(upstreamMsgs, toolMsg)
			historyMsgs = append(historyMsgs, toolMsg)
		}

		if len(extCalls) > 0 {
			outputText = stepRes.Content
			externalCalls = extCalls
			historyMsgs = append(historyMsgs, model.ChatMessage{
				Role:      "assistant",
				ToolCalls: extCalls,
			})
			break
		}
	}

	respObj := buildResponseObject(respID, finalModel, req.PreviousResponseID, outputText, externalCalls, sbxSess.BoundSandboxID())
	respJSON, _ := json.Marshal(respObj)

	if shouldStore {
		_ = s.repo.SaveResponseRecord(ctx, &model.ResponseRecord{
			ResponseID:         respID,
			PreviousResponseID: req.PreviousResponseID,
			UserID:             auth.User.ID,
			ChannelID:          auth.Channel.ID,
			SandboxID:          sbxSess.BoundSandboxID(),
			Model:              finalModel,
			Status:             "completed",
			HistoryMessages:    historyMsgs,
			ResponseJSON:       respJSON,
			CreatedAt:          time.Now(),
		})
	}

	if respObj.SandboxID != "" {
		w.Header().Set("X-Sandbox-ID", respObj.SandboxID)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respJSON)
}

func (s *Server) serveResponsesStream(
	w http.ResponseWriter,
	r *http.Request,
	auth *model.ResolvedAuth,
	req responsesRequest,
	respID string,
	rawExtra map[string]json.RawMessage,
	historyMsgs []model.ChatMessage,
	upstreamMsgs []model.ChatMessage,
	mergedTools []model.ToolDefinition,
	sbxSess *sandboxSession,
	sandboxEnv []string,
	shouldStore bool,
) {
	ctx := r.Context()
	trk := s.beginCallTrack(auth.User.ID, "responses", req.Model, true, sbxSess)
	defer trk.Finish(ctx)
	publicBaseURL := s.resolvePublicBaseURL(r)
	boundID := sbxSess.BoundSandboxID()
	if boundID != "" {
		w.Header().Set("X-Sandbox-ID", boundID)
	}
	sw := newSSEWriter(w)
	stopHeartbeat := sw.StartHeartbeat(ctx, time.Duration(s.cfg.Harness.SSEHeartbeatSeconds)*time.Second)
	defer stopHeartbeat()

	createdAt := time.Now().Unix()
	msgItemID := "msg_" + randomHex(10)
	currentTools := mergedTools
	maxSteps := s.cfg.Harness.MaxToolSteps

	_ = sw.WriteNamedEvent("response.created", map[string]any{
		"type": "response.created",
		"response": responseObject{
			ID:                 respID,
			Object:             "response",
			CreatedAt:          createdAt,
			Status:             "in_progress",
			Model:              req.Model,
			PreviousResponseID: req.PreviousResponseID,
			Output:             []responseItem{},
			SandboxID:          boundID,
		},
	})

	var outputTextBuf strings.Builder
	var externalCalls []model.ToolCall
	finalModel := req.Model

	emitFail := func(msg string) {
		trk.MarkError()
		_ = sw.WriteNamedEvent("response.failed", map[string]any{
			"type": "response.failed",
			"error": openAIErrorBody{
				Message: msg,
				Type:    "server_error",
			},
		})
	}

	for stepIdx := 0; stepIdx <= maxSteps; stepIdx++ {
		payload, err := buildUpstreamPayload(rawExtra, req.Model, upstreamMsgs, currentTools, true)
		if err != nil {
			emitFail("构造上游请求失败: " + err.Error())
			return
		}

		stepRes, err := s.callUpstreamStream(ctx, auth, payload, func(meta upstreamChunkMeta, contentDelta, reasoningDelta string) error {
			if meta.Model != "" {
				finalModel = meta.Model
			}
			if reasoningDelta != "" {
				if err := sw.WriteNamedEvent("response.reasoning_summary_text.delta", map[string]any{
					"type":  "response.reasoning_summary_text.delta",
					"delta": reasoningDelta,
				}); err != nil {
					return err
				}
			}
			if contentDelta != "" {
				outputTextBuf.WriteString(contentDelta)
				return sw.WriteNamedEvent("response.output_text.delta", map[string]any{
					"type":          "response.output_text.delta",
					"item_id":       msgItemID,
					"output_index":  0,
					"content_index": 0,
					"delta":         contentDelta,
				})
			}
			return nil
		})
		if err != nil {
			emitFail(formatUpstreamErr(err))
			return
		}
		if stepRes.Model != "" {
			finalModel = stepRes.Model
			trk.SetModel(finalModel)
		}

		if len(stepRes.ToolCalls) == 0 {
			historyMsgs = append(historyMsgs, model.ChatMessage{
				Role:    "assistant",
				Content: mustJSONString(outputTextBuf.String()),
			})
			break
		}

		builtinCalls, extCalls := splitToolCalls(stepRes.ToolCalls)
		if len(builtinCalls) == 0 {
			externalCalls = extCalls
			historyMsgs = append(historyMsgs, model.ChatMessage{
				Role:      "assistant",
				Content:   optionalJSONString(stepRes.Content),
				ToolCalls: extCalls,
			})
			break
		}

		if stepIdx >= maxSteps {
			assistantMsg := model.ChatMessage{
				Role:      "assistant",
				Content:   optionalJSONString(stepRes.Content),
				ToolCalls: builtinCalls,
			}
			upstreamMsgs = append(upstreamMsgs, assistantMsg)
			historyMsgs = append(historyMsgs, assistantMsg)
			for _, tc := range builtinCalls {
				limitMsg := model.ChatMessage{
					Role:       "tool",
					ToolCallID: tc.ID,
					Name:       tc.Function.Name,
					Content:    mustJSONString(toolErrorJSON("已达到单轮最大工具调用步数上限，请立即停止调用工具并总结当前结果")),
				}
				upstreamMsgs = append(upstreamMsgs, limitMsg)
				historyMsgs = append(historyMsgs, limitMsg)
			}
			currentTools = nil
			continue
		}

		sandboxID, err := s.ensureSandboxForBuiltinCalls(ctx, sbxSess, builtinCalls)
		if err != nil {
			emitFail("获取或启动沙箱失败: " + err.Error())
			return
		}

		assistantMsg := model.ChatMessage{
			Role:      "assistant",
			Content:   optionalJSONString(stepRes.Content),
			ToolCalls: builtinCalls,
		}
		upstreamMsgs = append(upstreamMsgs, assistantMsg)
		historyMsgs = append(historyMsgs, assistantMsg)

		for _, tc := range builtinCalls {
			_ = sw.WriteNamedEvent("response.reasoning_summary_text.delta", map[string]any{
				"type":  "response.reasoning_summary_text.delta",
				"delta": fmt.Sprintf("\n> 🛠️ 执行 %s ...\n", tc.Function.Name),
			})
			toolOutput, summary := s.execBuiltinToolTracked(ctx, sbxSess, sandboxID, publicBaseURL, sandboxEnv, tc)
			_ = sw.WriteNamedEvent("response.reasoning_summary_text.delta", map[string]any{
				"type":  "response.reasoning_summary_text.delta",
				"delta": fmt.Sprintf("> ✅ %s：%s\n", tc.Function.Name, summary),
			})
			toolMsg := model.ChatMessage{
				Role:       "tool",
				ToolCallID: tc.ID,
				Name:       tc.Function.Name,
				Content:    mustJSONString(toolOutput),
			}
			upstreamMsgs = append(upstreamMsgs, toolMsg)
			historyMsgs = append(historyMsgs, toolMsg)
		}

		if len(extCalls) > 0 {
			externalCalls = extCalls
			historyMsgs = append(historyMsgs, model.ChatMessage{
				Role:      "assistant",
				ToolCalls: extCalls,
			})
			break
		}
	}

	outputText := outputTextBuf.String()
	respObj := buildResponseObject(respID, finalModel, req.PreviousResponseID, outputText, externalCalls, sbxSess.BoundSandboxID())
	respObj.CreatedAt = createdAt
	if len(respObj.Output) > 0 && respObj.Output[0].Type == "message" {
		respObj.Output[0].ID = msgItemID
	}
	respJSON, _ := json.Marshal(respObj)

	if shouldStore {
		_ = s.repo.SaveResponseRecord(ctx, &model.ResponseRecord{
			ResponseID:         respID,
			PreviousResponseID: req.PreviousResponseID,
			UserID:             auth.User.ID,
			ChannelID:          auth.Channel.ID,
			SandboxID:          sbxSess.BoundSandboxID(),
			Model:              finalModel,
			Status:             "completed",
			HistoryMessages:    historyMsgs,
			ResponseJSON:       respJSON,
			CreatedAt:          time.Now(),
		})
	}

	_ = sw.WriteNamedEvent("response.output_text.done", map[string]any{
		"type":          "response.output_text.done",
		"item_id":       msgItemID,
		"output_index":  0,
		"content_index": 0,
		"text":          outputText,
	})
	_ = sw.WriteNamedEvent("response.completed", map[string]any{
		"type":     "response.completed",
		"response": respObj,
	})
}

func buildResponseObject(
	respID, modelName, prevID, outputText string,
	externalCalls []model.ToolCall,
	sandboxID string,
) responseObject {
	items := make([]responseItem, 0, 1+len(externalCalls))
	if outputText != "" || len(externalCalls) == 0 {
		items = append(items, responseItem{
			ID:     "msg_" + randomHex(10),
			Type:   "message",
			Status: "completed",
			Role:   "assistant",
			Content: []responseContentPart{
				{
					Type: "output_text",
					Text: outputText,
				},
			},
		})
	}
	for _, tc := range externalCalls {
		items = append(items, responseItem{
			ID:        "fc_" + randomHex(8),
			Type:      "function_call",
			Status:    "completed",
			CallID:    tc.ID,
			Name:      tc.Function.Name,
			Arguments: tc.Function.Arguments,
		})
	}
	return responseObject{
		ID:                 respID,
		Object:             "response",
		CreatedAt:          time.Now().Unix(),
		Status:             "completed",
		Model:              modelName,
		PreviousResponseID: prevID,
		Output:             items,
		OutputText:         outputText,
		SandboxID:          sandboxID,
	}
}

// parseResponsesInput 将 Responses API 的 string 或 item 数组统一转为标准 ChatMessage 切片。
func parseResponsesInput(raw json.RawMessage) ([]model.ChatMessage, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, errors.New("input 不能为空")
	}

	var plain string
	if err := json.Unmarshal(raw, &plain); err == nil {
		if strings.TrimSpace(plain) == "" {
			return nil, errors.New("input 文本不能为空")
		}
		return []model.ChatMessage{
			{Role: "user", Content: mustJSONString(plain)},
		}, nil
	}

	var rawItems []json.RawMessage
	if err := json.Unmarshal(raw, &rawItems); err != nil {
		return nil, fmt.Errorf("无法解析 input 格式: %w", err)
	}
	if len(rawItems) == 0 {
		return nil, errors.New("input 数组不能为空")
	}

	msgs := make([]model.ChatMessage, 0, len(rawItems))
	for _, itemRaw := range rawItems {
		var item struct {
			Type      string          `json:"type"`
			Role      string          `json:"role"`
			Content   json.RawMessage `json:"content"`
			CallID    string          `json:"call_id"`
			Name      string          `json:"name"`
			Arguments string          `json:"arguments"`
			Output    json.RawMessage `json:"output"`
		}
		if err := json.Unmarshal(itemRaw, &item); err != nil {
			return nil, fmt.Errorf("解析 input 元素失败: %w", err)
		}

		switch item.Type {
		case "function_call_output":
			msgs = append(msgs, model.ChatMessage{
				Role:       "tool",
				ToolCallID: item.CallID,
				Content:    mustJSONString(extractJSONStringOrText(item.Output)),
			})
		case "function_call":
			msgs = append(msgs, model.ChatMessage{
				Role: "assistant",
				ToolCalls: []model.ToolCall{
					{
						ID:   item.CallID,
						Type: "function",
						Function: model.ToolFunctionCall{
							Name:      item.Name,
							Arguments: item.Arguments,
						},
					},
				},
			})
		default:
			role := strings.TrimSpace(item.Role)
			if role == "" {
				role = "user"
			}
			msgs = append(msgs, model.ChatMessage{
				Role:    role,
				Content: normalizeResponseContent(item.Content),
			})
		}
	}
	return msgs, nil
}

func normalizeResponseContent(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return mustJSONString("")
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return raw
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(raw, &parts); err == nil {
		for _, p := range parts {
			pt := strings.ToLower(strings.TrimSpace(p.Type))
			if pt == "file" || pt == "input_file" || pt == "image_url" || pt == "input_image" {
				// 保留多模态文件/视觉块数组，由附件引擎后续落盘转写并保留图片视觉块
				return raw
			}
		}
		var buf strings.Builder
		for _, p := range parts {
			if p.Text == "" {
				continue
			}
			if buf.Len() > 0 {
				buf.WriteByte('\n')
			}
			buf.WriteString(p.Text)
		}
		return mustJSONString(buf.String())
	}
	return raw
}

// parseResponsesTools 兼容 Responses API 扁平函数工具格式与标准 ChatCompletions 嵌套格式。
func parseResponsesTools(rawTools []json.RawMessage) []model.ToolDefinition {
	if len(rawTools) == 0 {
		return nil
	}
	out := make([]model.ToolDefinition, 0, len(rawTools))
	for _, rt := range rawTools {
		var probe struct {
			Type        string          `json:"type"`
			Function    json.RawMessage `json:"function"`
			Name        string          `json:"name"`
			Description string          `json:"description,omitempty"`
			Parameters  json.RawMessage `json:"parameters,omitempty"`
		}
		if err := json.Unmarshal(rt, &probe); err != nil || probe.Type != "function" {
			continue
		}
		if len(probe.Function) > 0 && string(probe.Function) != "null" {
			out = append(out, model.ToolDefinition{
				Type:     "function",
				Function: probe.Function,
			})
			continue
		}
		if strings.TrimSpace(probe.Name) != "" {
			fnObj := map[string]any{
				"name": probe.Name,
			}
			if probe.Description != "" {
				fnObj["description"] = probe.Description
			}
			if len(probe.Parameters) > 0 && string(probe.Parameters) != "null" {
				fnObj["parameters"] = probe.Parameters
			}
			if b, err := json.Marshal(fnObj); err == nil {
				out = append(out, model.ToolDefinition{
					Type:     "function",
					Function: b,
				})
			}
		}
	}
	return out
}

func prependInstructions(msgs []model.ChatMessage, instructions string) []model.ChatMessage {
	if len(msgs) > 0 && (msgs[0].Role == "system" || msgs[0].Role == "developer") {
		if strings.Contains(extractCanonicalText(msgs[0].Content), instructions) {
			return msgs
		}
		out := make([]model.ChatMessage, len(msgs))
		copy(out, msgs)
		out[0].Content = appendTextToRawContent(out[0].Content, "\n\n"+instructions)
		return out
	}
	return append([]model.ChatMessage{{
		Role:    "system",
		Content: mustJSONString(instructions),
	}}, msgs...)
}
