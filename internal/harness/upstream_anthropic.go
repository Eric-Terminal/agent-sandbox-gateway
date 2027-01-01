package harness

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

const (
	anthropicAPIVersion      = "2023-06-01"
	anthropicDefaultMaxToken = 8192
)

// buildAnthropicUpstreamURL 规范化拼接原生 Anthropic 上游接口地址（默认补全 /v1/messages）。
func buildAnthropicUpstreamURL(baseURL, endpointPath string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	endpoint := "/" + strings.TrimLeft(strings.TrimSpace(endpointPath), "/")

	if strings.HasSuffix(base, endpoint) {
		return base
	}
	if strings.HasSuffix(base, "/v1") {
		return base + endpoint
	}
	if u, err := url.Parse(base); err == nil {
		if u.Path == "" || u.Path == "/" {
			return base + "/v1" + endpoint
		}
	}
	return base + endpoint
}

// callAnthropicUpstreamNonStream 将内部 OpenAI 请求体转换为原生 Anthropic /v1/messages 非流式请求并无损还原结果。
func (s *Server) callAnthropicUpstreamNonStream(
	ctx context.Context,
	auth *model.ResolvedAuth,
	openAIPayload []byte,
) (*upstreamStepResult, error) {
	anthropicPayload, err := convertOpenAIPayloadToAnthropic(openAIPayload, false)
	if err != nil {
		return nil, fmt.Errorf("构造 Anthropic 上游请求失败: %w", err)
	}

	targetURL := buildAnthropicUpstreamURL(auth.Channel.BaseURL, "/messages")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(anthropicPayload))
	if err != nil {
		return nil, fmt.Errorf("创建 Anthropic 上游请求失败: %w", err)
	}
	req.Header.Set("x-api-key", auth.PlainUpstreamAPIKey)
	req.Header.Set("anthropic-version", anthropicAPIVersion)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	client := s.netRouter.NewSafeHTTPClient(5 * time.Minute)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 Anthropic 上游接口失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("读取 Anthropic 上游响应失败: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &upstreamHTTPError{
			StatusCode: resp.StatusCode,
			Body:       trimRightUTF8(strings.TrimSpace(string(body)), 4096),
		}
	}

	return parseAnthropicNonStreamResponse(body)
}

// callAnthropicUpstreamStream 向原生 Anthropic 上游发起流式 /v1/messages 请求，实时回调增量并无损还原统一结果。
func (s *Server) callAnthropicUpstreamStream(
	ctx context.Context,
	auth *model.ResolvedAuth,
	openAIPayload []byte,
	onDelta upstreamDeltaCallback,
) (*upstreamStepResult, error) {
	anthropicPayload, err := convertOpenAIPayloadToAnthropic(openAIPayload, true)
	if err != nil {
		return nil, fmt.Errorf("构造 Anthropic 上游流式请求失败: %w", err)
	}

	targetURL := buildAnthropicUpstreamURL(auth.Channel.BaseURL, "/messages")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(anthropicPayload))
	if err != nil {
		return nil, fmt.Errorf("创建 Anthropic 上游流式请求失败: %w", err)
	}
	req.Header.Set("x-api-key", auth.PlainUpstreamAPIKey)
	req.Header.Set("anthropic-version", anthropicAPIVersion)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")

	client := s.netRouter.NewSafeHTTPClient(0)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 Anthropic 上游流式接口失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		return nil, &upstreamHTTPError{
			StatusCode: resp.StatusCode,
			Body:       trimRightUTF8(strings.TrimSpace(string(errBody)), 4096),
		}
	}

	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
		body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
		if err != nil {
			return nil, fmt.Errorf("读取 Anthropic 上游响应失败: %w", err)
		}
		step, err := parseAnthropicNonStreamResponse(body)
		if err != nil {
			return nil, err
		}
		if onDelta != nil && (step.Content != "" || step.ReasoningContent != "") {
			meta := upstreamChunkMeta{ID: step.ID, Model: step.Model, Created: step.Created}
			if err := onDelta(meta, step.Content, step.ReasoningContent); err != nil {
				return nil, err
			}
		}
		return step, nil
	}

	return readAnthropicSSEStream(resp.Body, onDelta)
}

type anthropicOutMessage struct {
	Role    string           `json:"role"`
	Content []map[string]any `json:"content"`
}

// convertOpenAIPayloadToAnthropic 将网关内部 OpenAI ChatCompletions 请求体转换为原生 Anthropic Messages 格式。
func convertOpenAIPayloadToAnthropic(openAIPayload []byte, stream bool) ([]byte, error) {
	var src struct {
		Model       string                 `json:"model"`
		Messages    []model.ChatMessage    `json:"messages"`
		Tools       []model.ToolDefinition `json:"tools"`
		MaxTokens   int                    `json:"max_tokens"`
		Temperature *float64               `json:"temperature"`
		TopP        *float64               `json:"top_p"`
		Stop        json.RawMessage        `json:"stop"`
	}
	if err := json.Unmarshal(openAIPayload, &src); err != nil {
		return nil, err
	}

	maxTokens := src.MaxTokens
	if maxTokens <= 0 {
		maxTokens = anthropicDefaultMaxToken
	}

	var sysParts []string
	var outMsgs []anthropicOutMessage

	appendMessageBlocks := func(role string, blocks []map[string]any) {
		if len(blocks) == 0 {
			return
		}
		// Anthropic 严格要求 user 与 assistant 交替，连续多条 tool 结果合并进同一条 user 消息中。
		if len(outMsgs) > 0 && outMsgs[len(outMsgs)-1].Role == role {
			outMsgs[len(outMsgs)-1].Content = append(outMsgs[len(outMsgs)-1].Content, blocks...)
			return
		}
		outMsgs = append(outMsgs, anthropicOutMessage{
			Role:    role,
			Content: blocks,
		})
	}

	for _, msg := range src.Messages {
		switch msg.Role {
		case "system", "developer":
			if txt := strings.TrimSpace(extractCanonicalText(msg.Content)); txt != "" {
				sysParts = append(sysParts, txt)
			}

		case "user":
			blocks := convertOpenAIUserContentToAnthropicBlocks(msg.Content)
			if len(blocks) == 0 {
				blocks = []map[string]any{{"type": "text", "text": " "}}
			}
			appendMessageBlocks("user", blocks)

		case "assistant":
			var blocks []map[string]any
			if txt := extractJSONStringOrText(msg.Content); txt != "" {
				blocks = append(blocks, map[string]any{
					"type": "text",
					"text": txt,
				})
			}
			for _, tc := range msg.ToolCalls {
				blocks = append(blocks, map[string]any{
					"type":  "tool_use",
					"id":    tc.ID,
					"name":  tc.Function.Name,
					"input": parseJSONObjectOrEmpty(tc.Function.Arguments),
				})
			}
			if len(blocks) == 0 {
				blocks = []map[string]any{{"type": "text", "text": " "}}
			}
			appendMessageBlocks("assistant", blocks)

		case "tool":
			contentStr := extractJSONStringOrText(msg.Content)
			appendMessageBlocks("user", []map[string]any{
				{
					"type":        "tool_result",
					"tool_use_id": msg.ToolCallID,
					"content":     contentStr,
				},
			})
		}
	}

	if len(outMsgs) == 0 || outMsgs[0].Role != "user" {
		outMsgs = append([]anthropicOutMessage{{
			Role:    "user",
			Content: []map[string]any{{"type": "text", "text": "请继续"}},
		}}, outMsgs...)
	}

	out := map[string]any{
		"model":      src.Model,
		"max_tokens": maxTokens,
		"messages":   outMsgs,
		"stream":     stream,
	}
	if len(sysParts) > 0 {
		out["system"] = strings.Join(sysParts, "\n\n")
	}
	if src.Temperature != nil {
		out["temperature"] = *src.Temperature
	}
	if src.TopP != nil {
		out["top_p"] = *src.TopP
	}
	if stops := parseStopSequences(src.Stop); len(stops) > 0 {
		out["stop_sequences"] = stops
	}
	if tools := convertOpenAIToolsToAnthropic(src.Tools); len(tools) > 0 {
		out["tools"] = tools
	}
	return json.Marshal(out)
}

func convertOpenAIUserContentToAnthropicBlocks(raw json.RawMessage) []map[string]any {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if s == "" {
			return nil
		}
		return []map[string]any{{"type": "text", "text": s}}
	}

	var parts []map[string]any
	if err := json.Unmarshal(raw, &parts); err != nil {
		txt := extractCanonicalText(raw)
		if txt == "" {
			return nil
		}
		return []map[string]any{{"type": "text", "text": txt}}
	}

	blocks := make([]map[string]any, 0, len(parts))
	for _, p := range parts {
		ptype, _ := p["type"].(string)
		switch strings.ToLower(strings.TrimSpace(ptype)) {
		case "text", "input_text":
			if txt, _ := p["text"].(string); txt != "" {
				blocks = append(blocks, map[string]any{"type": "text", "text": txt})
			}
		case "image_url", "input_image":
			imgURL := ""
			if u, ok := p["image_url"].(string); ok {
				imgURL = u
			} else if obj, ok := p["image_url"].(map[string]any); ok {
				imgURL, _ = obj["url"].(string)
			}
			if imgBlk := buildAnthropicImageBlock(imgURL); imgBlk != nil {
				blocks = append(blocks, imgBlk)
			}
		default:
			if txt, _ := p["text"].(string); txt != "" {
				blocks = append(blocks, map[string]any{"type": "text", "text": txt})
			}
		}
	}
	return blocks
}

func buildAnthropicImageBlock(imgURL string) map[string]any {
	imgURL = strings.TrimSpace(imgURL)
	if imgURL == "" {
		return nil
	}
	if strings.HasPrefix(imgURL, "data:") {
		if comma := strings.IndexByte(imgURL, ','); comma > 5 {
			meta := imgURL[5:comma]
			data := imgURL[comma+1:]
			mediaType := strings.Split(meta, ";")[0]
			if mediaType == "" {
				mediaType = "image/png"
			}
			return map[string]any{
				"type": "image",
				"source": map[string]any{
					"type":       "base64",
					"media_type": mediaType,
					"data":       data,
				},
			}
		}
	}
	return map[string]any{
		"type": "image",
		"source": map[string]any{
			"type": "url",
			"url":  imgURL,
		},
	}
}

func convertOpenAIToolsToAnthropic(tools []model.ToolDefinition) []map[string]any {
	if len(tools) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		var fn struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			Parameters  json.RawMessage `json:"parameters"`
		}
		if len(t.Function) == 0 || json.Unmarshal(t.Function, &fn) != nil || strings.TrimSpace(fn.Name) == "" {
			continue
		}
		schema := fn.Parameters
		if len(bytes.TrimSpace(schema)) == 0 || string(bytes.TrimSpace(schema)) == "null" {
			schema = json.RawMessage(`{"type":"object","properties":{}}`)
		}
		item := map[string]any{
			"name":         strings.TrimSpace(fn.Name),
			"input_schema": schema,
		}
		if fn.Description != "" {
			item["description"] = fn.Description
		}
		out = append(out, item)
	}
	return out
}

func parseStopSequences(raw json.RawMessage) []string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var single string
	if err := json.Unmarshal(trimmed, &single); err == nil {
		if single != "" {
			return []string{single}
		}
		return nil
	}
	var list []string
	if err := json.Unmarshal(trimmed, &list); err == nil {
		return list
	}
	return nil
}

func parseJSONObjectOrEmpty(raw string) map[string]any {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return map[string]any{}
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(trimmed), &obj); err == nil && obj != nil {
		return obj
	}
	return map[string]any{"raw": trimmed}
}

func mapAnthropicStopReason(reason string) string {
	switch strings.TrimSpace(reason) {
	case "tool_use":
		return "tool_calls"
	case "max_tokens":
		return "length"
	default:
		return "stop"
	}
}

func buildUnifiedUsageJSON(inputTokens, outputTokens int64) json.RawMessage {
	if inputTokens <= 0 && outputTokens <= 0 {
		return nil
	}
	b, _ := json.Marshal(map[string]int64{
		"prompt_tokens":     inputTokens,
		"completion_tokens": outputTokens,
		"total_tokens":      inputTokens + outputTokens,
		"input_tokens":      inputTokens,
		"output_tokens":     outputTokens,
	})
	return b
}

func parseAnthropicNonStreamResponse(body []byte) (*upstreamStepResult, error) {
	var raw struct {
		ID         string `json:"id"`
		Model      string `json:"model"`
		StopReason string `json:"stop_reason"`
		Content    []struct {
			Type     string          `json:"type"`
			Text     string          `json:"text"`
			Thinking string          `json:"thinking"`
			ID       string          `json:"id"`
			Name     string          `json:"name"`
			Input    json.RawMessage `json:"input"`
		} `json:"content"`
		Usage struct {
			InputTokens  int64 `json:"input_tokens"`
			OutputTokens int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("解析 Anthropic 上游响应 JSON 失败: %w", err)
	}

	var contentBuf, reasoningBuf strings.Builder
	var toolCalls []model.ToolCall
	for _, blk := range raw.Content {
		switch blk.Type {
		case "text":
			contentBuf.WriteString(blk.Text)
		case "thinking":
			reasoningBuf.WriteString(blk.Thinking)
		case "tool_use":
			args := strings.TrimSpace(string(blk.Input))
			if args == "" || args == "null" {
				args = "{}"
			}
			toolCalls = append(toolCalls, model.ToolCall{
				ID:   blk.ID,
				Type: "function",
				Function: model.ToolFunctionCall{
					Name:      blk.Name,
					Arguments: args,
				},
			})
		}
	}

	return &upstreamStepResult{
		ID:               raw.ID,
		Model:            raw.Model,
		Created:          time.Now().Unix(),
		Content:          contentBuf.String(),
		ReasoningContent: reasoningBuf.String(),
		ToolCalls:        normalizeToolCalls(toolCalls),
		FinishReason:     mapAnthropicStopReason(raw.StopReason),
		Usage:            buildUnifiedUsageJSON(raw.Usage.InputTokens, raw.Usage.OutputTokens),
	}, nil
}

// readAnthropicSSEStream 解析原生 Anthropic SSE 事件流并无损还原为网关统一 step 结果。
func readAnthropicSSEStream(r io.Reader, onDelta upstreamDeltaCallback) (*upstreamStepResult, error) {
	reader := bufio.NewReaderSize(r, 64*1024)
	res := &upstreamStepResult{Created: time.Now().Unix()}
	var contentBuf, reasoningBuf strings.Builder
	var inputTokens, outputTokens int64

	type toolAccum struct {
		id       string
		name     string
		inputBuf strings.Builder
	}
	toolMap := make(map[int]*toolAccum)
	currentEvent := ""

	for {
		line, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			return nil, fmt.Errorf("读取 Anthropic SSE 流失败: %w", err)
		}

		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "":
			currentEvent = ""
		case strings.HasPrefix(trimmed, "event:"):
			currentEvent = strings.TrimSpace(strings.TrimPrefix(trimmed, "event:"))
		case strings.HasPrefix(trimmed, "data:"):
			data := strings.TrimSpace(strings.TrimPrefix(trimmed, "data:"))
			if data == "" || data == "[DONE]" {
				break
			}
			var probe struct {
				Type         string `json:"type"`
				Index        int    `json:"index"`
				Message      *struct {
					ID    string `json:"id"`
					Model string `json:"model"`
					Usage struct {
						InputTokens  int64 `json:"input_tokens"`
						OutputTokens int64 `json:"output_tokens"`
					} `json:"usage"`
				} `json:"message"`
				ContentBlock *struct {
					Type     string `json:"type"`
					ID       string `json:"id"`
					Name     string `json:"name"`
					Text     string `json:"text"`
					Thinking string `json:"thinking"`
				} `json:"content_block"`
				Delta *struct {
					Type        string `json:"type"`
					Text        string `json:"text"`
					Thinking    string `json:"thinking"`
					PartialJSON string `json:"partial_json"`
					StopReason  string `json:"stop_reason"`
				} `json:"delta"`
				Usage *struct {
					InputTokens  int64 `json:"input_tokens"`
					OutputTokens int64 `json:"output_tokens"`
				} `json:"usage"`
				Error *struct {
					Type    string `json:"type"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if uErr := json.Unmarshal([]byte(data), &probe); uErr != nil {
				break
			}
			evType := probe.Type
			if evType == "" {
				evType = currentEvent
			}
			switch evType {
			case "message_start":
				if probe.Message != nil {
					if probe.Message.ID != "" {
						res.ID = probe.Message.ID
					}
					if probe.Message.Model != "" {
						res.Model = probe.Message.Model
					}
					if probe.Message.Usage.InputTokens > 0 {
						inputTokens = probe.Message.Usage.InputTokens
					}
					if probe.Message.Usage.OutputTokens > 0 {
						outputTokens = probe.Message.Usage.OutputTokens
					}
				}
			case "content_block_start":
				if probe.ContentBlock != nil {
					switch probe.ContentBlock.Type {
					case "tool_use":
						toolMap[probe.Index] = &toolAccum{
							id:   probe.ContentBlock.ID,
							name: probe.ContentBlock.Name,
						}
					case "text":
						if probe.ContentBlock.Text != "" {
							contentBuf.WriteString(probe.ContentBlock.Text)
							if onDelta != nil {
								if cbErr := onDelta(upstreamChunkMeta{ID: res.ID, Model: res.Model, Created: res.Created}, probe.ContentBlock.Text, ""); cbErr != nil {
									return nil, cbErr
								}
							}
						}
					case "thinking":
						if probe.ContentBlock.Thinking != "" {
							reasoningBuf.WriteString(probe.ContentBlock.Thinking)
							if onDelta != nil {
								if cbErr := onDelta(upstreamChunkMeta{ID: res.ID, Model: res.Model, Created: res.Created}, "", probe.ContentBlock.Thinking); cbErr != nil {
									return nil, cbErr
								}
							}
						}
					}
				}
			case "content_block_delta":
				if probe.Delta != nil {
					switch probe.Delta.Type {
					case "text_delta":
						if probe.Delta.Text != "" {
							contentBuf.WriteString(probe.Delta.Text)
							if onDelta != nil {
								if cbErr := onDelta(upstreamChunkMeta{ID: res.ID, Model: res.Model, Created: res.Created}, probe.Delta.Text, ""); cbErr != nil {
									return nil, cbErr
								}
							}
						}
					case "thinking_delta":
						if probe.Delta.Thinking != "" {
							reasoningBuf.WriteString(probe.Delta.Thinking)
							if onDelta != nil {
								if cbErr := onDelta(upstreamChunkMeta{ID: res.ID, Model: res.Model, Created: res.Created}, "", probe.Delta.Thinking); cbErr != nil {
									return nil, cbErr
								}
							}
						}
					case "input_json_delta":
						if acc, ok := toolMap[probe.Index]; ok {
							acc.inputBuf.WriteString(probe.Delta.PartialJSON)
						}
					}
				}
			case "message_delta":
				if probe.Delta != nil && probe.Delta.StopReason != "" {
					res.FinishReason = mapAnthropicStopReason(probe.Delta.StopReason)
				}
				if probe.Usage != nil {
					if probe.Usage.InputTokens > 0 {
						inputTokens = probe.Usage.InputTokens
					}
					if probe.Usage.OutputTokens > 0 {
						outputTokens = probe.Usage.OutputTokens
					}
				}
			case "error":
				if probe.Error != nil && probe.Error.Message != "" {
					return nil, fmt.Errorf("Anthropic 上游流返回错误 (%s): %s", probe.Error.Type, probe.Error.Message)
				}
			}
		}

		if err == io.EOF {
			break
		}
	}

	res.Content = contentBuf.String()
	res.ReasoningContent = reasoningBuf.String()
	res.Usage = buildUnifiedUsageJSON(inputTokens, outputTokens)
	if len(toolMap) > 0 {
		indices := make([]int, 0, len(toolMap))
		for idx := range toolMap {
			indices = append(indices, idx)
		}
		sort.Ints(indices)
		calls := make([]model.ToolCall, 0, len(indices))
		for _, idx := range indices {
			acc := toolMap[idx]
			args := strings.TrimSpace(acc.inputBuf.String())
			if args == "" {
				args = "{}"
			}
			calls = append(calls, model.ToolCall{
				ID:   acc.id,
				Type: "function",
				Function: model.ToolFunctionCall{
					Name:      acc.name,
					Arguments: args,
				},
			})
		}
		res.ToolCalls = normalizeToolCalls(calls)
	}
	return res, nil
}
