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

// upstreamHTTPError 封装上游大模型接口返回的非 2xx HTTP 状态与响应体摘要。
type upstreamHTTPError struct {
	StatusCode int
	Body       string
}

func (e *upstreamHTTPError) Error() string {
	return fmt.Sprintf("上游接口返回 HTTP %d: %s", e.StatusCode, e.Body)
}

// upstreamStepResult 表示单步请求上游 /chat/completions 聚合后的完整结果。
type upstreamStepResult struct {
	ID               string
	Model            string
	Created          int64
	Content          string
	ReasoningContent string
	ToolCalls        []model.ToolCall
	FinishReason     string
	Usage            json.RawMessage
}

// upstreamDeltaCallback 在流式读取上游 SSE 时实时接收可透传给客户端的文本或思考增量。
type upstreamDeltaCallback func(meta upstreamChunkMeta, contentDelta, reasoningDelta string) error

type upstreamChunkMeta struct {
	ID      string
	Model   string
	Created int64
}

// buildUpstreamURL 规范化拼接上游 OpenAI 兼容端点：
//   - 若 BaseURL 已带 /v1 后缀，直接拼接 endpoint；
//   - 若 BaseURL 仅为域名根路径（无路径或仅 "/"），自动补全 /v1 再拼接 endpoint；
//   - 若 BaseURL 已含自定义路径前缀（如 /api/paas/v4），直接拼接 endpoint。
func buildUpstreamURL(baseURL, endpointPath string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	endpoint := "/" + strings.TrimLeft(strings.TrimSpace(endpointPath), "/")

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

// buildUpstreamPayload 基于客户端原始扩展参数构造发往上游的 JSON 请求体，保留未知厂商参数不丢失。
func buildUpstreamPayload(
	baseRaw map[string]json.RawMessage,
	modelName string,
	messages []model.ChatMessage,
	tools []model.ToolDefinition,
	stream bool,
) ([]byte, error) {
	payload := make(map[string]any, len(baseRaw)+4)
	for k, v := range baseRaw {
		// 由网关统一控制的字段以及网关私有扩展字段严禁透传给上游大模型接口
		switch k {
		case "model", "messages", "tools", "stream", "sandbox_env", "environment", "file_ids", "agent_id", "background":
			continue
		default:
			payload[k] = v
		}
	}
	payload["model"] = modelName
	payload["messages"] = messages
	payload["stream"] = stream
	if len(tools) > 0 {
		payload["tools"] = tools
	} else {
		delete(payload, "tools")
		delete(payload, "tool_choice")
	}
	return json.Marshal(payload)
}

// callUpstreamNonStream 向绑定的上游渠道发起单步非流式请求，自动识别 OpenAI 与原生 Anthropic 渠道协议并累计 Token 用量。
func (s *Server) callUpstreamNonStream(
	ctx context.Context,
	auth *model.ResolvedAuth,
	payload []byte,
) (*upstreamStepResult, error) {
	if strings.EqualFold(strings.TrimSpace(auth.Channel.Protocol), "anthropic") {
		step, err := s.callAnthropicUpstreamNonStream(ctx, auth, payload)
		if err == nil {
			recordContextStepUsage(ctx, payload, step)
		}
		return step, err
	}
	targetURL := buildUpstreamURL(auth.Channel.BaseURL, "/chat/completions")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("构造上游请求失败: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+auth.PlainUpstreamAPIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	client := s.netRouter.NewSafeHTTPClient(5 * time.Minute)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求上游模型接口失败: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
	if err != nil {
		return nil, fmt.Errorf("读取上游响应失败: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &upstreamHTTPError{
			StatusCode: resp.StatusCode,
			Body:       trimRightUTF8(strings.TrimSpace(string(body)), 4096),
		}
	}

	step, err := parseNonStreamChatResponse(body)
	if err == nil {
		recordContextStepUsage(ctx, payload, step)
	}
	return step, err
}

// callUpstreamStream 向绑定的上游渠道发起单步流式请求，实时透传正文与思考增量，同时在内存中静默组装 tool_calls。
func (s *Server) callUpstreamStream(
	ctx context.Context,
	auth *model.ResolvedAuth,
	payload []byte,
	onDelta upstreamDeltaCallback,
) (*upstreamStepResult, error) {
	if strings.EqualFold(strings.TrimSpace(auth.Channel.Protocol), "anthropic") {
		step, err := s.callAnthropicUpstreamStream(ctx, auth, payload, onDelta)
		if err == nil {
			recordContextStepUsage(ctx, payload, step)
		}
		return step, err
	}
	targetURL := buildUpstreamURL(auth.Channel.BaseURL, "/chat/completions")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("构造上游流式请求失败: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+auth.PlainUpstreamAPIKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")

	// 流式场景不设置总超时，避免长推理或大段输出中途被切断，由请求 ctx 生命周期统一控制
	client := s.netRouter.NewSafeHTTPClient(0)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求上游流式接口失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		return nil, &upstreamHTTPError{
			StatusCode: resp.StatusCode,
			Body:       trimRightUTF8(strings.TrimSpace(string(errBody)), 4096),
		}
	}

	// 兼容部分上游忽略 stream=true 直接返回完整 JSON 的边界场景
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
		body, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
		if err != nil {
			return nil, fmt.Errorf("读取上游响应失败: %w", err)
		}
		step, err := parseNonStreamChatResponse(body)
		if err != nil {
			return nil, err
		}
		if onDelta != nil && (step.Content != "" || step.ReasoningContent != "") {
			meta := upstreamChunkMeta{ID: step.ID, Model: step.Model, Created: step.Created}
			if err := onDelta(meta, step.Content, step.ReasoningContent); err != nil {
				return nil, err
			}
		}
		recordContextStepUsage(ctx, payload, step)
		return step, nil
	}

	step, err := readUpstreamSSEStream(resp.Body, onDelta)
	if err == nil {
		recordContextStepUsage(ctx, payload, step)
	}
	return step, err
}

type chatCompletionRawResponse struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Created int64  `json:"created"`
	Choices []struct {
		Index        int    `json:"index"`
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Role             string           `json:"role"`
			Content          json.RawMessage  `json:"content"`
			ReasoningContent string           `json:"reasoning_content"`
			Reasoning        string           `json:"reasoning"`
			ToolCalls        []model.ToolCall `json:"tool_calls"`
		} `json:"message"`
	} `json:"choices"`
	Usage json.RawMessage `json:"usage"`
}

func parseNonStreamChatResponse(body []byte) (*upstreamStepResult, error) {
	var raw chatCompletionRawResponse
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("解析上游响应 JSON 失败: %w", err)
	}
	res := &upstreamStepResult{
		ID:      raw.ID,
		Model:   raw.Model,
		Created: raw.Created,
		Usage:   raw.Usage,
	}
	if len(raw.Choices) == 0 {
		return res, nil
	}
	ch := raw.Choices[0]
	res.FinishReason = ch.FinishReason
	res.Content = extractJSONStringOrText(ch.Message.Content)
	res.ReasoningContent = ch.Message.ReasoningContent
	if res.ReasoningContent == "" {
		res.ReasoningContent = ch.Message.Reasoning
	}
	res.ToolCalls = normalizeToolCalls(ch.Message.ToolCalls)
	return res, nil
}

type chatStreamChunk struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Created int64  `json:"created"`
	Choices []struct {
		Index        int     `json:"index"`
		FinishReason *string `json:"finish_reason"`
		Delta        struct {
			Role             string           `json:"role"`
			Content          string           `json:"content"`
			ReasoningContent string           `json:"reasoning_content"`
			Reasoning        string           `json:"reasoning"`
			ToolCalls        []model.ToolCall `json:"tool_calls"`
		} `json:"delta"`
	} `json:"choices"`
	Usage json.RawMessage `json:"usage"`
}

// readUpstreamSSEStream 使用不限单行 64KB 的 bufio.Reader 逐行解析上游 SSE 事件流。
func readUpstreamSSEStream(r io.Reader, onDelta upstreamDeltaCallback) (*upstreamStepResult, error) {
	reader := bufio.NewReaderSize(r, 64*1024)
	res := &upstreamStepResult{}
	var contentBuf strings.Builder
	var reasoningBuf strings.Builder
	tcAccum := make(map[int]*model.ToolCall)

	for {
		line, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			return nil, fmt.Errorf("读取上游 SSE 流失败: %w", err)
		}

		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "data:") {
			data := strings.TrimSpace(strings.TrimPrefix(trimmed, "data:"))
			if data == "[DONE]" {
				break
			}
			if data != "" {
				var chunk chatStreamChunk
				if uErr := json.Unmarshal([]byte(data), &chunk); uErr == nil {
					if chunk.ID != "" {
						res.ID = chunk.ID
					}
					if chunk.Model != "" {
						res.Model = chunk.Model
					}
					if chunk.Created != 0 {
						res.Created = chunk.Created
					}
					if len(chunk.Usage) > 0 && string(chunk.Usage) != "null" {
						res.Usage = chunk.Usage
					}
					if len(chunk.Choices) > 0 {
						ch := chunk.Choices[0]
						if ch.FinishReason != nil && *ch.FinishReason != "" {
							res.FinishReason = *ch.FinishReason
						}
						reasoningDelta := ch.Delta.ReasoningContent
						if reasoningDelta == "" {
							reasoningDelta = ch.Delta.Reasoning
						}
						contentDelta := ch.Delta.Content

						if contentDelta != "" {
							contentBuf.WriteString(contentDelta)
						}
						if reasoningDelta != "" {
							reasoningBuf.WriteString(reasoningDelta)
						}

						// 静默聚合 tool_calls，不向客户端裸透传，由外层引擎判定是否属于内置沙箱工具
						for _, tc := range ch.Delta.ToolCalls {
							idx := 0
							if tc.Index != nil {
								idx = *tc.Index
							}
							acc, ok := tcAccum[idx]
							if !ok {
								idxCopy := idx
								acc = &model.ToolCall{Index: &idxCopy, Type: "function"}
								tcAccum[idx] = acc
							}
							if tc.ID != "" {
								acc.ID = tc.ID
							}
							if tc.Type != "" {
								acc.Type = tc.Type
							}
							if tc.Function.Name != "" {
								acc.Function.Name += tc.Function.Name
							}
							if tc.Function.Arguments != "" {
								acc.Function.Arguments += tc.Function.Arguments
							}
						}

						if onDelta != nil && (contentDelta != "" || reasoningDelta != "") {
							meta := upstreamChunkMeta{
								ID:      res.ID,
								Model:   res.Model,
								Created: res.Created,
							}
							if cbErr := onDelta(meta, contentDelta, reasoningDelta); cbErr != nil {
								return nil, cbErr
							}
						}
					}
				}
			}
		}

		if err == io.EOF {
			break
		}
	}

	res.Content = contentBuf.String()
	res.ReasoningContent = reasoningBuf.String()
	if len(tcAccum) > 0 {
		indices := make([]int, 0, len(tcAccum))
		for idx := range tcAccum {
			indices = append(indices, idx)
		}
		sort.Ints(indices)
		res.ToolCalls = make([]model.ToolCall, 0, len(indices))
		for _, idx := range indices {
			res.ToolCalls = append(res.ToolCalls, *tcAccum[idx])
		}
		res.ToolCalls = normalizeToolCalls(res.ToolCalls)
	}
	return res, nil
}

func normalizeToolCalls(calls []model.ToolCall) []model.ToolCall {
	if len(calls) == 0 {
		return nil
	}
	out := make([]model.ToolCall, len(calls))
	for i, tc := range calls {
		if tc.Type == "" {
			tc.Type = "function"
		}
		if tc.ID == "" {
			tc.ID = fmt.Sprintf("call_asg_%d", i+1)
		}
		out[i] = tc
	}
	return out
}

func extractJSONStringOrText(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return extractCanonicalText(raw)
}
