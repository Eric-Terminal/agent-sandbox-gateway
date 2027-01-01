package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

// TestChatCompletionsTwoTurnRehydrateStream 验证两轮无状态流式对话的工具闭环、隐藏工具调用与次轮自动水合及沙箱复用。
func TestChatCompletionsTwoTurnRehydrateStream(t *testing.T) {
	var mu sync.Mutex
	var capturedRequests [][]model.ChatMessage
	callCount := 0

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []model.ChatMessage `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		mu.Lock()
		callCount++
		step := callCount
		capturedRequests = append(capturedRequests, body.Messages)
		mu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		switch step {
		case 1:
			writeSSEChunk(w, map[string]any{
				"id": "up-1", "model": "gpt-test", "created": 1700000001,
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"tool_calls": []map[string]any{{
							"index": 0, "id": "call_bash_1", "type": "function",
							"function": map[string]any{"name": "sandbox_bash", "arguments": `{"command":"echo hi_turn1"}`},
						}},
					},
				}},
			})
			writeSSEChunk(w, map[string]any{
				"id": "up-1", "model": "gpt-test", "created": 1700000001,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}},
			})
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		case 2:
			writeSSEChunk(w, map[string]any{
				"id": "up-2", "model": "gpt-test", "created": 1700000002,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{"content": "第一轮已完成：hi_turn1"}}},
			})
			writeSSEChunk(w, map[string]any{
				"id": "up-2", "model": "gpt-test", "created": 1700000002,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}},
			})
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		case 3:
			writeSSEChunk(w, map[string]any{
				"id": "up-3", "model": "gpt-test", "created": 1700000003,
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"tool_calls": []map[string]any{{
							"index": 0, "id": "call_bash_2", "type": "function",
							"function": map[string]any{"name": "sandbox_bash", "arguments": `{"command":"ls -la"}`},
						}},
					},
				}},
			})
			writeSSEChunk(w, map[string]any{
				"id": "up-3", "model": "gpt-test", "created": 1700000003,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}},
			})
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		default:
			writeSSEChunk(w, map[string]any{
				"id": "up-4", "model": "gpt-test", "created": 1700000004,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{"content": "第二轮已复用同一沙箱"}}},
			})
			writeSSEChunk(w, map[string]any{
				"id": "up-4", "model": "gpt-test", "created": 1700000004,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}},
			})
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		}
	}))
	defer upstream.Close()

	_, mux, _, sbx, _ := setupTestEnv(t, upstream.URL, "https://gateway.example.com")

	// Turn 1: 客户端发单条用户消息，stream=true
	turn1Req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{
		"model": "gpt-test",
		"stream": true,
		"messages": [{"role": "user", "content": "帮我运行第一轮测试命令"}]
	}`))
	turn1Req.Header.Set("Authorization", "Bearer ek_active_key")
	turn1Rec := httptest.NewRecorder()
	mux.ServeHTTP(turn1Rec, turn1Req)

	if turn1Rec.Code != http.StatusOK {
		t.Fatalf("Turn 1 状态码异常: %d, body=%s", turn1Rec.Code, turn1Rec.Body.String())
	}

	content1, reasoning1, leakedTools1, sawDone1 := parseClientChatSSE(t, turn1Rec.Body.String())
	if !sawDone1 {
		t.Fatalf("Turn 1 缺少 [DONE] 结束标志")
	}
	if leakedTools1 {
		t.Fatalf("Turn 1 不应向客户端泄漏内置 sandbox_* 的 tool_calls")
	}
	if !strings.Contains(reasoning1, "sandbox_bash") {
		t.Fatalf("Turn 1 缺少 reasoning_content 直播提示，实际=%q", reasoning1)
	}
	if content1 != "第一轮已完成：hi_turn1" {
		t.Fatalf("Turn 1 最终正文不符，实际=%q", content1)
	}

	// Turn 2: 无状态客户端仅回传 [User_1, Assistant_1(纯文本), User_2]
	turn2Body, _ := json.Marshal(map[string]any{
		"model":  "gpt-test",
		"stream": true,
		"messages": []map[string]string{
			{"role": "user", "content": "帮我运行第一轮测试命令"},
			{"role": "assistant", "content": content1},
			{"role": "user", "content": "继续查看工作区文件"},
		},
	})
	turn2Req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(turn2Body))
	turn2Req.Header.Set("Authorization", "Bearer ek_active_key")
	turn2Rec := httptest.NewRecorder()
	mux.ServeHTTP(turn2Rec, turn2Req)

	if turn2Rec.Code != http.StatusOK {
		t.Fatalf("Turn 2 状态码异常: %d, body=%s", turn2Rec.Code, turn2Rec.Body.String())
	}
	content2, _, leakedTools2, sawDone2 := parseClientChatSSE(t, turn2Rec.Body.String())
	if !sawDone2 || leakedTools2 || content2 != "第二轮已复用同一沙箱" {
		t.Fatalf("Turn 2 SSE 校验失败: done=%v leaked=%v content=%q", sawDone2, leakedTools2, content2)
	}

	// 验证 Turn 2 发往上游的第 3 次请求已水合展开出 Turn 1 的 assistant(tool_calls) 与 tool(output)
	mu.Lock()
	if len(capturedRequests) < 3 {
		mu.Unlock()
		t.Fatalf("预期上游至少收到 3 次请求，实际=%d", len(capturedRequests))
	}
	turn2UpstreamMsgs := capturedRequests[2]
	mu.Unlock()

	foundHydratedCall := false
	foundHydratedToolResult := false
	for _, m := range turn2UpstreamMsgs {
		if m.Role == "assistant" && len(m.ToolCalls) == 1 && m.ToolCalls[0].Function.Name == "sandbox_bash" {
			foundHydratedCall = true
		}
		if m.Role == "tool" && m.ToolCallID == "call_bash_1" && strings.Contains(string(m.Content), "hi_turn1") {
			foundHydratedToolResult = true
		}
	}
	if !foundHydratedCall || !foundHydratedToolResult {
		t.Fatalf("Turn 2 上游请求未正确水合还原 Turn 1 工具链: call=%v result=%v", foundHydratedCall, foundHydratedToolResult)
	}

	// 验证 Turn 2 复用 Turn 1 同一沙箱 sbx-1
	sbx.mu.Lock()
	defer sbx.mu.Unlock()
	if len(sbx.acquireCalls) != 2 || sbx.acquireCalls[1] != "sbx-1" {
		t.Fatalf("Turn 2 应传入 preferredSandboxID=sbx-1 复用同一沙箱，实际=%v", sbx.acquireCalls)
	}
}

// TestStaleToolFoldingAndLazySandbox 验证超过 2 轮以前的大工具输出自动头尾折叠，以及纯闲聊不创建沙箱。
func TestStaleToolFoldingAndLazySandbox(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"id": "chat-idle", "model": "gpt-test", "created": 1700000010,
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": "普通闲聊回复"},
			}},
		})
	}))
	defer upstream.Close()

	srv, mux, repo, sbx, _ := setupTestEnv(t, upstream.URL, "https://gateway.example.com")

	chatReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{
		"model": "gpt-test",
		"stream": false,
		"messages": [{"role": "user", "content": "你好，今天天气不错"}]
	}`))
	chatReq.Header.Set("Authorization", "Bearer ek_active_key")
	chatRec := httptest.NewRecorder()
	mux.ServeHTTP(chatRec, chatReq)
	if chatRec.Code != http.StatusOK {
		t.Fatalf("纯闲聊状态码异常: %d", chatRec.Code)
	}
	sbx.mu.Lock()
	if len(sbx.acquireCalls) != 0 {
		sbx.mu.Unlock()
		t.Fatalf("纯闲聊不应创建沙箱，实际调用次数=%d", len(sbx.acquireCalls))
	}
	sbx.mu.Unlock()

	bigLog := strings.Repeat("A", 1200) + strings.Repeat("B", 1200) + strings.Repeat("C", 1200)
	history := []model.ChatMessage{
		{Role: "user", Content: mustJSONString("Q1")},
		{Role: "assistant", Content: mustJSONString("A1")},
		{Role: "user", Content: mustJSONString("Q2")},
		{Role: "assistant", Content: mustJSONString("A2")},
		{Role: "user", Content: mustJSONString("Q3")},
		{Role: "assistant", Content: mustJSONString("A3")},
		{Role: "user", Content: mustJSONString("Q4")},
	}

	saveTurn := func(endIdx int, toolID string, finalText string) {
		h := ComputeAnchorHash(1, 10, history[:endIdx+1])
		_ = repo.SaveTurnTrajectory(context.Background(), &model.TurnTrajectory{
			AnchorHash: h,
			UserID:     1,
			ChannelID:  10,
			SandboxID:  "sbx-old",
			ExpandedMessages: []model.ChatMessage{
				{Role: "assistant", ToolCalls: []model.ToolCall{{ID: toolID, Type: "function", Function: model.ToolFunctionCall{Name: "sandbox_bash", Arguments: `{}`}}}},
				{Role: "tool", ToolCallID: toolID, Name: "sandbox_bash", Content: mustJSONString(bigLog)},
				{Role: "assistant", Content: mustJSONString(finalText)},
			},
		})
	}
	saveTurn(1, "call_turn1", "A1")
	saveTurn(5, "call_turn3", "A3")

	rehydrated, err := srv.RehydrateConversation(context.Background(), 1, 10, history, "")
	if err != nil {
		t.Fatalf("水合失败: %v", err)
	}
	if rehydrated.PreferredSandboxID != "sbx-old" {
		t.Fatalf("未能找回最近沙箱 ID，实际=%q", rehydrated.PreferredSandboxID)
	}
	for _, m := range rehydrated.Messages {
		if m.Role != "tool" {
			continue
		}
		text := extractJSONStringOrText(m.Content)
		if m.ToolCallID == "call_turn1" {
			if !strings.Contains(text, "历史工具输出已自动折叠") || len(text) >= len(bigLog) {
				t.Fatalf("超过 2 轮以前的历史大日志应被折叠，实际长度=%d", len(text))
			}
		}
		if m.ToolCallID == "call_turn3" {
			if len(text) != len(bigLog) {
				t.Fatalf("近 2 轮内的历史日志不应被折叠，预期长度=%d 实际=%d", len(bigLog), len(text))
			}
		}
	}
}

// TestExternalMCPToolPassthrough 验证客户端外部 MCP 工具与内置工具合并发送，且外部 tool_calls 原样透传回客户端。
func TestExternalMCPToolPassthrough(t *testing.T) {
	var seenToolNames []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Stream bool                   `json:"stream"`
			Tools  []model.ToolDefinition `json:"tools"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		seenToolNames = nil
		for _, td := range body.Tools {
			seenToolNames = append(seenToolNames, extractToolName(td))
		}

		if body.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			writeSSEChunk(w, map[string]any{
				"id": "up-mcp", "model": "gpt-test", "created": 1700000020,
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"tool_calls": []map[string]any{{
							"index": 0, "id": "call_mcp_1", "type": "function",
							"function": map[string]any{"name": "mcp_weather", "arguments": `{"city":"Shanghai"}`},
						}},
					},
				}},
			})
			writeSSEChunk(w, map[string]any{
				"id": "up-mcp", "model": "gpt-test", "created": 1700000020,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}},
			})
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"id": "up-mcp-nonstream", "model": "gpt-test", "created": 1700000021,
			"choices": []map[string]any{{
				"index":         0,
				"finish_reason": "tool_calls",
				"message": map[string]any{
					"role": "assistant",
					"tool_calls": []map[string]any{{
						"id": "call_mcp_2", "type": "function",
						"function": map[string]any{"name": "mcp_weather", "arguments": `{"city":"Beijing"}`},
					}},
				},
			}},
		})
	}))
	defer upstream.Close()

	_, mux, _, sbx, _ := setupTestEnv(t, upstream.URL, "https://gateway.example.com")

	clientReqJSON := func(stream bool) string {
		return fmt.Sprintf(`{
			"model": "gpt-test",
			"stream": %v,
			"messages": [{"role": "user", "content": "查一下天气"}],
			"tools": [{
				"type": "function",
				"function": {
					"name": "mcp_weather",
					"description": "查询实时天气",
					"parameters": {"type": "object", "properties": {"city": {"type": "string"}}}
				}
			}]
		}`, stream)
	}

	req1 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(clientReqJSON(true)))
	req1.Header.Set("Authorization", "Bearer ek_active_key")
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)

	if rec1.Code != http.StatusOK || len(seenToolNames) != 1+len(BuiltinToolDefinitions()) {
		t.Fatalf("流式 MCP 合并工具异常: code=%d tools=%v", rec1.Code, seenToolNames)
	}
	if !strings.Contains(rec1.Body.String(), `"mcp_weather"`) || !strings.Contains(rec1.Body.String(), `"finish_reason":"tool_calls"`) {
		t.Fatalf("流式模式下未原样透传 mcp_weather tool_calls，实际=%s", rec1.Body.String())
	}

	req2 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(clientReqJSON(false)))
	req2.Header.Set("Authorization", "Bearer ek_active_key")
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)

	var nonStreamResp struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				ToolCalls []model.ToolCall `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &nonStreamResp); err != nil {
		t.Fatalf("解析非流式响应失败: %v", err)
	}
	if len(nonStreamResp.Choices) != 1 || nonStreamResp.Choices[0].FinishReason != "tool_calls" ||
		len(nonStreamResp.Choices[0].Message.ToolCalls) != 1 ||
		nonStreamResp.Choices[0].Message.ToolCalls[0].Function.Name != "mcp_weather" {
		t.Fatalf("非流式未原样透传外部工具调用: %+v", nonStreamResp)
	}

	sbx.mu.Lock()
	defer sbx.mu.Unlock()
	if len(sbx.acquireCalls) != 0 {
		t.Fatalf("纯外部工具调用不应触发沙箱创建，实际=%d", len(sbx.acquireCalls))
	}
}

// TestAuthPendingDisabledOverrideAndModels 验证 pending/disabled 403 拦截、复合 Key 覆盖、CORS 预检及 /v1/models 代理。
func TestAuthPendingDisabledOverrideAndModels(t *testing.T) {
	var lastAuthHeader string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuthHeader = r.Header.Get("Authorization")
		if r.URL.Path == "/v1/models" {
			writeJSON(w, http.StatusOK, map[string]any{
				"object": "list",
				"data":   []map[string]any{{"id": "gpt-test", "object": "model"}},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id": "up-auth", "model": "gpt-test", "created": 1700000030,
			"choices": []map[string]any{{
				"index": 0, "finish_reason": "stop",
				"message": map[string]any{"role": "assistant", "content": "ok"},
			}},
		})
	}))
	defer upstream.Close()

	_, mux, _, _, _ := setupTestEnv(t, upstream.URL, "https://gateway.example.com")

	// 验证 OPTIONS CORS 预检
	reqOpt := httptest.NewRequest(http.MethodOptions, "/v1/chat/completions", nil)
	recOpt := httptest.NewRecorder()
	mux.ServeHTTP(recOpt, reqOpt)
	if recOpt.Code != http.StatusNoContent || recOpt.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("CORS 预检响应异常: code=%d origin=%q", recOpt.Code, recOpt.Header().Get("Access-Control-Allow-Origin"))
	}

	// pending 用户返回 403
	reqPending := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`))
	reqPending.Header.Set("Authorization", "Bearer ek_pending_key")
	recPending := httptest.NewRecorder()
	mux.ServeHTTP(recPending, reqPending)
	if recPending.Code != http.StatusForbidden || !strings.Contains(recPending.Body.String(), "账号尚在等待管理员授权激活") {
		t.Fatalf("pending 账号拦截不符合预期: code=%d body=%s", recPending.Code, recPending.Body.String())
	}

	// disabled 用户返回 403
	reqDisabled := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`))
	reqDisabled.Header.Set("X-API-Key", "ek_disabled_key")
	recDisabled := httptest.NewRecorder()
	mux.ServeHTTP(recDisabled, reqDisabled)
	if recDisabled.Code != http.StatusForbidden || !strings.Contains(recDisabled.Body.String(), "账号已被禁用") {
		t.Fatalf("disabled 账号拦截不符合预期: code=%d body=%s", recDisabled.Code, recDisabled.Body.String())
	}

	// 复合 Key 覆盖内存态上游密钥并通过 /v1/models 代理验证
	reqModels := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	reqModels.Header.Set("Authorization", "Bearer ek_active_key:sk-override-ephemeral")
	recModels := httptest.NewRecorder()
	mux.ServeHTTP(recModels, reqModels)
	if recModels.Code != http.StatusOK || lastAuthHeader != "Bearer sk-override-ephemeral" {
		t.Fatalf("复合 Key 覆盖上游失败: code=%d auth=%q", recModels.Code, lastAuthHeader)
	}

	// 托管模式使用加密存储的渠道密钥
	reqNormal := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	reqNormal.Header.Set("Authorization", "Bearer ek_active_key")
	recNormal := httptest.NewRecorder()
	mux.ServeHTTP(recNormal, reqNormal)
	if recNormal.Code != http.StatusOK || lastAuthHeader != "Bearer sk-stored-upstream-key" {
		t.Fatalf("托管模式密钥不符: code=%d auth=%q", recNormal.Code, lastAuthHeader)
	}

	// 验证上游 URL 拼接对各类拓扑的兼容性
	if got := buildUpstreamURL("https://api.example.com", "/chat/completions"); got != "https://api.example.com/v1/chat/completions" {
		t.Fatalf("根域名 URL 拼接错误: %q", got)
	}
	if got := buildUpstreamURL("https://api.example.com/v1/", "/chat/completions"); got != "https://api.example.com/v1/chat/completions" {
		t.Fatalf("含 /v1 URL 拼接错误: %q", got)
	}
	if got := buildUpstreamURL("https://api.example.com/custom/v4", "/models"); got != "https://api.example.com/custom/v4/models" {
		t.Fatalf("自定义路径前缀 URL 拼接错误: %q", got)
	}
}

// TestResponsesPreviousResponseIDContinuation 验证 /v1/responses 的有状态 previous_response_id 跨轮续接（非流式 + 流式）。
func TestResponsesPreviousResponseIDContinuation(t *testing.T) {
	var mu sync.Mutex
	var reqHistory [][]model.ChatMessage
	step := 0

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Stream   bool                `json:"stream"`
			Messages []model.ChatMessage `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		step++
		cur := step
		reqHistory = append(reqHistory, body.Messages)
		mu.Unlock()

		switch cur {
		case 1:
			writeJSON(w, http.StatusOK, map[string]any{
				"id": "r1", "model": "gpt-test", "created": 1700000040,
				"choices": []map[string]any{{
					"index": 0, "finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id": "call_write_1", "type": "function",
							"function": map[string]any{"name": "sandbox_write_file", "arguments": `{"path":"note.txt","content":"hello responses"}`},
						}},
					},
				}},
			})
		case 2:
			writeJSON(w, http.StatusOK, map[string]any{
				"id": "r2", "model": "gpt-test", "created": 1700000041,
				"choices": []map[string]any{{
					"index": 0, "finish_reason": "stop",
					"message": map[string]any{"role": "assistant", "content": "已写入 note.txt"},
				}},
			})
		case 3:
			w.Header().Set("Content-Type", "text/event-stream")
			writeSSEChunk(w, map[string]any{
				"id": "r3", "model": "gpt-test", "created": 1700000042,
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"tool_calls": []map[string]any{{
							"index": 0, "id": "call_read_1", "type": "function",
							"function": map[string]any{"name": "sandbox_read_file", "arguments": `{"path":"note.txt"}`},
						}},
					},
				}},
			})
			writeSSEChunk(w, map[string]any{
				"id": "r3", "model": "gpt-test", "created": 1700000042,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}},
			})
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		default:
			w.Header().Set("Content-Type", "text/event-stream")
			writeSSEChunk(w, map[string]any{
				"id": "r4", "model": "gpt-test", "created": 1700000043,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{"content": "读取成功：hello responses"}}},
			})
			writeSSEChunk(w, map[string]any{
				"id": "r4", "model": "gpt-test", "created": 1700000043,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}},
			})
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
		}
	}))
	defer upstream.Close()

	_, mux, _, sbx, _ := setupTestEnv(t, upstream.URL, "https://gateway.example.com")

	req1 := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{
		"model": "gpt-test",
		"instructions": "你是代码助手",
		"input": "写入 note.txt"
	}`))
	req1.Header.Set("Authorization", "Bearer ek_active_key")
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("Responses Turn 1 失败: code=%d body=%s", rec1.Code, rec1.Body.String())
	}
	var resp1 responseObject
	if err := json.Unmarshal(rec1.Body.Bytes(), &resp1); err != nil {
		t.Fatalf("解析 Turn 1 响应失败: %v", err)
	}
	if !strings.HasPrefix(resp1.ID, "resp_") || resp1.OutputText != "已写入 note.txt" || resp1.SandboxID != "sbx-1" {
		t.Fatalf("Responses Turn 1 返回字段不符合预期: %+v", resp1)
	}

	req2Body, _ := json.Marshal(map[string]any{
		"model":                "gpt-test",
		"previous_response_id": resp1.ID,
		"input":                "读取刚才写入的 note.txt",
		"stream":               true,
	})
	req2 := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(req2Body))
	req2.Header.Set("Authorization", "Bearer ek_active_key")
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusOK {
		t.Fatalf("Responses Turn 2 失败: code=%d body=%s", rec2.Code, rec2.Body.String())
	}
	sseText := rec2.Body.String()
	for _, ev := range []string{"event: response.created", "event: response.output_text.delta", "event: response.completed"} {
		if !strings.Contains(sseText, ev) {
			t.Fatalf("Responses 流式响应缺少事件 %q，实际=%s", ev, sseText)
		}
	}
	if !strings.Contains(sseText, "读取成功：hello responses") {
		t.Fatalf("Responses 流式响应缺少最终文本，实际=%s", sseText)
	}

	sbx.mu.Lock()
	if len(sbx.acquireCalls) != 2 || sbx.acquireCalls[1] != "sbx-1" {
		sbx.mu.Unlock()
		t.Fatalf("Responses Turn 2 应复用 sbx-1，实际=%v", sbx.acquireCalls)
	}
	sbx.mu.Unlock()

	mu.Lock()
	defer mu.Unlock()
	if len(reqHistory) < 3 || len(reqHistory[2]) < 4 {
		t.Fatalf("Responses Turn 2 发往上游应包含前序完整历史消息，实际条数=%d", len(reqHistory[2]))
	}
}

// TestArtifactsSecurityAndDynamicBaseURL 验证产物短效签名下载、过期/篡改拒绝、HTML/SVG 防 XSS 附件策略及基础 URL 动态推导。
func TestArtifactsSecurityAndDynamicBaseURL(t *testing.T) {
	srv, mux, _, sbx, vault := setupTestEnv(t, "https://upstream.example.com/v1", "")

	info, err := sbx.Acquire(context.Background(), 1, 3, "")
	if err != nil {
		t.Fatalf("创建沙箱失败: %v", err)
	}
	if err := sbx.WriteFile(context.Background(), info.ID, "charts/report.png", "fake-png-bytes"); err != nil {
		t.Fatalf("写入 png 失败: %v", err)
	}
	if err := sbx.WriteFile(context.Background(), info.ID, "web/evil.html", "<script>alert(1)</script>"); err != nil {
		t.Fatalf("写入 html 失败: %v", err)
	}
	if err := sbx.WriteFile(context.Background(), info.ID, "web/icon.svg", "<svg onload=alert(1)></svg>"); err != nil {
		t.Fatalf("写入 svg 失败: %v", err)
	}

	fakeReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8090/v1/chat/completions", nil)
	fakeReq.Header.Set("X-Forwarded-Proto", "https")
	fakeReq.Header.Set("X-Forwarded-Host", "gateway.example.com")
	baseURL := srv.resolvePublicBaseURL(fakeReq)
	if baseURL != "https://gateway.example.com" {
		t.Fatalf("动态推导 PublicBaseURL 失败，实际=%q", baseURL)
	}

	outJSON, _ := srv.executeBuiltinTool(context.Background(), info.ID, baseURL, nil, model.ToolCall{
		ID:   "call_exp",
		Type: "function",
		Function: model.ToolFunctionCall{
			Name:      ToolSandboxExportFile,
			Arguments: `{"path":"charts/report.png"}`,
		},
	})
	var expRes struct {
		URL         string `json:"url"`
		PreviewURL  string `json:"preview_url"`
		DownloadURL string `json:"download_url"`
	}
	if err := json.Unmarshal([]byte(outJSON), &expRes); err != nil {
		t.Fatalf("解析导出工具返回失败: %v, raw=%s", err, outJSON)
	}
	if !strings.HasPrefix(expRes.URL, "https://gateway.example.com/artifacts/") ||
		!strings.HasPrefix(expRes.PreviewURL, "https://gateway.example.com/preview/") ||
		!strings.HasSuffix(expRes.DownloadURL, "?download=1") {
		t.Fatalf("导出链接格式不符: %+v", expRes)
	}

	dlPath := strings.TrimPrefix(expRes.URL, "https://gateway.example.com")
	reqOK := httptest.NewRequest(http.MethodGet, dlPath, nil)
	recOK := httptest.NewRecorder()
	mux.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK || recOK.Body.String() != "fake-png-bytes" {
		t.Fatalf("PNG 下载失败: code=%d body=%q", recOK.Code, recOK.Body.String())
	}
	if recOK.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("缺少 X-Content-Type-Options: nosniff")
	}
	if !strings.HasPrefix(recOK.Header().Get("Content-Disposition"), "inline") {
		t.Fatalf("PNG 应允许 inline 预览，实际=%q", recOK.Header().Get("Content-Disposition"))
	}

	// 篡改文件名必须返回 403
	tamperedPath := strings.Replace(dlPath, "report.png", "other.png", 1)
	reqTamper := httptest.NewRequest(http.MethodGet, tamperedPath, nil)
	recTamper := httptest.NewRecorder()
	mux.ServeHTTP(recTamper, reqTamper)
	if recTamper.Code != http.StatusForbidden {
		t.Fatalf("篡改文件名应返回 403，实际=%d", recTamper.Code)
	}

	// 过期签名必须返回 403
	expiredToken := vault.SignArtifact(info.ID, "charts/report.png", time.Now().Add(-10*time.Second))
	reqExpired := httptest.NewRequest(http.MethodGet, "/artifacts/"+expiredToken+"/charts/report.png", nil)
	recExpired := httptest.NewRecorder()
	mux.ServeHTTP(recExpired, reqExpired)
	if recExpired.Code != http.StatusForbidden {
		t.Fatalf("过期签名应返回 403，实际=%d", recExpired.Code)
	}

	// HTML 与 SVG 必须强制 attachment + CSP sandbox 防存储型 XSS
	for _, rel := range []string{"web/evil.html", "web/icon.svg"} {
		tok := vault.SignArtifact(info.ID, rel, time.Now().Add(time.Minute))
		reqXSS := httptest.NewRequest(http.MethodGet, "/artifacts/"+tok+"/"+rel, nil)
		recXSS := httptest.NewRecorder()
		mux.ServeHTTP(recXSS, reqXSS)
		if recXSS.Code != http.StatusOK {
			t.Fatalf("下载 %s 失败: code=%d", rel, recXSS.Code)
		}
		if !strings.HasPrefix(recXSS.Header().Get("Content-Disposition"), "attachment") {
			t.Fatalf("%s 必须强制 Content-Disposition: attachment 防 XSS，实际=%q", rel, recXSS.Header().Get("Content-Disposition"))
		}
		if recXSS.Header().Get("Content-Security-Policy") != "sandbox" {
			t.Fatalf("%s 缺少 Content-Security-Policy: sandbox", rel)
		}
	}
}
