package harness

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

// TestArtifactPreviewIsolationAndDownload 验证 HTML/SVG 强沙箱在线预览（无 allow-same-origin）、
// Markdown 服务端安全渲染预览、纯文本/代码预览以及 ?download=1 强制附件下载。
func TestArtifactPreviewIsolationAndDownload(t *testing.T) {
	srv, mux, _, sbx, vault := setupTestEnv(t, "http://127.0.0.1:1", "https://gateway.example.com")

	info, err := sbx.Acquire(context.Background(), 1, 3, "")
	if err != nil {
		t.Fatalf("创建测试沙箱失败: %v", err)
	}
	_ = sbx.WriteFile(context.Background(), info.ID, "report.html", `<!doctype html><html><body><div id="chart"></div><script>console.log("ok")</script></body></html>`)
	_ = sbx.WriteFile(context.Background(), info.ID, "chart.svg", `<svg xmlns="http://www.w3.org/2000/svg"><circle r="10"/></svg>`)
	_ = sbx.WriteFile(context.Background(), info.ID, "notes.md", "# 周报标题\n\n| 指标 | 数值 |\n| --- | --- |\n| QPS | 1200 |\n\n- 第一项\n- [危险链接](javascript:alert(1))\n\n```go\nfmt.Println(\"hi\")\n```\n\n<script>alert('xss')</script>\n")
	_ = sbx.WriteFile(context.Background(), info.ID, "data.json", `{"ok":true}`)
	_ = sbx.WriteFile(context.Background(), info.ID, "chart.png", "PNG-BYTES")

	// 1. 验证 sandbox_export_file 同时返回 url / preview_url / download_url
	outJSON, _ := srv.executeBuiltinTool(context.Background(), info.ID, "https://gateway.example.com", nil, model.ToolCall{
		ID:   "call_exp_v2",
		Type: "function",
		Function: model.ToolFunctionCall{
			Name:      ToolSandboxExportFile,
			Arguments: `{"path":"report.html"}`,
		},
	})
	var expRes struct {
		URL         string `json:"url"`
		PreviewURL  string `json:"preview_url"`
		DownloadURL string `json:"download_url"`
	}
	if err := json.Unmarshal([]byte(outJSON), &expRes); err != nil {
		t.Fatalf("解析导出返回失败: %v", err)
	}
	if !strings.HasPrefix(expRes.PreviewURL, "https://gateway.example.com/preview/") ||
		!strings.HasPrefix(expRes.URL, "https://gateway.example.com/artifacts/") ||
		!strings.HasSuffix(expRes.DownloadURL, "?download=1") {
		t.Fatalf("导出链接字段不符合预期: %+v", expRes)
	}

	// 2. HTML 在线预览：必须 inline + sandbox allow-scripts 且严禁含 allow-same-origin
	previewHTMLPath := strings.TrimPrefix(expRes.PreviewURL, "https://gateway.example.com")
	recHTML := httptest.NewRecorder()
	mux.ServeHTTP(recHTML, httptest.NewRequest(http.MethodGet, previewHTMLPath, nil))
	if recHTML.Code != http.StatusOK {
		t.Fatalf("HTML 预览失败: code=%d body=%s", recHTML.Code, recHTML.Body.String())
	}
	if !strings.HasPrefix(recHTML.Header().Get("Content-Disposition"), "inline") {
		t.Fatalf("HTML 预览应为 inline，实际=%q", recHTML.Header().Get("Content-Disposition"))
	}
	cspHTML := recHTML.Header().Get("Content-Security-Policy")
	if !strings.Contains(cspHTML, "sandbox allow-scripts") || strings.Contains(cspHTML, "allow-same-origin") {
		t.Fatalf("HTML 预览 CSP 隔离策略不合格: %q", cspHTML)
	}
	if recHTML.Header().Get("X-Content-Type-Options") != "nosniff" || recHTML.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("HTML 预览缺少基础安全响应头: nosniff=%q referrer=%q", recHTML.Header().Get("X-Content-Type-Options"), recHTML.Header().Get("Referrer-Policy"))
	}

	// 3. SVG 交互图表在线预览：inline + 强沙箱且不含 allow-same-origin
	svgTok := vault.SignArtifact(info.ID, "chart.svg", time.Now().Add(time.Minute))
	recSVG := httptest.NewRecorder()
	mux.ServeHTTP(recSVG, httptest.NewRequest(http.MethodGet, "/preview/"+svgTok+"/chart.svg", nil))
	if recSVG.Code != http.StatusOK || !strings.Contains(recSVG.Header().Get("Content-Type"), "image/svg+xml") {
		t.Fatalf("SVG 预览异常: code=%d ct=%q", recSVG.Code, recSVG.Header().Get("Content-Type"))
	}
	if csp := recSVG.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "sandbox allow-scripts") || strings.Contains(csp, "allow-same-origin") {
		t.Fatalf("SVG 预览 CSP 不合格: %q", csp)
	}

	// 4. Markdown 服务端安全渲染 HTML 预览（不含脚本、转义 XSS、含下载链接与表格）
	mdTok := vault.SignArtifact(info.ID, "notes.md", time.Now().Add(time.Minute))
	recMD := httptest.NewRecorder()
	mux.ServeHTTP(recMD, httptest.NewRequest(http.MethodGet, "/preview/"+mdTok+"/notes.md", nil))
	if recMD.Code != http.StatusOK || !strings.Contains(recMD.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("Markdown 预览异常: code=%d ct=%q", recMD.Code, recMD.Header().Get("Content-Type"))
	}
	mdCSP := recMD.Header().Get("Content-Security-Policy")
	if !strings.HasPrefix(mdCSP, "sandbox;") || strings.Contains(mdCSP, "allow-same-origin") || strings.Contains(mdCSP, "allow-scripts") {
		t.Fatalf("Markdown 预览 CSP 不合格: %q", mdCSP)
	}
	mdBody := recMD.Body.String()
	if !strings.Contains(mdBody, "<h1>周报标题</h1>") || !strings.Contains(mdBody, "<table>") || !strings.Contains(mdBody, "/artifacts/"+mdTok+"/notes.md?download=1") {
		t.Fatalf("Markdown 渲染输出缺少关键结构: %s", mdBody)
	}
	if strings.Contains(mdBody, "<script>alert") || strings.Contains(mdBody, "javascript:alert") {
		t.Fatalf("Markdown 渲染未拦截 XSS 脚本或危险协议: %s", mdBody)
	}

	// 5. ?raw=1 与 JSON 代码文件返回 text/plain; charset=utf-8
	recMDRaw := httptest.NewRecorder()
	mux.ServeHTTP(recMDRaw, httptest.NewRequest(http.MethodGet, "/preview/"+mdTok+"/notes.md?raw=1", nil))
	if recMDRaw.Code != http.StatusOK || !strings.HasPrefix(recMDRaw.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("Markdown raw 预览应返回 text/plain，实际 code=%d ct=%q", recMDRaw.Code, recMDRaw.Header().Get("Content-Type"))
	}
	jsonTok := vault.SignArtifact(info.ID, "data.json", time.Now().Add(time.Minute))
	recJSON := httptest.NewRecorder()
	mux.ServeHTTP(recJSON, httptest.NewRequest(http.MethodGet, "/preview/"+jsonTok+"/data.json", nil))
	if recJSON.Code != http.StatusOK || !strings.HasPrefix(recJSON.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("JSON 预览应返回 text/plain，实际 code=%d ct=%q", recJSON.Code, recJSON.Header().Get("Content-Type"))
	}

	// 6. /artifacts/... 带 ?download=1 无论何种文件类型均强制 attachment 下载
	pngTok := vault.SignArtifact(info.ID, "chart.png", time.Now().Add(time.Minute))
	recPNGDl := httptest.NewRecorder()
	mux.ServeHTTP(recPNGDl, httptest.NewRequest(http.MethodGet, "/artifacts/"+pngTok+"/chart.png?download=1", nil))
	if recPNGDl.Code != http.StatusOK || !strings.HasPrefix(recPNGDl.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("带 ?download=1 的 PNG 必须强制 attachment，实际 code=%d cd=%q", recPNGDl.Code, recPNGDl.Header().Get("Content-Disposition"))
	}
	dlHTMLPath := strings.TrimPrefix(expRes.DownloadURL, "https://gateway.example.com")
	recHTMLDl := httptest.NewRecorder()
	mux.ServeHTTP(recHTMLDl, httptest.NewRequest(http.MethodGet, dlHTMLPath, nil))
	if recHTMLDl.Code != http.StatusOK || !strings.HasPrefix(recHTMLDl.Header().Get("Content-Disposition"), "attachment") {
		t.Fatalf("带 ?download=1 的 HTML 必须强制 attachment，实际 code=%d cd=%q", recHTMLDl.Code, recHTMLDl.Header().Get("Content-Disposition"))
	}
}

// TestUsageMeteringKeyLimitsAndSharedChannelQuota 验证上游 Token 计量、单 Key 每日限额熔断与公共共享渠道配额熔断。
func TestUsageMeteringKeyLimitsAndSharedChannelQuota(t *testing.T) {
	var mu sync.Mutex
	callIdx := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Stream bool `json:"stream"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)

		mu.Lock()
		callIdx++
		idx := callIdx
		mu.Unlock()

		if body.Stream {
			// 流式场景故意不返回 usage，验证网关保底估算记账
			w.Header().Set("Content-Type", "text/event-stream")
			writeSSEChunk(w, map[string]any{
				"id": "chatcmpl-s1", "model": "gpt-test", "created": time.Now().Unix(),
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{"role": "assistant", "content": "hello stream world"}, "finish_reason": nil}},
			})
			writeSSEChunk(w, map[string]any{
				"id": "chatcmpl-s1", "model": "gpt-test", "created": time.Now().Unix(),
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}},
			})
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}

		w.Header().Set("Content-Type", "application/json")
		if idx == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "cmpl-1", "model": "gpt-test", "created": time.Now().Unix(),
				"choices": []map[string]any{{
					"index": 0,
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id": "call_u1", "type": "function",
							"function": map[string]any{"name": "sandbox_bash", "arguments": `{"command":"echo ok"}`},
						}},
					},
					"finish_reason": "tool_calls",
				}},
				"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 30},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "cmpl-2", "model": "gpt-test", "created": time.Now().Unix(),
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": "完成"},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{"prompt_tokens": 200, "completion_tokens": 50},
		})
	}))
	defer upstream.Close()

	_, mux, repo, _, vault := setupTestEnv(t, upstream.URL, "https://gateway.example.com")
	today := time.Now().UTC().Format("2006-01-02")

	// 1. 多步工具调用（2 步上游请求）应累计 120+30+200+50 = 400 tokens，且记为 1 次请求
	req1 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewBufferString(`{"model":"gpt-test","stream":false,"messages":[{"role":"user","content":"run"}]}`))
	req1.Header.Set("Authorization", "Bearer ek_active_key")
	rr1 := httptest.NewRecorder()
	mux.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("首轮请求失败: code=%d body=%s", rr1.Code, rr1.Body.String())
	}

	keyID := int64(1*100 + 10)
	usedTok, usedReqs, err := repo.GetKeyDailyUsage(context.Background(), today, keyID)
	if err != nil || usedTok != 400 || usedReqs != 1 {
		t.Fatalf("多步工具用量记账不符: tokens=%d reqs=%d err=%v", usedTok, usedReqs, err)
	}

	// 2. 流式无 usage 响应保底估算记账
	reqStream := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewBufferString(`{"model":"gpt-test","stream":true,"messages":[{"role":"user","content":"hi"}]}`))
	reqStream.Header.Set("Authorization", "Bearer ek_active_key")
	rrStream := httptest.NewRecorder()
	mux.ServeHTTP(rrStream, reqStream)
	if rrStream.Code != http.StatusOK {
		t.Fatalf("流式请求失败: code=%d", rrStream.Code)
	}
	usedTok2, usedReqs2, _ := repo.GetKeyDailyUsage(context.Background(), today, keyID)
	if usedTok2 <= usedTok || usedReqs2 != 2 {
		t.Fatalf("流式保底估算记账未生效: before=%d after=%d reqs=%d", usedTok, usedTok2, usedReqs2)
	}

	// 3. 单 Key 每日 Token 熔断 -> 429 daily_token_limit_exceeded
	_ = repo.UpdateGatewayKeyLimits(context.Background(), 1, keyID, usedTok2, 0)
	reqTokLimit := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewBufferString(`{"model":"gpt-test","messages":[{"role":"user","content":"blocked"}]}`))
	reqTokLimit.Header.Set("Authorization", "Bearer ek_active_key")
	rrTokLimit := httptest.NewRecorder()
	mux.ServeHTTP(rrTokLimit, reqTokLimit)
	if rrTokLimit.Code != http.StatusTooManyRequests || !strings.Contains(rrTokLimit.Body.String(), "daily_token_limit_exceeded") {
		t.Fatalf("应触发单 Key Token 熔断 429，实际 code=%d body=%s", rrTokLimit.Code, rrTokLimit.Body.String())
	}

	// 4. 单 Key 每日调用次数熔断 -> 429 daily_request_limit_exceeded
	_ = repo.UpdateGatewayKeyLimits(context.Background(), 1, keyID, 999999, 2)
	reqCntLimit := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewBufferString(`{"model":"gpt-test","messages":[{"role":"user","content":"blocked"}]}`))
	reqCntLimit.Header.Set("Authorization", "Bearer ek_active_key")
	rrCntLimit := httptest.NewRecorder()
	mux.ServeHTTP(rrCntLimit, reqCntLimit)
	if rrCntLimit.Code != http.StatusTooManyRequests || !strings.Contains(rrCntLimit.Body.String(), "daily_request_limit_exceeded") {
		t.Fatalf("应触发单 Key 次数熔断 429，实际 code=%d body=%s", rrCntLimit.Code, rrCntLimit.Body.String())
	}

	// 5. 公共共享渠道每日免费额度熔断 -> 429 shared_channel_quota_exceeded
	encKey, _ := vault.EncryptString("sk-shared-upstream")
	repo.mu.Lock()
	repo.users[99] = model.User{ID: 99, Username: "admin", Role: model.RoleAdmin, Status: model.StatusActive, MaxConcurrentSandboxes: 5}
	repo.users[4] = model.User{ID: 4, Username: "bob", Role: model.RoleUser, Status: model.StatusActive, MaxConcurrentSandboxes: 3}
	repo.channels[990] = model.UpstreamChannel{
		ID:                    990,
		UserID:                99,
		Name:                  "公共免费池",
		Protocol:              "openai",
		BaseURL:               upstream.URL,
		EncryptedAPIKey:       encKey,
		DefaultModel:          "gpt-test",
		IsShared:              true,
		SharedDailyTokenLimit: 200,
	}
	sharedKeyHash := crypto.HashToken("ek_bob_shared")
	repo.keysByHash[sharedKeyHash] = model.GatewayKey{
		ID:        4990,
		UserID:    4,
		ChannelID: 990,
		KeyHash:   sharedKeyHash,
	}
	repo.mu.Unlock()

	// 第一次调用消耗 250 tokens (>= 200)
	reqShared1 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewBufferString(`{"model":"gpt-test","messages":[{"role":"user","content":"use shared"}]}`))
	reqShared1.Header.Set("Authorization", "Bearer ek_bob_shared")
	rrShared1 := httptest.NewRecorder()
	mux.ServeHTTP(rrShared1, reqShared1)
	if rrShared1.Code != http.StatusOK {
		t.Fatalf("首次使用公共共享渠道应成功，实际 code=%d body=%s", rrShared1.Code, rrShared1.Body.String())
	}

	// 第二次调用应被公共渠道每日配额熔断拦截
	reqShared2 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewBufferString(`{"model":"gpt-test","messages":[{"role":"user","content":"exceed shared"}]}`))
	reqShared2.Header.Set("Authorization", "Bearer ek_bob_shared")
	rrShared2 := httptest.NewRecorder()
	mux.ServeHTTP(rrShared2, reqShared2)
	if rrShared2.Code != http.StatusTooManyRequests || !strings.Contains(rrShared2.Body.String(), "shared_channel_quota_exceeded") {
		t.Fatalf("公共共享渠道超额应返回 429 shared_channel_quota_exceeded，实际 code=%d body=%s", rrShared2.Code, rrShared2.Body.String())
	}
}

// TestAnthropicMessagesEndpointAndMultiTurnSandbox 验证 POST /v1/messages 非流式与流式沙箱多步闭环、
// 第二轮无状态续接复用同一沙箱，以及客户端外部工具透传。
func TestAnthropicMessagesEndpointAndMultiTurnSandbox(t *testing.T) {
	var mu sync.Mutex
	turnStep := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Stream   bool                `json:"stream"`
			Messages []model.ChatMessage `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)

		mu.Lock()
		turnStep++
		step := turnStep
		mu.Unlock()

		// 流式请求测试分支
		if body.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			hasToolMsg := false
			for _, m := range body.Messages {
				if m.Role == "tool" {
					hasToolMsg = true
				}
			}
			if !hasToolMsg {
				idx := 0
				writeSSEChunk(w, map[string]any{
					"id": "cmpl-as-1", "model": "claude-3-7", "created": time.Now().Unix(),
					"choices": []map[string]any{{
						"index": 0,
						"delta": map[string]any{
							"role":              "assistant",
							"reasoning_content": "先检查文件",
							"tool_calls": []map[string]any{{
								"index": &idx, "id": "call_sbash", "type": "function",
								"function": map[string]any{"name": "sandbox_bash", "arguments": `{"command":"echo stream_ok"}`},
							}},
						},
						"finish_reason": "tool_calls",
					}},
				})
				_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
				return
			}
			writeSSEChunk(w, map[string]any{
				"id": "cmpl-as-2", "model": "claude-3-7", "created": time.Now().Unix(),
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{"role": "assistant", "content": "流式沙箱完成"}, "finish_reason": "stop"}},
				"usage":   map[string]any{"prompt_tokens": 80, "completion_tokens": 20},
			})
			_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}

		// 非流式分支：前两步为第 1 轮（调用 sandbox_write_file -> 完成），第 3-4 步为第 2 轮（读文件验证同沙箱 -> 完成）
		w.Header().Set("Content-Type", "application/json")
		switch step {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "cmpl-a1", "model": "claude-3-7", "created": time.Now().Unix(),
				"choices": []map[string]any{{
					"index": 0,
					"message": map[string]any{
						"role":              "assistant",
						"reasoning_content": "写入标记文件",
						"tool_calls": []map[string]any{{
							"id": "call_w1", "type": "function",
							"function": map[string]any{"name": "sandbox_write_file", "arguments": `{"path":"state.txt","content":"hello-turn1"}`},
						}},
					},
					"finish_reason": "tool_calls",
				}},
				"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 25},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "cmpl-a2", "model": "claude-3-7", "created": time.Now().Unix(),
				"choices": []map[string]any{{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": "已写入 state.txt"},
					"finish_reason": "stop",
				}},
				"usage": map[string]any{"prompt_tokens": 140, "completion_tokens": 15},
			})
		case 3:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "cmpl-a3", "model": "claude-3-7", "created": time.Now().Unix(),
				"choices": []map[string]any{{
					"index": 0,
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id": "call_r1", "type": "function",
							"function": map[string]any{"name": "sandbox_read_file", "arguments": `{"path":"state.txt"}`},
						}},
					},
					"finish_reason": "tool_calls",
				}},
				"usage": map[string]any{"prompt_tokens": 180, "completion_tokens": 20},
			})
		default:
			// 将刚刚读取到的工具输出回显，证明命中了同一个沙箱文件
			lastToolOut := ""
			for i := len(body.Messages) - 1; i >= 0; i-- {
				if body.Messages[i].Role == "tool" {
					lastToolOut = extractCanonicalText(body.Messages[i].Content)
					break
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "cmpl-a4", "model": "claude-3-7", "created": time.Now().Unix(),
				"choices": []map[string]any{{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": "读取到:" + lastToolOut},
					"finish_reason": "stop",
				}},
				"usage": map[string]any{"prompt_tokens": 210, "completion_tokens": 30},
			})
		}
	}))
	defer upstream.Close()

	_, mux, _, _, _ := setupTestEnv(t, upstream.URL, "https://gateway.example.com")

	// 1. 第一轮非流式调用（使用 x-api-key）
	req1 := httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewBufferString(`{
		"model": "claude-3-7",
		"max_tokens": 1024,
		"system": "你是严谨助手",
		"messages": [{"role":"user","content":"写入 state.txt"}]
	}`))
	req1.Header.Set("x-api-key", "ek_active_key")
	req1.Header.Set("anthropic-version", "2023-06-01")
	rr1 := httptest.NewRecorder()
	mux.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("Anthropic 第 1 轮失败: code=%d body=%s", rr1.Code, rr1.Body.String())
	}
	sbxID1 := rr1.Header().Get("X-Sandbox-ID")
	if sbxID1 == "" {
		t.Fatalf("第 1 轮应返回 X-Sandbox-ID")
	}

	var resp1 struct {
		ID         string `json:"id"`
		Type       string `json:"type"`
		StopReason string `json:"stop_reason"`
		Content    []struct {
			Type     string `json:"type"`
			Text     string `json:"text"`
			Thinking string `json:"thinking"`
		} `json:"content"`
		Usage struct {
			InputTokens  int64 `json:"input_tokens"`
			OutputTokens int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(rr1.Body.Bytes(), &resp1); err != nil {
		t.Fatalf("解析 Anthropic 响应失败: %v", err)
	}
	if resp1.Type != "message" || resp1.StopReason != "end_turn" || resp1.Usage.InputTokens != 240 || resp1.Usage.OutputTokens != 40 {
		t.Fatalf("Anthropic 第 1 轮响应结构不符: %+v", resp1)
	}

	// 2. 第二轮无状态续接（不带 X-Sandbox-ID），应命中 AnchorHash 复用同一个沙箱并读出 hello-turn1
	req2 := httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewBufferString(`{
		"model": "claude-3-7",
		"max_tokens": 1024,
		"messages": [
			{"role":"user","content":"写入 state.txt"},
			{"role":"assistant","content":[{"type":"thinking","thinking":"忽略我"},{"type":"text","text":"已写入 state.txt"}]},
			{"role":"user","content":"读回 state.txt"}
		]
	}`))
	req2.Header.Set("x-api-key", "ek_active_key")
	rr2 := httptest.NewRecorder()
	mux.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusOK {
		t.Fatalf("Anthropic 第 2 轮失败: code=%d body=%s", rr2.Code, rr2.Body.String())
	}
	if rr2.Header().Get("X-Sandbox-ID") != sbxID1 {
		t.Fatalf("第 2 轮未复用同一沙箱: want=%s got=%s", sbxID1, rr2.Header().Get("X-Sandbox-ID"))
	}
	if !strings.Contains(rr2.Body.String(), "hello-turn1") {
		t.Fatalf("第 2 轮未从复用沙箱读出 state.txt 内容: %s", rr2.Body.String())
	}

	// 3. 流式 /v1/messages：验证完整 Anthropic SSE 事件序列
	reqStream := httptest.NewRequest(http.MethodPost, "/v1/messages", bytes.NewBufferString(`{
		"model": "claude-3-7",
		"max_tokens": 1024,
		"stream": true,
		"messages": [{"role":"user","content":"跑一下 bash"}]
	}`))
	reqStream.Header.Set("x-api-key", "ek_active_key")
	rrStream := httptest.NewRecorder()
	mux.ServeHTTP(rrStream, reqStream)
	if rrStream.Code != http.StatusOK {
		t.Fatalf("Anthropic 流式失败: code=%d body=%s", rrStream.Code, rrStream.Body.String())
	}
	sse := rrStream.Body.String()
	for _, mustContain := range []string{
		"event: message_start",
		"event: content_block_start",
		`"type":"thinking_delta"`,
		`"type":"text_delta"`,
		"流式沙箱完成",
		"event: content_block_stop",
		"event: message_delta",
		"event: message_stop",
	} {
		if !strings.Contains(sse, mustContain) {
			t.Fatalf("Anthropic SSE 缺少 %q:\n%s", mustContain, sse)
		}
	}
}

// TestAnthropicNativeUpstreamChannel 验证 channel.Protocol == "anthropic" 时，OpenAI 客户端请求自动互转为原生 Anthropic 协议（含非流式与流式多步工具调用）。
func TestAnthropicNativeUpstreamChannel(t *testing.T) {
	var mu sync.Mutex
	var capturedHeaders http.Header
	var sawMergedToolResult bool
	var sawSystemPrompt bool
	var sawInputSchema bool
	step := 0

	anthropicUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			http.Error(w, "unexpected path: "+r.URL.Path, http.StatusNotFound)
			return
		}
		var req struct {
			Stream   bool   `json:"stream"`
			System   string `json:"system"`
			Messages []struct {
				Role    string           `json:"role"`
				Content []map[string]any `json:"content"`
			} `json:"messages"`
			Tools []struct {
				Name        string          `json:"name"`
				InputSchema json.RawMessage `json:"input_schema"`
			} `json:"tools"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		mu.Lock()
		capturedHeaders = r.Header.Clone()
		if strings.Contains(req.System, "[沙箱运行环境]") {
			sawSystemPrompt = true
		}
		for _, tl := range req.Tools {
			if tl.Name == ToolSandboxBash && len(tl.InputSchema) > 0 {
				sawInputSchema = true
			}
		}
		for _, m := range req.Messages {
			if m.Role == "user" {
				toolResCount := 0
				for _, blk := range m.Content {
					if blk["type"] == "tool_result" {
						toolResCount++
					}
				}
				if toolResCount >= 2 {
					sawMergedToolResult = true
				}
			}
		}
		step++
		cur := step
		mu.Unlock()

		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			writeAnthropicSSE := func(ev string, payload any) {
				b, _ := json.Marshal(payload)
				_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev, b)
			}
			writeAnthropicSSE("message_start", map[string]any{
				"type":    "message_start",
				"message": map[string]any{"id": "msg_up_s1", "model": "claude-sonnet-4", "usage": map[string]any{"input_tokens": 55, "output_tokens": 0}},
			})
			writeAnthropicSSE("content_block_start", map[string]any{
				"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "thinking", "thinking": ""},
			})
			writeAnthropicSSE("content_block_delta", map[string]any{
				"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "thinking_delta", "thinking": "思考一下"},
			})
			writeAnthropicSSE("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
			writeAnthropicSSE("content_block_start", map[string]any{
				"type": "content_block_start", "index": 1, "content_block": map[string]any{"type": "text", "text": ""},
			})
			writeAnthropicSSE("content_block_delta", map[string]any{
				"type": "content_block_delta", "index": 1, "delta": map[string]any{"type": "text_delta", "text": "来自原生 Anthropic 流"},
			})
			writeAnthropicSSE("content_block_stop", map[string]any{"type": "content_block_stop", "index": 1})
			writeAnthropicSSE("message_delta", map[string]any{
				"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn"}, "usage": map[string]any{"output_tokens": 18},
			})
			writeAnthropicSSE("message_stop", map[string]any{"type": "message_stop"})
			return
		}

		w.Header().Set("Content-Type", "application/json")
		if cur == 1 {
			// 一次返回两个 tool_use，验证网关执行后将两个 tool_result 合并在同一条 user 消息中发回
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "msg_up_1", "type": "message", "role": "assistant", "model": "claude-sonnet-4",
				"stop_reason": "tool_use",
				"content": []map[string]any{
					{"type": "tool_use", "id": "toolu_1", "name": "sandbox_bash", "input": map[string]any{"command": "echo A"}},
					{"type": "tool_use", "id": "toolu_2", "name": "sandbox_bash", "input": map[string]any{"command": "echo B"}},
				},
				"usage": map[string]any{"input_tokens": 90, "output_tokens": 35},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "msg_up_2", "type": "message", "role": "assistant", "model": "claude-sonnet-4",
			"stop_reason": "end_turn",
			"content": []map[string]any{
				{"type": "text", "text": "原生 Anthropic 双工具合并完成"},
			},
			"usage": map[string]any{"input_tokens": 150, "output_tokens": 25},
		})
	}))
	defer anthropicUpstream.Close()

	_, mux, repo, _, _ := setupTestEnv(t, anthropicUpstream.URL, "https://gateway.example.com")
	repo.mu.Lock()
	ch := repo.channels[10]
	ch.Protocol = "anthropic"
	repo.channels[10] = ch
	repo.mu.Unlock()

	// 1. OpenAI 客户端非流式调用 Anthropic 上游
	req1 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewBufferString(`{
		"model": "claude-sonnet-4",
		"stream": false,
		"messages": [{"role":"user","content":"执行两个命令"}]
	}`))
	req1.Header.Set("Authorization", "Bearer ek_active_key")
	rr1 := httptest.NewRecorder()
	mux.ServeHTTP(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("OpenAI->Anthropic 非流式失败: code=%d body=%s", rr1.Code, rr1.Body.String())
	}
	if !strings.Contains(rr1.Body.String(), "原生 Anthropic 双工具合并完成") {
		t.Fatalf("响应内容不符: %s", rr1.Body.String())
	}
	if capturedHeaders.Get("x-api-key") != "sk-stored-upstream-key" || capturedHeaders.Get("anthropic-version") != "2023-06-01" {
		t.Fatalf("发往 Anthropic 上游的请求头缺失: %+v", capturedHeaders)
	}
	if !sawSystemPrompt || !sawInputSchema || !sawMergedToolResult {
		t.Fatalf("Anthropic 上游协议转换校验未通过: sys=%v schema=%v mergedToolResult=%v", sawSystemPrompt, sawInputSchema, sawMergedToolResult)
	}

	// 2. OpenAI 客户端流式调用 Anthropic 上游
	req2 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewBufferString(`{
		"model": "claude-sonnet-4",
		"stream": true,
		"messages": [{"role":"user","content":"流式打招呼"}]
	}`))
	req2.Header.Set("Authorization", "Bearer ek_active_key")
	rr2 := httptest.NewRecorder()
	mux.ServeHTTP(rr2, req2)
	if rr2.Code != http.StatusOK {
		t.Fatalf("OpenAI->Anthropic 流式失败: code=%d body=%s", rr2.Code, rr2.Body.String())
	}
	content, reasoning, _, sawDone := parseClientChatSSE(t, rr2.Body.String())
	if !sawDone || content != "来自原生 Anthropic 流" || reasoning != "思考一下" {
		t.Fatalf("OpenAI->Anthropic 流式还原不符: content=%q reasoning=%q done=%v", content, reasoning, sawDone)
	}
}

// TestAutomationNotifyPolicyAndCallbackHook 验证定时任务 notify_policy 校验、共享渠道绑定、以及执行终态触发 SetAutomationNotifier 回调。
func TestAutomationNotifyPolicyAndCallbackHook(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		writeSSEChunk(w, map[string]any{
			"id": "cmpl-auto-1", "model": "gpt-test", "created": time.Now().Unix(),
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{"role": "assistant", "content": "今日巡检全部正常"}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 60, "completion_tokens": 20},
		})
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer upstream.Close()

	srv, mux, repo, _, vault := setupTestEnv(t, upstream.URL, "https://gateway.example.com")

	type notifyPayload struct {
		auto model.AgentAutomation
		inv  model.AutomationInvocation
	}
	notifyCh := make(chan notifyPayload, 4)
	srv.SetAutomationNotifier(func(_ context.Context, auto model.AgentAutomation, inv model.AutomationInvocation) {
		notifyCh <- notifyPayload{auto: auto, inv: inv}
	})

	// 1. 非法 notify_policy 必须被拒绝
	badReq := httptest.NewRequest(http.MethodPost, "/v1/agents/automations", bytes.NewBufferString(`{
		"name": "非法策略任务",
		"type": "periodic",
		"expression": "0 9 * * *",
		"prompt": "汇报状态",
		"notify_policy": "sometimes"
	}`))
	badReq.Header.Set("Authorization", "Bearer ek_active_key")
	badRR := httptest.NewRecorder()
	mux.ServeHTTP(badRR, badReq)
	if badRR.Code != http.StatusBadRequest {
		t.Fatalf("非法 notify_policy 应返回 400，实际 %d: %s", badRR.Code, badRR.Body.String())
	}

	// 2. 创建合法定时任务（指定 notify_policy: on_failure）并手动触发
	createReq := httptest.NewRequest(http.MethodPost, "/v1/agents/automations", bytes.NewBufferString(`{
		"name": "早报巡检",
		"type": "periodic",
		"expression": "0 9 * * *",
		"timezone": "Asia/Shanghai",
		"prompt": "巡检服务状态",
		"notify_policy": "on_failure"
	}`))
	createReq.Header.Set("Authorization", "Bearer ek_active_key")
	createRR := httptest.NewRecorder()
	mux.ServeHTTP(createRR, createReq)
	if createRR.Code != http.StatusCreated {
		t.Fatalf("创建定时任务失败: code=%d body=%s", createRR.Code, createRR.Body.String())
	}
	var created model.AgentAutomation
	if err := json.Unmarshal(createRR.Body.Bytes(), &created); err != nil {
		t.Fatalf("解析定时任务失败: %v", err)
	}
	if created.NotifyPolicy != "on_failure" {
		t.Fatalf("NotifyPolicy 未持久化: got=%q", created.NotifyPolicy)
	}

	if _, err := srv.TriggerAutomation(context.Background(), 1, created.ID, "manual"); err != nil {
		t.Fatalf("手动触发定时任务失败: %v", err)
	}

	select {
	case got := <-notifyCh:
		if got.auto.ID != created.ID || got.auto.NotifyPolicy != "on_failure" {
			t.Fatalf("回调收到的 Automation 不符: %+v", got.auto)
		}
		if got.inv.Status != "completed" || !strings.Contains(got.inv.OutputPreview, "今日巡检全部正常") {
			t.Fatalf("回调收到的 Invocation 不符: %+v", got.inv)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("等待定时任务完成通知回调超时")
	}

	// 3. 绑定公共共享渠道且今日额度耗尽时，定时任务应记为 failed 并通过回调传递错误信息
	encKey, _ := vault.EncryptString("sk-shared-auto")
	repo.mu.Lock()
	repo.users[99] = model.User{ID: 99, Username: "admin", Role: model.RoleAdmin, Status: model.StatusActive, MaxConcurrentSandboxes: 5}
	repo.channels[995] = model.UpstreamChannel{
		ID:                    995,
		UserID:                99,
		Name:                  "公共渠道",
		Protocol:              "openai",
		BaseURL:               upstream.URL,
		EncryptedAPIKey:       encKey,
		DefaultModel:          "gpt-test",
		IsShared:              true,
		SharedDailyTokenLimit: 50,
	}
	repo.mu.Unlock()
	_ = repo.RecordTokenUsage(context.Background(), time.Now().UTC().Format("2006-01-02"), 1, 0, 995, 50, 10, 1)

	sharedCreate := httptest.NewRequest(http.MethodPost, "/v1/agents/automations", bytes.NewBufferString(`{
		"name": "共享渠道巡检",
		"channel_id": 995,
		"type": "periodic",
		"expression": "0 10 * * *",
		"prompt": "巡检",
		"notify_policy": "always"
	}`))
	sharedCreate.Header.Set("Authorization", "Bearer ek_active_key")
	sharedRR := httptest.NewRecorder()
	mux.ServeHTTP(sharedRR, sharedCreate)
	if sharedRR.Code != http.StatusCreated {
		t.Fatalf("使用公共共享渠道创建定时任务应成功，实际 code=%d body=%s", sharedRR.Code, sharedRR.Body.String())
	}
	var sharedAuto model.AgentAutomation
	_ = json.Unmarshal(sharedRR.Body.Bytes(), &sharedAuto)

	if _, err := srv.TriggerAutomation(context.Background(), 1, sharedAuto.ID, "manual"); err != nil {
		t.Fatalf("触发共享渠道定时任务失败: %v", err)
	}

	select {
	case got := <-notifyCh:
		if got.inv.Status != "failed" || !strings.Contains(got.inv.ErrorText, "公共共享渠道免费 Token 额度已用完") {
			t.Fatalf("公共渠道超额定时任务应失败并提示配额已满: %+v", got.inv)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("等待共享渠道超额定时任务回调超时")
	}
}
