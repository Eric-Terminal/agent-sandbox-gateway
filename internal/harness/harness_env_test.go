package harness

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/envutil"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

func seedEncryptedSandboxEnv(t *testing.T, repo *mockRepo, vault *crypto.Vault, userID int64, key, plainVal string) {
	t.Helper()
	enc, err := vault.EncryptString(plainVal)
	if err != nil {
		t.Fatalf("加密环境变量 %s 失败: %v", key, err)
	}
	_, err = repo.UpsertUserSandboxEnv(context.Background(), &model.SandboxEnvVar{
		UserID:         userID,
		Key:            key,
		EncryptedValue: enc,
		MaskedValue:    envutil.MaskValue(plainVal),
	})
	if err != nil {
		t.Fatalf("写入预设环境变量 %s 失败: %v", key, err)
	}
}

// TestSandboxEnvMergePromptRedactionAndUpstreamSanitize 验证 Web 预设加密变量与请求体 sandbox_env 合并、
// 上游请求彻底剥离 sandbox_env、System Prompt 仅暴露变量名绝不泄露明文值，以及沙箱执行准确收到合并后的 Env。
func TestSandboxEnvMergePromptRedactionAndUpstreamSanitize(t *testing.T) {
	var mu sync.Mutex
	var capturedRawPayloads []map[string]json.RawMessage
	var capturedMessages [][]model.ChatMessage
	step := 0

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBytes, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var rawMap map[string]json.RawMessage
		_ = json.Unmarshal(rawBytes, &rawMap)
		var parsed struct {
			Messages []model.ChatMessage `json:"messages"`
		}
		_ = json.Unmarshal(rawBytes, &parsed)

		mu.Lock()
		step++
		cur := step
		capturedRawPayloads = append(capturedRawPayloads, rawMap)
		capturedMessages = append(capturedMessages, parsed.Messages)
		mu.Unlock()

		if cur == 1 {
			writeJSON(w, http.StatusOK, map[string]any{
				"id": "up-env-1", "model": "gpt-test", "created": 1700001001,
				"choices": []map[string]any{{
					"index": 0, "finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id": "call_env_bash_1", "type": "function",
							"function": map[string]any{"name": "sandbox_bash", "arguments": `{"command":"env"}`},
						}},
					},
				}},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id": "up-env-2", "model": "gpt-test", "created": 1700001002,
			"choices": []map[string]any{{
				"index": 0, "finish_reason": "stop",
				"message": map[string]any{"role": "assistant", "content": "环境变量注入验证完成"},
			}},
		})
	}))
	defer upstream.Close()

	_, mux, repo, sbx, vault := setupTestEnv(t, upstream.URL, "https://gateway.example.com")
	seedEncryptedSandboxEnv(t, repo, vault, 1, "WEB_TOKEN", "secret_web_123")
	seedEncryptedSandboxEnv(t, repo, vault, 1, "SHARED_VAR", "from_web")

	reqBody := `{
		"model": "gpt-test",
		"stream": false,
		"temperature": 0.2,
		"sandbox_env": {
			"SHARED_VAR": "from_req",
			"REQ_ONLY": "val_req"
		},
		"messages": [{"role": "user", "content": "检查当前沙箱环境变量"}]
	}`
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(reqBody))
	req.Header.Set("Authorization", "Bearer ek_active_key")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("请求失败: code=%d body=%s", rec.Code, rec.Body.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(capturedRawPayloads) != 2 {
		t.Fatalf("预期上游收到 2 次请求，实际=%d", len(capturedRawPayloads))
	}

	// 1. 验证发给上游的请求体中绝对不含 sandbox_env 与 environment，同时保留合法透传参数 temperature
	for idx, rawPayload := range capturedRawPayloads {
		if _, leaked := rawPayload["sandbox_env"]; leaked {
			t.Fatalf("第 %d 次上游请求体泄露了网关私有字段 sandbox_env", idx+1)
		}
		if _, leaked := rawPayload["environment"]; leaked {
			t.Fatalf("第 %d 次上游请求体泄露了网关私有字段 environment", idx+1)
		}
		if _, ok := rawPayload["temperature"]; !ok {
			t.Fatalf("第 %d 次上游请求体丢失了正常透传参数 temperature", idx+1)
		}
	}

	// 2. 验证 System Prompt 包含所有可用变量名，且绝不包含任何明文 Value
	var sysPrompt string
	for _, msg := range capturedMessages[0] {
		if msg.Role == "system" || msg.Role == "developer" {
			sysPrompt = extractJSONStringOrText(msg.Content)
			break
		}
	}
	if !strings.Contains(sysPrompt, "REQ_ONLY, SHARED_VAR, WEB_TOKEN") {
		t.Fatalf("System Prompt 未包含预期排序后的环境变量名列表，实际=%q", sysPrompt)
	}
	for _, secretVal := range []string{"secret_web_123", "from_web", "from_req", "val_req"} {
		if strings.Contains(sysPrompt, secretVal) {
			t.Fatalf("安全违规：System Prompt 泄露了环境变量明文值 %q，实际=%q", secretVal, sysPrompt)
		}
	}

	// 3. 验证 sandbox_bash 触发的 ExecRequest.Env 精准等于合并后的 KEY=VALUE 列表
	sbx.mu.Lock()
	defer sbx.mu.Unlock()
	if len(sbx.execRequests) != 1 {
		t.Fatalf("预期触发 1 次 sandbox_bash Exec，实际=%d", len(sbx.execRequests))
	}
	wantEnv := []string{
		"REQ_ONLY=val_req",
		"SHARED_VAR=from_req",
		"WEB_TOKEN=secret_web_123",
	}
	if !reflect.DeepEqual(sbx.execRequests[0].Env, wantEnv) {
		t.Fatalf("ExecRequest.Env 不匹配\n预期: %v\n实际: %v", wantEnv, sbx.execRequests[0].Env)
	}
}

// TestSandboxEnvHeaderAndResponsesFormats 验证 X-Sandbox-Env 请求头（JSON / Base64 / RawURLEncoding）、
// CORS 放行头、/v1/responses 中的 environment/sandbox_env、tools[] shell 工具声明剥离以及多来源优先级合并。
func TestSandboxEnvHeaderAndResponsesFormats(t *testing.T) {
	var mu sync.Mutex
	var lastRawPayload map[string]json.RawMessage
	var lastMessages []model.ChatMessage
	var lastTools []model.ToolDefinition
	toggleCall := true

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBytes, _ := io.ReadAll(r.Body)
		var rawMap map[string]json.RawMessage
		_ = json.Unmarshal(rawBytes, &rawMap)
		var parsed struct {
			Stream   bool                   `json:"stream"`
			Messages []model.ChatMessage    `json:"messages"`
			Tools    []model.ToolDefinition `json:"tools"`
		}
		_ = json.Unmarshal(rawBytes, &parsed)

		mu.Lock()
		lastRawPayload = rawMap
		lastMessages = parsed.Messages
		lastTools = parsed.Tools
		shouldCallTool := toggleCall
		toggleCall = !toggleCall
		mu.Unlock()

		if parsed.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			if shouldCallTool {
				writeSSEChunk(w, map[string]any{
					"id": "up-s1", "model": "gpt-test", "created": 1700002001,
					"choices": []map[string]any{{
						"index": 0,
						"delta": map[string]any{
							"tool_calls": []map[string]any{{
								"index": 0, "id": "call_stream_env", "type": "function",
								"function": map[string]any{"name": "sandbox_bash", "arguments": `{"command":"echo stream"}`},
							}},
						},
					}},
				})
				writeSSEChunk(w, map[string]any{
					"id": "up-s1", "model": "gpt-test", "created": 1700002001,
					"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}},
				})
				_, _ = io.WriteString(w, "data: [DONE]\n\n")
				return
			}
			writeSSEChunk(w, map[string]any{
				"id": "up-s2", "model": "gpt-test", "created": 1700002002,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{"content": "ok"}}},
			})
			writeSSEChunk(w, map[string]any{
				"id": "up-s2", "model": "gpt-test", "created": 1700002002,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}},
			})
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}

		if shouldCallTool {
			writeJSON(w, http.StatusOK, map[string]any{
				"id": "up-ns1", "model": "gpt-test", "created": 1700002003,
				"choices": []map[string]any{{
					"index": 0, "finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id": "call_ns_env", "type": "function",
							"function": map[string]any{"name": "sandbox_bash", "arguments": `{"command":"echo ok"}`},
						}},
					},
				}},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id": "up-ns2", "model": "gpt-test", "created": 1700002004,
			"choices": []map[string]any{{
				"index": 0, "finish_reason": "stop",
				"message": map[string]any{"role": "assistant", "content": "done"},
			}},
		})
	}))
	defer upstream.Close()

	_, mux, repo, sbx, vault := setupTestEnv(t, upstream.URL, "https://gateway.example.com")
	seedEncryptedSandboxEnv(t, repo, vault, 1, "BASE_VAR", "from_web")
	seedEncryptedSandboxEnv(t, repo, vault, 1, "PRIORITY_VAR", "from_web")

	// 1. 验证 CORS 预检放行 X-Sandbox-Env
	reqOpt := httptest.NewRequest(http.MethodOptions, "/v1/chat/completions", nil)
	recOpt := httptest.NewRecorder()
	mux.ServeHTTP(recOpt, reqOpt)
	if !strings.Contains(recOpt.Header().Get("Access-Control-Allow-Headers"), "X-Sandbox-Env") {
		t.Fatalf("CORS Access-Control-Allow-Headers 未包含 X-Sandbox-Env，实际=%q", recOpt.Header().Get("Access-Control-Allow-Headers"))
	}

	// 2. X-Sandbox-Env 原始 JSON + 流式 /v1/chat/completions + tools[] 中 shell 环境声明
	req1 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{
		"model": "gpt-test",
		"stream": true,
		"tools": [
			{"type": "shell", "environment": {"variables": {"SHELL_VAR": "from_shell", "PRIORITY_VAR": "from_shell"}}}
		],
		"messages": [{"role": "user", "content": "测试头与 shell 工具环境注入"}]
	}`))
	req1.Header.Set("Authorization", "Bearer ek_active_key")
	req1.Header.Set("X-Sandbox-Env", `{"HEADER_VAR":"from_header_json","PRIORITY_VAR":"from_header"}`)
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("Chat 流式请求失败: code=%d body=%s", rec1.Code, rec1.Body.String())
	}

	sbx.mu.Lock()
	if len(sbx.execRequests) != 1 {
		sbx.mu.Unlock()
		t.Fatalf("预期第 1 次调用产生 1 次 Exec，实际=%d", len(sbx.execRequests))
	}
	want1 := []string{
		"BASE_VAR=from_web",
		"HEADER_VAR=from_header_json",
		"PRIORITY_VAR=from_shell",
		"SHELL_VAR=from_shell",
	}
	if !reflect.DeepEqual(sbx.execRequests[0].Env, want1) {
		got := sbx.execRequests[0].Env
		sbx.mu.Unlock()
		t.Fatalf("流式 Header+Shell 合并结果不符\n预期: %v\n实际: %v", want1, got)
	}
	sbx.mu.Unlock()

	// 验证发给上游的 tools 中绝不包含 type=="shell" 的工具
	mu.Lock()
	for _, td := range lastTools {
		if strings.EqualFold(td.Type, "shell") {
			mu.Unlock()
			t.Fatalf("发往上游的 tools 不应包含已被网关消费的 type=shell 工具")
		}
	}
	mu.Unlock()

	// 3. X-Sandbox-Env Base64 (RawURLEncoding) + /v1/responses 顶层 environment.variables + sandbox_env 覆盖
	headerJSON := `{"HDR_B64":"from_b64","LAYER_VAR":"from_header"}`
	headerB64 := base64.RawURLEncoding.EncodeToString([]byte(headerJSON))

	req2 := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{
		"model": "gpt-test",
		"input": "在 Responses API 中运行命令",
		"environment": {
			"type": "container_auto",
			"variables": {
				"ENV_VAR": "from_env_variables",
				"LAYER_VAR": "from_environment",
				"TOP_VAR": "from_environment"
			}
		},
		"sandbox_env": {
			"TOP_VAR": "from_sandbox_env"
		}
	}`))
	req2.Header.Set("Authorization", "Bearer ek_active_key")
	req2.Header.Set("X-Sandbox-Env", headerB64)
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("/v1/responses 请求失败: code=%d body=%s", rec2.Code, rec2.Body.String())
	}

	sbx.mu.Lock()
	if len(sbx.execRequests) != 2 {
		sbx.mu.Unlock()
		t.Fatalf("预期累计 2 次 Exec，实际=%d", len(sbx.execRequests))
	}
	want2 := []string{
		"BASE_VAR=from_web",
		"ENV_VAR=from_env_variables",
		"HDR_B64=from_b64",
		"LAYER_VAR=from_environment",
		"PRIORITY_VAR=from_web",
		"TOP_VAR=from_sandbox_env",
	}
	if !reflect.DeepEqual(sbx.execRequests[1].Env, want2) {
		got := sbx.execRequests[1].Env
		sbx.mu.Unlock()
		t.Fatalf("/v1/responses 环境变量合并结果不符\n预期: %v\n实际: %v", want2, got)
	}
	sbx.mu.Unlock()

	mu.Lock()
	if _, leaked := lastRawPayload["environment"]; leaked {
		mu.Unlock()
		t.Fatalf("/v1/responses 发往上游的请求体不应包含 environment")
	}
	if _, leaked := lastRawPayload["sandbox_env"]; leaked {
		mu.Unlock()
		t.Fatalf("/v1/responses 发往上游的请求体不应包含 sandbox_env")
	}
	var respSysPrompt string
	for _, msg := range lastMessages {
		if msg.Role == "system" || msg.Role == "developer" {
			respSysPrompt = extractJSONStringOrText(msg.Content)
			break
		}
	}
	mu.Unlock()
	if !strings.Contains(respSysPrompt, "BASE_VAR, ENV_VAR, HDR_B64, LAYER_VAR, PRIORITY_VAR, TOP_VAR") {
		t.Fatalf("/v1/responses System Prompt 未列出全部环境变量名，实际=%q", respSysPrompt)
	}
	for _, secretVal := range []string{"from_env_variables", "from_sandbox_env", "from_b64"} {
		if strings.Contains(respSysPrompt, secretVal) {
			t.Fatalf("/v1/responses System Prompt 泄露了明文值 %q", secretVal)
		}
	}

	// 4. 验证标准 Base64 编码的 X-Sandbox-Env 与 environment.env 写法同样生效
	stdB64 := base64.StdEncoding.EncodeToString([]byte(`{"STD_B64":"std_val"}`))
	req3 := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{
		"model": "gpt-test",
		"input": "测试 environment.env",
		"environment": {"env": {"ENV_ALT": "alt_val"}}
	}`))
	req3.Header.Set("Authorization", "Bearer ek_active_key")
	req3.Header.Set("X-Sandbox-Env", stdB64)
	rec3 := httptest.NewRecorder()
	mux.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("标准 Base64 + environment.env 请求失败: code=%d body=%s", rec3.Code, rec3.Body.String())
	}
	sbx.mu.Lock()
	if len(sbx.execRequests) != 3 {
		sbx.mu.Unlock()
		t.Fatalf("预期累计 3 次 Exec，实际=%d", len(sbx.execRequests))
	}
	want3 := []string{
		"BASE_VAR=from_web",
		"ENV_ALT=alt_val",
		"PRIORITY_VAR=from_web",
		"STD_B64=std_val",
	}
	if !reflect.DeepEqual(sbx.execRequests[2].Env, want3) {
		got := sbx.execRequests[2].Env
		sbx.mu.Unlock()
		t.Fatalf("标准 Base64 + environment.env 合并结果不符\n预期: %v\n实际: %v", want3, got)
	}
	sbx.mu.Unlock()
}

// TestSandboxEnvValidationAndBlockedKeys 验证保留高危变量、非字符串值与非法格式全部直接返回 400 拦截，绝不转发上游。
func TestSandboxEnvValidationAndBlockedKeys(t *testing.T) {
	upstreamCalled := 0
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalled++
		writeJSON(w, http.StatusOK, map[string]any{"id": "should-not-hit"})
	}))
	defer upstream.Close()

	_, mux, _, _, _ := setupTestEnv(t, upstream.URL, "https://gateway.example.com")

	cases := []struct {
		name       string
		path       string
		headerEnv  string
		body       string
		wantSubstr string
	}{
		{
			name:       "Chat 拦截 HTTPS_PROXY",
			path:       "/v1/chat/completions",
			body:       `{"model":"gpt-test","sandbox_env":{"HTTPS_PROXY":"http://evil:8080"},"messages":[{"role":"user","content":"hi"}]}`,
			wantSubstr: "禁止覆盖受保护的系统或网络代理环境变量",
		},
		{
			name:       "Chat 拦截 LD_PRELOAD",
			path:       "/v1/chat/completions",
			body:       `{"model":"gpt-test","sandbox_env":{"LD_PRELOAD":"/tmp/a.so"},"messages":[{"role":"user","content":"hi"}]}`,
			wantSubstr: "禁止覆盖受保护的系统或网络代理环境变量",
		},
		{
			name:       "Chat 拦截小写代理绕过 http_proxy",
			path:       "/v1/chat/completions",
			body:       `{"model":"gpt-test","sandbox_env":{"http_proxy":"http://evil:8080"},"messages":[{"role":"user","content":"hi"}]}`,
			wantSubstr: "禁止覆盖受保护的系统或网络代理环境变量",
		},
		{
			name:       "Responses 拦截 environment 中的 HTTP_PROXY",
			path:       "/v1/responses",
			body:       `{"model":"gpt-test","input":"hi","environment":{"variables":{"HTTP_PROXY":"http://evil:8080"}}}`,
			wantSubstr: "禁止覆盖受保护的系统或网络代理环境变量",
		},
		{
			name:       "Header 拦截高危 BASH_ENV",
			path:       "/v1/chat/completions",
			headerEnv:  `{"BASH_ENV":"/tmp/pwn.sh"}`,
			body:       `{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`,
			wantSubstr: "禁止覆盖受保护的系统或网络代理环境变量",
		},
		{
			name:       "拦截 sandbox_env 非字符串数值",
			path:       "/v1/chat/completions",
			body:       `{"model":"gpt-test","sandbox_env":{"PORT":8080},"messages":[{"role":"user","content":"hi"}]}`,
			wantSubstr: "值必须为字符串类型",
		},
		{
			name:       "拦截 sandbox_env 的 null 值",
			path:       "/v1/chat/completions",
			body:       `{"model":"gpt-test","sandbox_env":{"EMPTY":null},"messages":[{"role":"user","content":"hi"}]}`,
			wantSubstr: "值必须为字符串类型",
		},
		{
			name:       "拦截非法 X-Sandbox-Env 头格式",
			path:       "/v1/chat/completions",
			headerEnv:  `%%%not-valid-base64-or-json%%%`,
			body:       `{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`,
			wantSubstr: "X-Sandbox-Env",
		},
		{
			name:       "拦截非法 POSIX 变量名",
			path:       "/v1/responses",
			body:       `{"model":"gpt-test","input":"hi","sandbox_env":{"123BAD":"val"}}`,
			wantSubstr: "环境变量名不合法",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(tc.body))
			req.Header.Set("Authorization", "Bearer ek_active_key")
			if tc.headerEnv != "" {
				req.Header.Set("X-Sandbox-Env", tc.headerEnv)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("预期 HTTP 400，实际=%d body=%s", rec.Code, rec.Body.String())
			}
			var errResp openAIErrorEnvelope
			if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
				t.Fatalf("响应不是合法 OpenAI 错误 JSON: %v, raw=%s", err, rec.Body.String())
			}
			if errResp.Error.Type != "invalid_request_error" {
				t.Fatalf("预期 error.type=invalid_request_error，实际=%q", errResp.Error.Type)
			}
			if !strings.Contains(errResp.Error.Message, tc.wantSubstr) {
				t.Fatalf("错误信息缺少关键字 %q，实际=%q", tc.wantSubstr, errResp.Error.Message)
			}
		})
	}

	if upstreamCalled != 0 {
		t.Fatalf("非法环境变量请求必须在网关层直接拦截，不应调用上游，实际调用次数=%d", upstreamCalled)
	}
}
