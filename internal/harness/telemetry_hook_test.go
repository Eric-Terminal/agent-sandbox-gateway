package harness

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/telemetry"
)

func TestHarnessTelemetryChatAndBackgroundResponses(t *testing.T) {
	var mu sync.Mutex
	chatStep := 0
	bgStarted := make(chan struct{})
	bgRelease := make(chan struct{})
	bgOnce := sync.Once{}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Stream   bool `json:"stream"`
			Messages []struct {
				Role    string          `json:"role"`
				Content json.RawMessage `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)

		// 根据非流式 background 标记分支（通过用户输入文本区分）
		isBg := false
		for _, m := range body.Messages {
			if bytes.Contains(m.Content, []byte("BG_TASK")) {
				isBg = true
				break
			}
		}

		if isBg {
			bgOnce.Do(func() { close(bgStarted) })
			<-bgRelease
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "cmpl-bg-1",
				"model":   "gpt-bg-model",
				"created": time.Now().Unix(),
				"choices": []map[string]any{{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": "background done"},
					"finish_reason": "stop",
				}},
			})
			return
		}

		mu.Lock()
		chatStep++
		step := chatStep
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if step == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "cmpl-chat-1",
				"model":   "gpt-test",
				"created": time.Now().Unix(),
				"choices": []map[string]any{{
					"index": 0,
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id":   "call_1",
							"type": "function",
							"function": map[string]any{
								"name":      "sandbox_bash",
								"arguments": `{"command":"echo SECRET_CMD_ARG"}`,
							},
						}},
					},
					"finish_reason": "tool_calls",
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "cmpl-chat-2",
			"model":   "gpt-test",
			"created": time.Now().Unix(),
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": "done"},
				"finish_reason": "stop",
			}},
		})
	}))
	defer upstream.Close()

	srv, mux, _, _, _ := setupTestEnv(t, upstream.URL, "https://gateway.example.com")
	col := telemetry.NewCollector(32)
	srv.SetTelemetry(col)

	// 1. 测试 /v1/chat/completions 非流式带工具调用遥测
	chatReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewBufferString(`{
		"model": "gpt-test",
		"stream": false,
		"messages": [{"role": "user", "content": "run bash"}]
	}`))
	chatReq.Header.Set("Authorization", "Bearer ek_active_key")
	chatReq.Header.Set("Content-Type", "application/json")
	chatRR := httptest.NewRecorder()
	mux.ServeHTTP(chatRR, chatReq)
	if chatRR.Code != http.StatusOK {
		t.Fatalf("chat completions 期望 200，实际 %d: %s", chatRR.Code, chatRR.Body.String())
	}

	calls := col.RecentAPICalls(10)
	if len(calls) != 1 {
		t.Fatalf("期望采集 1 条 chat_completions 记录，实际 %d", len(calls))
	}
	if calls[0].Protocol != "chat_completions" || calls[0].ToolSteps != 1 || calls[0].LastTool != "sandbox_bash" || calls[0].SandboxID == "" || calls[0].Status != "ok" {
		t.Fatalf("chat_completions 遥测记录不符合预期: %+v", calls[0])
	}

	// 2. 测试 /v1/responses background=true 在途并发计数与终态回调
	bgReq := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewBufferString(`{
		"model": "gpt-test",
		"input": "BG_TASK run slow",
		"background": true
	}`))
	bgReq.Header.Set("Authorization", "Bearer ek_active_key")
	bgReq.Header.Set("Content-Type", "application/json")
	bgRR := httptest.NewRecorder()
	mux.ServeHTTP(bgRR, bgReq)
	if bgRR.Code != http.StatusOK {
		t.Fatalf("background responses 期望 200，实际 %d: %s", bgRR.Code, bgRR.Body.String())
	}
	_, _ = io.ReadAll(bgRR.Result().Body)

	select {
	case <-bgStarted:
	case <-time.After(3 * time.Second):
		t.Fatalf("等待 background worker 启动超时")
	}

	midSnap := col.SnapshotCounters()
	if midSnap.ActiveInFlight != 1 {
		t.Fatalf("background 任务运行期间 ActiveInFlight 期望 1，实际 %d", midSnap.ActiveInFlight)
	}

	close(bgRelease)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if col.SnapshotCounters().TotalAPICalls >= 2 && col.SnapshotCounters().ActiveInFlight == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	finalSnap := col.SnapshotCounters()
	if finalSnap.ActiveInFlight != 0 || finalSnap.TotalAPICalls != 2 || finalSnap.TotalToolSteps != 1 {
		t.Fatalf("后台任务完成后全局计数不符合预期: %+v", finalSnap)
	}
	allCalls := col.RecentAPICalls(10)
	if len(allCalls) != 2 || allCalls[0].Protocol != "responses" || allCalls[0].Model != "gpt-bg-model" || allCalls[0].Status != "ok" {
		t.Fatalf("后台 responses 终态遥测记录不符合预期: %+v", allCalls)
	}
}
