package harness

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
)

// TestAgentSessionsAsyncSteeringResumeAndCancel 验证异步会话后台续跑、409 冲突拦截、中途 steering 插话、
// after_seq SSE 无损断线续传与实时 cancel 中断。
func TestAgentSessionsAsyncSteeringResumeAndCancel(t *testing.T) {
	var mu sync.Mutex
	var step2Messages []model.ChatMessage
	step := 0

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []model.ChatMessage `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		step++
		cur := step
		if cur == 2 {
			step2Messages = append([]model.ChatMessage(nil), body.Messages...)
		}
		mu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		if cur == 1 || cur == 3 {
			cmd := "step1_long_work"
			if cur == 3 {
				cmd = "block_until_cancel"
			}
			writeSSEChunk(w, map[string]any{
				"id": "s-tool", "model": "gpt-test", "created": 1700003301,
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"reasoning_content": "先执行沙箱命令",
						"tool_calls": []map[string]any{{
							"index": 0, "id": "call_sess_" + strconv.Itoa(cur), "type": "function",
							"function": map[string]any{"name": ToolSandboxBash, "arguments": `{"command":"` + cmd + `"}`},
						}},
					},
				}},
			})
			writeSSEChunk(w, map[string]any{
				"id": "s-tool", "model": "gpt-test", "created": 1700003301,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}},
			})
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}
		writeSSEChunk(w, map[string]any{
			"id": "s-done", "model": "gpt-test", "created": 1700003302,
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{"content": "已按插话要求完成总结"}}},
		})
		writeSSEChunk(w, map[string]any{
			"id": "s-done", "model": "gpt-test", "created": 1700003302,
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}},
		})
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer upstream.Close()

	_, mux, _, sbx, _ := setupTestEnv(t, upstream.URL, "https://gateway.example.com")

	toolEntered := make(chan struct{}, 2)
	releaseTool := make(chan struct{})
	cancelObserved := make(chan struct{}, 1)

	sbx.onExec = func(ctx context.Context, sandboxID string, req sandbox.ExecRequest) (*sandbox.ExecResult, error) {
		toolEntered <- struct{}{}
		if req.Command == "block_until_cancel" {
			<-ctx.Done()
			cancelObserved <- struct{}{}
			return nil, ctx.Err()
		}
		select {
		case <-releaseTool:
			return &sandbox.ExecResult{ExitCode: 0, Stdout: "step1 ok", DurationMS: 10}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	// 1. 创建会话并发送首轮 input（HTTP 返回 202 即断开连接，后台独立继续跑）
	createReq := httptest.NewRequest(http.MethodPost, "/v1/agents/sessions", strings.NewReader(`{"model":"gpt-test","title":"长任务会话"}`))
	createReq.Header.Set("Authorization", "Bearer ek_active_key")
	createRec := httptest.NewRecorder()
	mux.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("创建会话失败: code=%d body=%s", createRec.Code, createRec.Body.String())
	}
	var sess model.AgentSession
	_ = json.Unmarshal(createRec.Body.Bytes(), &sess)

	inReq := httptest.NewRequest(http.MethodPost, "/v1/agents/sessions/"+sess.ID+"/events", strings.NewReader(`{"type":"input","content":"开始分析数据"}`))
	inReq.Header.Set("Authorization", "Bearer ek_active_key")
	inRec := httptest.NewRecorder()
	mux.ServeHTTP(inRec, inReq)
	if inRec.Code != http.StatusAccepted {
		t.Fatalf("提交 input 事件失败: code=%d body=%s", inRec.Code, inRec.Body.String())
	}

	select {
	case <-toolEntered:
	case <-time.After(3 * time.Second):
		t.Fatalf("等待后台协程进入工具执行超时")
	}

	// 运行中再次提交 input 应返回 409 Conflict
	dupReq := httptest.NewRequest(http.MethodPost, "/v1/agents/sessions/"+sess.ID+"/events", strings.NewReader(`{"type":"input","content":"冲突输入"}`))
	dupReq.Header.Set("Authorization", "Bearer ek_active_key")
	dupRec := httptest.NewRecorder()
	mux.ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("运行中提交 input 应返回 409，实际=%d", dupRec.Code)
	}

	// 中途发送 steering 插话
	steerReq := httptest.NewRequest(http.MethodPost, "/v1/agents/sessions/"+sess.ID+"/events", strings.NewReader(`{"type":"steering","content":"请优先输出核心结论"}`))
	steerReq.Header.Set("Authorization", "Bearer ek_active_key")
	steerRec := httptest.NewRecorder()
	mux.ServeHTTP(steerRec, steerReq)
	if steerRec.Code != http.StatusAccepted {
		t.Fatalf("提交 steering 插话失败: code=%d body=%s", steerRec.Code, steerRec.Body.String())
	}

	// 放行第一步工具，同时以断线续传方式（after_seq=2&stream=true）接入实时 SSE 事件流
	close(releaseTool)
	sseReq := httptest.NewRequest(http.MethodGet, "/v1/agents/sessions/"+sess.ID+"/events?after_seq=2&stream=true", nil)
	sseReq.Header.Set("Authorization", "Bearer ek_active_key")
	sseRec := httptest.NewRecorder()
	mux.ServeHTTP(sseRec, sseReq)
	if sseRec.Code != http.StatusOK {
		t.Fatalf("SSE 续传连接失败: code=%d body=%s", sseRec.Code, sseRec.Body.String())
	}

	// 校验 SSE 流严格从 seq > 2 开始、单调递增并包含 steering.applied 与 turn.completed
	var seqs []int64
	var evTypes []string
	scanner := bufio.NewScanner(strings.NewReader(sseRec.Body.String()))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "id:") {
			idVal, _ := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "id:")), 10, 64)
			seqs = append(seqs, idVal)
		}
		if strings.HasPrefix(line, "event:") {
			evTypes = append(evTypes, strings.TrimSpace(strings.TrimPrefix(line, "event:")))
		}
	}
	if len(seqs) == 0 || seqs[0] <= 2 {
		t.Fatalf("after_seq=2 续传首条事件序号必须 > 2，实际 seqs=%v", seqs)
	}
	for i := 1; i < len(seqs); i++ {
		if seqs[i] <= seqs[i-1] {
			t.Fatalf("续传事件序号必须严格单调递增，实际=%v", seqs)
		}
	}
	joinedTypes := strings.Join(evTypes, ",")
	for _, want := range []string{"steering.applied", "tool.output", "output_text.delta", "turn.completed"} {
		if !strings.Contains(joinedTypes, want) {
			t.Fatalf("SSE 续传事件流缺少 %q，实际=%s", want, joinedTypes)
		}
	}

	// 校验第二步发往上游的上下文真实收到了中途插话
	mu.Lock()
	foundSteerMsg := false
	for _, m := range step2Messages {
		if m.Role == "user" && strings.Contains(extractJSONStringOrText(m.Content), "请优先输出核心结论") {
			foundSteerMsg = true
		}
	}
	mu.Unlock()
	if !foundSteerMsg {
		t.Fatalf("模型第二步未收到 steering 插话消息")
	}

	// 2. 启动第 2 轮长耗时阻塞任务并用 cancel 实时中断
	in2Req := httptest.NewRequest(http.MethodPost, "/v1/agents/sessions/"+sess.ID+"/events", strings.NewReader(`{"type":"input","content":"执行一个耗时任务"}`))
	in2Req.Header.Set("Authorization", "Bearer ek_active_key")
	in2Rec := httptest.NewRecorder()
	mux.ServeHTTP(in2Rec, in2Req)
	if in2Rec.Code != http.StatusAccepted {
		t.Fatalf("第二轮提交 input 失败: code=%d body=%s", in2Rec.Code, in2Rec.Body.String())
	}

	select {
	case <-toolEntered:
	case <-time.After(3 * time.Second):
		t.Fatalf("等待第二轮工具进入超时")
	}

	cancelReq := httptest.NewRequest(http.MethodPost, "/v1/agents/sessions/"+sess.ID+"/events", strings.NewReader(`{"type":"cancel"}`))
	cancelReq.Header.Set("Authorization", "Bearer ek_active_key")
	cancelRec := httptest.NewRecorder()
	mux.ServeHTTP(cancelRec, cancelReq)
	if cancelRec.Code != http.StatusOK {
		t.Fatalf("发送 cancel 失败: code=%d body=%s", cancelRec.Code, cancelRec.Body.String())
	}

	select {
	case <-cancelObserved:
	case <-time.After(3 * time.Second):
		t.Fatalf("cancel 未能及时中断阻塞中的工具协程")
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		getReq := httptest.NewRequest(http.MethodGet, "/v1/agents/sessions/"+sess.ID, nil)
		getReq.Header.Set("Authorization", "Bearer ek_active_key")
		getRec := httptest.NewRecorder()
		mux.ServeHTTP(getRec, getReq)
		var cur model.AgentSession
		_ = json.Unmarshal(getRec.Body.Bytes(), &cur)
		if cur.Status == model.SessionCancelled {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("会话取消后未按预期落库为 cancelled 状态")
}

// TestResponsesBackgroundPollingAndCancel 验证 /v1/responses background=true 立刻返回 in_progress、
// 后台完成后的 GET /v1/responses/{id} 轮询，以及 POST /v1/responses/{id}/cancel 取消。
func TestResponsesBackgroundPollingAndCancel(t *testing.T) {
	var mu sync.Mutex
	var leakedBackground bool
	allowFinish := make(chan struct{})
	enteredBlock := make(chan struct{}, 1)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var rawMap map[string]json.RawMessage
		_ = json.Unmarshal(raw, &rawMap)
		mu.Lock()
		if _, ok := rawMap["background"]; ok {
			leakedBackground = true
		}
		mu.Unlock()

		var parsed struct {
			Messages []model.ChatMessage `json:"messages"`
		}
		_ = json.Unmarshal(raw, &parsed)
		prompt := ""
		for _, m := range parsed.Messages {
			if m.Role == "user" {
				prompt = extractJSONStringOrText(m.Content)
			}
		}
		if strings.Contains(prompt, "slow_cancel") {
			enteredBlock <- struct{}{}
			<-r.Context().Done()
			return
		}
		<-allowFinish
		writeJSON(w, http.StatusOK, map[string]any{
			"id": "bg-ok", "model": "gpt-test", "created": 1700003401,
			"choices": []map[string]any{{
				"index": 0, "finish_reason": "stop",
				"message": map[string]any{"role": "assistant", "content": "后台长任务已完成"},
			}},
		})
	}))
	defer upstream.Close()

	_, mux, _, _, _ := setupTestEnv(t, upstream.URL, "https://gateway.example.com")

	req1 := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{
		"model": "gpt-test",
		"input": "执行后台分析",
		"background": true
	}`))
	req1.Header.Set("Authorization", "Bearer ek_active_key")
	rec1 := httptest.NewRecorder()
	mux.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("background 响应提交失败: code=%d body=%s", rec1.Code, rec1.Body.String())
	}
	var initResp responseObject
	_ = json.Unmarshal(rec1.Body.Bytes(), &initResp)
	if !strings.HasPrefix(initResp.ID, "resp_") || initResp.Status != "in_progress" {
		t.Fatalf("background 初次返回应为 in_progress，实际=%+v", initResp)
	}

	close(allowFinish)
	deadline := time.Now().Add(3 * time.Second)
	var finalResp responseObject
	for time.Now().Before(deadline) {
		pollReq := httptest.NewRequest(http.MethodGet, "/v1/responses/"+initResp.ID, nil)
		pollReq.Header.Set("Authorization", "Bearer ek_active_key")
		pollRec := httptest.NewRecorder()
		mux.ServeHTTP(pollRec, pollReq)
		if pollRec.Code != http.StatusOK {
			t.Fatalf("轮询 GET /v1/responses/{id} 失败: code=%d", pollRec.Code)
		}
		_ = json.Unmarshal(pollRec.Body.Bytes(), &finalResp)
		if finalResp.Status == "completed" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if finalResp.Status != "completed" || finalResp.OutputText != "后台长任务已完成" {
		t.Fatalf("background 轮询最终结果不符: %+v", finalResp)
	}

	mu.Lock()
	leaked := leakedBackground
	mu.Unlock()
	if leaked {
		t.Fatalf("发往上游的请求体不应泄露 background 扩展字段")
	}

	req2 := httptest.NewRequest(http.MethodPost, "/v1/responses", strings.NewReader(`{
		"model": "gpt-test",
		"input": "slow_cancel",
		"background": true
	}`))
	req2.Header.Set("Authorization", "Bearer ek_active_key")
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, req2)
	var cancelTarget responseObject
	_ = json.Unmarshal(rec2.Body.Bytes(), &cancelTarget)

	select {
	case <-enteredBlock:
	case <-time.After(3 * time.Second):
		t.Fatalf("等待第二个后台任务启动超时")
	}

	cReq := httptest.NewRequest(http.MethodPost, "/v1/responses/"+cancelTarget.ID+"/cancel", nil)
	cReq.Header.Set("Authorization", "Bearer ek_active_key")
	cRec := httptest.NewRecorder()
	mux.ServeHTTP(cRec, cReq)
	if cRec.Code != http.StatusOK || !strings.Contains(cRec.Body.String(), `"status":"cancelled"`) {
		t.Fatalf("取消后台响应失败: code=%d body=%s", cRec.Code, cRec.Body.String())
	}
}
