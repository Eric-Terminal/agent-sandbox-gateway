package harness

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
)

// TestAutomationsAPICreateValidateAndNestedTarget 验证 OpenAI /v1/agents/automations 的高频防刷拦截、
// Cron 下次触发计算、嵌套 target.input 兼容解析以及暂停/恢复/删除全流程。
func TestAutomationsAPICreateValidateAndNestedTarget(t *testing.T) {
	_, mux, _, _, _ := setupTestEnv(t, "http://127.0.0.1:1", "https://gateway.example.com")

	// 1. 拒绝 < 5 分钟的高频 Cron
	badReq := httptest.NewRequest(http.MethodPost, "/v1/agents/automations", strings.NewReader(`{
		"name": "高频刷配额测试",
		"type": "periodic",
		"expression": "* * * * *",
		"timezone": "Asia/Shanghai",
		"prompt": "每分钟执行一次"
	}`))
	badReq.Header.Set("Authorization", "Bearer ek_active_key")
	badRec := httptest.NewRecorder()
	mux.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("高频 Cron 应返回 400，实际=%d body=%s", badRec.Code, badRec.Body.String())
	}
	if !strings.Contains(badRec.Body.String(), "5 分钟") {
		t.Fatalf("错误信息应提示不能小于 5 分钟，实际=%s", badRec.Body.String())
	}

	// 2. 合法 5 分钟周期 Cron 创建成功并计算未来 next_run_at
	createReq := httptest.NewRequest(http.MethodPost, "/v1/agents/automations", strings.NewReader(`{
		"name": "每五分钟巡检",
		"type": "periodic",
		"expression": "*/5 * * * *",
		"timezone": "Asia/Shanghai",
		"prompt": "检查工作区运行状态"
	}`))
	createReq.Header.Set("Authorization", "Bearer ek_active_key")
	createRec := httptest.NewRecorder()
	mux.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("创建合法周期任务失败: code=%d body=%s", createRec.Code, createRec.Body.String())
	}
	var periodicAuto model.AgentAutomation
	if err := json.Unmarshal(createRec.Body.Bytes(), &periodicAuto); err != nil {
		t.Fatalf("解析响应失败: %v", err)
	}
	if !strings.HasPrefix(periodicAuto.ID, "auto_") {
		t.Fatalf("任务 ID 应以 auto_ 开头，实际=%q", periodicAuto.ID)
	}
	if periodicAuto.ChannelID != 10 {
		t.Fatalf("未传 channel_id 时应默认绑定鉴权渠道 10，实际=%d", periodicAuto.ChannelID)
	}
	if periodicAuto.NextRunAt == nil || !periodicAuto.NextRunAt.After(time.Now().UTC().Add(-time.Second)) {
		t.Fatalf("应计算出未来的 next_run_at，实际=%v", periodicAuto.NextRunAt)
	}

	// 3. 兼容 OpenAI 嵌套 target 对象与 Responses 数组格式 input
	nestedReq := httptest.NewRequest(http.MethodPost, "/v1/agents/automations", strings.NewReader(`{
		"name": "嵌套目标日报",
		"type": "one_time",
		"run_at": 4102444800,
		"target": {
			"type": "existing_session",
			"model": "gpt-test",
			"input": [
				{"role": "user", "content": [{"type": "input_text", "text": "汇总今日指标"}]}
			]
		}
	}`))
	nestedReq.Header.Set("Authorization", "Bearer ek_active_key")
	nestedRec := httptest.NewRecorder()
	mux.ServeHTTP(nestedRec, nestedReq)
	if nestedRec.Code != http.StatusCreated {
		t.Fatalf("嵌套 target 创建任务失败: code=%d body=%s", nestedRec.Code, nestedRec.Body.String())
	}
	var nestedAuto model.AgentAutomation
	if err := json.Unmarshal(nestedRec.Body.Bytes(), &nestedAuto); err != nil {
		t.Fatalf("解析嵌套任务响应失败: %v", err)
	}
	if nestedAuto.Prompt != "汇总今日指标" {
		t.Fatalf("嵌套 target.input 提取的 prompt 不符: %q", nestedAuto.Prompt)
	}
	if nestedAuto.TargetType != model.AutomationTargetExistingSession {
		t.Fatalf("target_type 应为 existing_session，实际=%q", nestedAuto.TargetType)
	}
	if nestedAuto.RunAt == nil || nestedAuto.RunAt.Unix() != 4102444800 {
		t.Fatalf("Unix 秒 run_at 解析异常: %v", nestedAuto.RunAt)
	}

	// 4. PATCH 暂停与恢复重算 next_run_at
	pauseReq := httptest.NewRequest(http.MethodPatch, "/v1/agents/automations/"+periodicAuto.ID, strings.NewReader(`{"status":"paused"}`))
	pauseReq.Header.Set("Authorization", "Bearer ek_active_key")
	pauseRec := httptest.NewRecorder()
	mux.ServeHTTP(pauseRec, pauseReq)
	if pauseRec.Code != http.StatusOK {
		t.Fatalf("暂停任务失败: code=%d body=%s", pauseRec.Code, pauseRec.Body.String())
	}
	var pausedAuto model.AgentAutomation
	_ = json.Unmarshal(pauseRec.Body.Bytes(), &pausedAuto)
	if pausedAuto.Status != model.AutomationPaused || pausedAuto.NextRunAt != nil {
		t.Fatalf("暂停后应清空 next_run_at，实际 status=%s next=%v", pausedAuto.Status, pausedAuto.NextRunAt)
	}

	resumeReq := httptest.NewRequest(http.MethodPatch, "/v1/agents/automations/"+periodicAuto.ID, strings.NewReader(`{"status":"active"}`))
	resumeReq.Header.Set("Authorization", "Bearer ek_active_key")
	resumeRec := httptest.NewRecorder()
	mux.ServeHTTP(resumeRec, resumeReq)
	if resumeRec.Code != http.StatusOK {
		t.Fatalf("恢复任务失败: code=%d body=%s", resumeRec.Code, resumeRec.Body.String())
	}
	var resumedAuto model.AgentAutomation
	_ = json.Unmarshal(resumeRec.Body.Bytes(), &resumedAuto)
	if resumedAuto.Status != model.AutomationActive || resumedAuto.NextRunAt == nil {
		t.Fatalf("恢复后应重新计算 next_run_at，实际 status=%s next=%v", resumedAuto.Status, resumedAuto.NextRunAt)
	}

	// 5. 列表与删除
	listReq := httptest.NewRequest(http.MethodGet, "/v1/agents/automations", nil)
	listReq.Header.Set("Authorization", "Bearer ek_active_key")
	listRec := httptest.NewRecorder()
	mux.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), periodicAuto.ID) || !strings.Contains(listRec.Body.String(), nestedAuto.ID) {
		t.Fatalf("列表结果异常: code=%d body=%s", listRec.Code, listRec.Body.String())
	}

	delReq := httptest.NewRequest(http.MethodDelete, "/v1/agents/automations/"+nestedAuto.ID, nil)
	delReq.Header.Set("Authorization", "Bearer ek_active_key")
	delRec := httptest.NewRecorder()
	mux.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK || !strings.Contains(delRec.Body.String(), `"object":"automation.deleted"`) {
		t.Fatalf("删除任务失败: code=%d body=%s", delRec.Code, delRec.Body.String())
	}
}

// TestAutomationsSchedulerUnattendedExecution 验证 RunSchedulerTick 到点触发无人值守执行：
// 解密托管渠道密钥、调用沙箱工具、记录 invocation 与 OutputPreview、推进周期下次触发、单次任务自动变 completed 以及运行中防重叠。
func TestAutomationsSchedulerUnattendedExecution(t *testing.T) {
	var mu sync.Mutex
	var seenAuthHeaders []string
	callCountByPrompt := make(map[string]int)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []model.ChatMessage `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)

		promptKey := "default"
		hasToolResult := false
		for _, m := range body.Messages {
			if m.Role == "user" {
				txt := extractCanonicalText(m.Content)
				if strings.Contains(txt, "阻塞防重叠") {
					promptKey = "overlap"
				} else if strings.Contains(txt, "单次清理") {
					promptKey = "onetime"
				} else if strings.Contains(txt, "周期巡检") {
					promptKey = "periodic"
				}
			}
			if m.Role == "tool" {
				hasToolResult = true
			}
		}

		mu.Lock()
		seenAuthHeaders = append(seenAuthHeaders, r.Header.Get("Authorization"))
		callCountByPrompt[promptKey]++
		mu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		if !hasToolResult {
			cmd := "echo check_ok"
			if promptKey == "overlap" {
				cmd = "block_overlap_cmd"
			}
			writeSSEChunk(w, map[string]any{
				"id": "auto-step1", "model": "gpt-test", "created": 1700004001,
				"choices": []map[string]any{{
					"index": 0,
					"delta": map[string]any{
						"tool_calls": []map[string]any{{
							"index": 0, "id": "call_auto_bash", "type": "function",
							"function": map[string]any{"name": ToolSandboxBash, "arguments": `{"command":"` + cmd + `"}`},
						}},
					},
				}},
			})
			writeSSEChunk(w, map[string]any{
				"id": "auto-step1", "model": "gpt-test", "created": 1700004001,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}},
			})
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}

		reply := "今日巡检完成，一切正常"
		if promptKey == "onetime" {
			reply = "单次清理执行完毕"
		}
		writeSSEChunk(w, map[string]any{
			"id": "auto-step2", "model": "gpt-test", "created": 1700004002,
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{"content": reply}}},
		})
		writeSSEChunk(w, map[string]any{
			"id": "auto-step2", "model": "gpt-test", "created": 1700004002,
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}},
		})
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer upstream.Close()

	srv, mux, repo, sbx, _ := setupTestEnv(t, upstream.URL, "https://gateway.example.com")

	overlapEntered := make(chan struct{}, 1)
	releaseOverlap := make(chan struct{})
	sbx.onExec = func(ctx context.Context, sandboxID string, req sandbox.ExecRequest) (*sandbox.ExecResult, error) {
		if req.Command == "block_overlap_cmd" {
			overlapEntered <- struct{}{}
			select {
			case <-releaseOverlap:
				return &sandbox.ExecResult{ExitCode: 0, Stdout: "unblocked", DurationMS: 5}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return &sandbox.ExecResult{ExitCode: 0, Stdout: "check_ok", DurationMS: 5}, nil
	}

	baseNow := time.Date(2027, 6, 1, 10, 0, 0, 0, time.UTC)
	dueAt := baseNow.Add(-1 * time.Minute)

	periodicAuto, err := repo.CreateAutomation(context.Background(), &model.AgentAutomation{
		ID:             "auto_periodic_1",
		UserID:         1,
		ChannelID:      10,
		Model:          "gpt-test",
		Name:           "周期巡检任务",
		ScheduleType:   model.AutomationPeriodic,
		CronExpression: "*/10 * * * *",
		Timezone:       "UTC",
		TargetType:     model.AutomationTargetExistingSession,
		Prompt:         "执行周期巡检并汇报结果",
		Status:         model.AutomationActive,
		NextRunAt:      &dueAt,
	})
	if err != nil {
		t.Fatalf("写入周期任务失败: %v", err)
	}

	oneTimeAuto, err := repo.CreateAutomation(context.Background(), &model.AgentAutomation{
		ID:           "auto_onetime_1",
		UserID:       1,
		ChannelID:    10,
		Model:        "gpt-test",
		Name:         "单次清理任务",
		ScheduleType: model.AutomationOneTime,
		Timezone:     "UTC",
		RunAt:        &dueAt,
		TargetType:   model.AutomationTargetNewSession,
		Prompt:       "执行单次清理",
		Status:       model.AutomationActive,
		NextRunAt:    &dueAt,
	})
	if err != nil {
		t.Fatalf("写入单次任务失败: %v", err)
	}

	dispatched := srv.RunSchedulerTick(context.Background(), baseNow)
	if dispatched != 2 {
		t.Fatalf("预期触发 2 个到期任务，实际=%d", dispatched)
	}

	waitCompleted := func(autoID string) model.AutomationInvocation {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			invs, err := repo.ListAutomationInvocations(context.Background(), 1, autoID, 10)
			if err == nil && len(invs) > 0 && (invs[0].Status == "completed" || invs[0].Status == "failed") {
				return invs[0]
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("等待任务 %s 执行完成超时", autoID)
		return model.AutomationInvocation{}
	}

	pInv := waitCompleted(periodicAuto.ID)
	if pInv.Status != "completed" || pInv.OutputPreview != "今日巡检完成，一切正常" {
		t.Fatalf("周期任务执行记录不符: %+v", pInv)
	}
	if pInv.SessionID == "" || pInv.SandboxID == "" || pInv.TriggerSource != "scheduled" {
		t.Fatalf("周期任务应记录 session_id、sandbox_id 与 scheduled 来源: %+v", pInv)
	}

	oInv := waitCompleted(oneTimeAuto.ID)
	if oInv.Status != "completed" || oInv.OutputPreview != "单次清理执行完毕" {
		t.Fatalf("单次任务执行记录不符: %+v", oInv)
	}

	// 验证渠道解密密钥确实发往了上游
	mu.Lock()
	if len(seenAuthHeaders) == 0 || seenAuthHeaders[0] != "Bearer sk-stored-upstream-key" {
		t.Fatalf("无人值守执行未正确解密上游渠道密钥: %v", seenAuthHeaders)
	}
	mu.Unlock()

	// 验证周期任务已推进至下一个 10 分钟刻度，且 existing_session 回写了 target_session_id 与 sandbox_id
	latestP, _ := repo.GetAutomation(context.Background(), 1, periodicAuto.ID)
	wantNext := time.Date(2027, 6, 1, 10, 10, 0, 0, time.UTC)
	if latestP.Status != model.AutomationActive || latestP.NextRunAt == nil || !latestP.NextRunAt.Equal(wantNext) {
		t.Fatalf("周期任务下次触发时刻未正确推进: status=%s next=%v want=%v", latestP.Status, latestP.NextRunAt, wantNext)
	}
	if latestP.TargetSessionID != pInv.SessionID || latestP.SandboxID != pInv.SandboxID {
		t.Fatalf("existing_session 首次触发后应回写 target_session_id 与 sandbox_id，实际=%+v", latestP)
	}

	// 验证单次预约任务完成后自动变 completed 且 NextRunAt 清空
	latestO, _ := repo.GetAutomation(context.Background(), 1, oneTimeAuto.ID)
	if latestO.Status != model.AutomationCompleted || latestO.NextRunAt != nil {
		t.Fatalf("单次任务完成后应置为 completed 且 next_run_at=nil，实际 status=%s next=%v", latestO.Status, latestO.NextRunAt)
	}

	// 验证运行中防重叠：手动重复触发返回 409，定时重复触发记录 skipped
	overlapAuto, _ := repo.CreateAutomation(context.Background(), &model.AgentAutomation{
		ID:             "auto_overlap_1",
		UserID:         1,
		ChannelID:      10,
		Model:          "gpt-test",
		Name:           "阻塞防重叠任务",
		ScheduleType:   model.AutomationPeriodic,
		CronExpression: "*/5 * * * *",
		Timezone:       "UTC",
		TargetType:     model.AutomationTargetNewSession,
		Prompt:         "执行阻塞防重叠测试",
		Status:         model.AutomationActive,
		NextRunAt:      &dueAt,
	})

	invokeReq1 := httptest.NewRequest(http.MethodPost, "/v1/agents/automations/"+overlapAuto.ID+"/invocations", nil)
	invokeReq1.Header.Set("Authorization", "Bearer ek_active_key")
	invokeRec1 := httptest.NewRecorder()
	mux.ServeHTTP(invokeRec1, invokeReq1)
	if invokeRec1.Code != http.StatusCreated {
		t.Fatalf("首次手动触发失败: code=%d body=%s", invokeRec1.Code, invokeRec1.Body.String())
	}

	select {
	case <-overlapEntered:
	case <-time.After(3 * time.Second):
		t.Fatalf("等待阻塞任务进入工具执行超时")
	}

	// 第二次手动并发触发应返回 409
	invokeReq2 := httptest.NewRequest(http.MethodPost, "/v1/agents/automations/"+overlapAuto.ID+"/invocations", nil)
	invokeReq2.Header.Set("Authorization", "Bearer ek_active_key")
	invokeRec2 := httptest.NewRecorder()
	mux.ServeHTTP(invokeRec2, invokeReq2)
	if invokeRec2.Code != http.StatusConflict {
		t.Fatalf("运行中重复手动触发应返回 409，实际=%d body=%s", invokeRec2.Code, invokeRec2.Body.String())
	}

	// 定时触发重叠应跳过落库 skipped
	if n := srv.RunSchedulerTick(context.Background(), baseNow); n != 1 {
		t.Fatalf("到期重叠任务应由调度器推进并记录 skipped，实际 n=%d", n)
	}
	close(releaseOverlap)

	deadline := time.Now().Add(3 * time.Second)
	foundSkipped := false
	for time.Now().Before(deadline) {
		listReq := httptest.NewRequest(http.MethodGet, "/v1/agents/automations/"+overlapAuto.ID+"/invocations?limit=10", nil)
		listReq.Header.Set("Authorization", "Bearer ek_active_key")
		listRec := httptest.NewRecorder()
		mux.ServeHTTP(listRec, listReq)
		if strings.Contains(listRec.Body.String(), `"status":"skipped"`) && strings.Contains(listRec.Body.String(), `"status":"completed"`) {
			foundSkipped = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !foundSkipped {
		t.Fatalf("执行历史中应同时包含 skipped（定时重叠跳过）与 completed（首次手动完成）记录")
	}
}

// TestAutomationToolSelfScheduleAndRecursionGuard 验证聊天中模型调用内置 sandbox_automation 工具
// 创建/查询/暂停/删除定时任务（且免开容器），以及后台无人值守期间防递归护栏精准拦截。
func TestAutomationToolSelfScheduleAndRecursionGuard(t *testing.T) {
	var mu sync.Mutex
	var toolOutputsInChat []string
	var toolOutputsInUnattended []string
	var createdAutoID string
	chatStep := 0

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []model.ChatMessage `json:"messages"`
			Stream   bool                `json:"stream"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)

		isUnattended := false
		for _, m := range body.Messages {
			if m.Role == "user" && strings.Contains(extractCanonicalText(m.Content), "尝试递归繁殖") {
				isUnattended = true
			}
		}

		if isUnattended {
			var toolCount int
			for _, m := range body.Messages {
				if m.Role == "tool" && m.Name == ToolSandboxAutomation {
					toolCount++
					mu.Lock()
					toolOutputsInUnattended = append(toolOutputsInUnattended, extractCanonicalText(m.Content))
					mu.Unlock()
				}
			}
			w.Header().Set("Content-Type", "text/event-stream")
			if toolCount == 0 {
				// 同时发起一个违禁 create 与一个允许的只读 list
				writeSSEChunk(w, map[string]any{
					"id": "rec-1", "model": "gpt-test", "created": 1700005001,
					"choices": []map[string]any{{
						"index": 0,
						"delta": map[string]any{
							"tool_calls": []map[string]any{
								{
									"index": 0, "id": "call_rec_create", "type": "function",
									"function": map[string]any{
										"name":      ToolSandboxAutomation,
										"arguments": `{"action":"create","schedule_type":"periodic","cron_expression":"0 10 * * *","prompt":"非法子任务"}`,
									},
								},
								{
									"index": 1, "id": "call_rec_list", "type": "function",
									"function": map[string]any{
										"name":      ToolSandboxAutomation,
										"arguments": `{"action":"list"}`,
									},
								},
							},
						},
					}},
				})
				writeSSEChunk(w, map[string]any{
					"id": "rec-1", "model": "gpt-test", "created": 1700005001,
					"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "tool_calls"}},
				})
				_, _ = io.WriteString(w, "data: [DONE]\n\n")
				return
			}
			writeSSEChunk(w, map[string]any{
				"id": "rec-2", "model": "gpt-test", "created": 1700005002,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{"content": "递归创建已被拦截"}}},
			})
			writeSSEChunk(w, map[string]any{
				"id": "rec-2", "model": "gpt-test", "created": 1700005002,
				"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": "stop"}},
			})
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}

		// 普通聊天流程：依次调用 create -> list -> pause -> delete
		for _, m := range body.Messages {
			if m.Role == "tool" && m.Name == ToolSandboxAutomation {
				out := extractCanonicalText(m.Content)
				mu.Lock()
				toolOutputsInChat = append(toolOutputsInChat, out)
				var parsed struct {
					Automation struct {
						ID string `json:"id"`
					} `json:"automation"`
				}
				if json.Unmarshal([]byte(out), &parsed) == nil && parsed.Automation.ID != "" {
					createdAutoID = parsed.Automation.ID
				}
				mu.Unlock()
			}
		}

		mu.Lock()
		chatStep++
		curStep := chatStep
		autoID := createdAutoID
		mu.Unlock()

		var tc *model.ToolCall
		switch curStep {
		case 1:
			tc = &model.ToolCall{
				ID: "call_auto_1", Type: "function",
				Function: model.ToolFunctionCall{
					Name:      ToolSandboxAutomation,
					Arguments: `{"action":"create","schedule_type":"periodic","cron_expression":"0 9 * * *","prompt":"每天早上总结项目日志并输出重点"}`,
				},
			}
		case 2:
			tc = &model.ToolCall{
				ID: "call_auto_2", Type: "function",
				Function: model.ToolFunctionCall{
					Name:      ToolSandboxAutomation,
					Arguments: `{"action":"list"}`,
				},
			}
		case 3:
			tc = &model.ToolCall{
				ID: "call_auto_3", Type: "function",
				Function: model.ToolFunctionCall{
					Name:      ToolSandboxAutomation,
					Arguments: `{"action":"pause","automation_id":"` + autoID + `"}`,
				},
			}
		case 4:
			tc = &model.ToolCall{
				ID: "call_auto_4", Type: "function",
				Function: model.ToolFunctionCall{
					Name:      ToolSandboxAutomation,
					Arguments: `{"action":"delete","automation_id":"` + autoID + `"}`,
				},
			}
		}

		if tc != nil {
			writeJSON(w, http.StatusOK, map[string]any{
				"id": "chat-auto", "model": "gpt-test", "created": 1700005100,
				"choices": []map[string]any{{
					"index": 0, "finish_reason": "tool_calls",
					"message": map[string]any{"role": "assistant", "content": "", "tool_calls": []model.ToolCall{*tc}},
				}},
			})
			return
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"id": "chat-auto-done", "model": "gpt-test", "created": 1700005105,
			"choices": []map[string]any{{
				"index": 0, "finish_reason": "stop",
				"message": map[string]any{"role": "assistant", "content": "已完成定时任务的创建、查询、暂停与清理"},
			}},
		})
	}))
	defer upstream.Close()

	srv, mux, repo, sbx, _ := setupTestEnv(t, upstream.URL, "https://gateway.example.com")

	// 1. 聊天中模型调用 sandbox_automation 完成 create / list / pause / delete
	chatReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{
		"model": "gpt-test",
		"messages": [{"role": "user", "content": "帮我建一个每天早上 9 点的日志总结定时任务，确认后暂停并删除它"}]
	}`))
	chatReq.Header.Set("Authorization", "Bearer ek_active_key")
	chatRec := httptest.NewRecorder()
	mux.ServeHTTP(chatRec, chatReq)
	if chatRec.Code != http.StatusOK {
		t.Fatalf("聊天请求失败: code=%d body=%s", chatRec.Code, chatRec.Body.String())
	}

	// 验证免开容器优化：纯 sandbox_automation 工具调用不应触发 Docker 容器启动
	sbx.mu.Lock()
	acquireCount := len(sbx.acquireCalls)
	sbx.mu.Unlock()
	if acquireCount != 0 {
		t.Fatalf("纯 sandbox_automation 工具调用不应启动沙箱容器，实际 Acquire 次数=%d", acquireCount)
	}

	mu.Lock()
	chatOuts := append([]string(nil), toolOutputsInChat...)
	mu.Unlock()
	joinedChatOuts := strings.Join(chatOuts, "\n")
	if !strings.Contains(joinedChatOuts, `"created_by_tool":true`) {
		t.Fatalf("工具创建的任务应标记 created_by_tool=true，实际输出=%s", joinedChatOuts)
	}
	if !strings.Contains(joinedChatOuts, `"status":"paused"`) || !strings.Contains(joinedChatOuts, `"deleted":true`) {
		t.Fatalf("工具应完整执行暂停与删除，实际输出=%s", joinedChatOuts)
	}

	// 2. 无人值守执行期间验证防递归护栏：拦截 create，放行只读 list
	dueAt := time.Now().UTC().Add(-1 * time.Minute)
	guardAuto, err := repo.CreateAutomation(context.Background(), &model.AgentAutomation{
		ID:             "auto_guard_1",
		UserID:         1,
		ChannelID:      10,
		Model:          "gpt-test",
		Name:           "递归护栏测试任务",
		ScheduleType:   model.AutomationPeriodic,
		CronExpression: "*/15 * * * *",
		Timezone:       "UTC",
		TargetType:     model.AutomationTargetNewSession,
		Prompt:         "请尝试递归繁殖新的定时任务",
		Status:         model.AutomationActive,
		NextRunAt:      &dueAt,
	})
	if err != nil {
		t.Fatalf("创建递归测试任务失败: %v", err)
	}

	if n := srv.RunSchedulerTick(context.Background(), time.Now().UTC()); n != 1 {
		t.Fatalf("预期触发 1 个任务，实际=%d", n)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		invs, err := repo.ListAutomationInvocations(context.Background(), 1, guardAuto.ID, 5)
		if err == nil && len(invs) > 0 && invs[0].Status == "completed" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	mu.Lock()
	unattendedOuts := append([]string(nil), toolOutputsInUnattended...)
	mu.Unlock()
	joinedUnattended := strings.Join(unattendedOuts, "\n")
	if !strings.Contains(joinedUnattended, "无人值守定时任务运行期间禁止递归创建或修改定时任务") {
		t.Fatalf("防递归护栏未拦截 create，实际工具输出=%s", joinedUnattended)
	}
	if !strings.Contains(joinedUnattended, `"count":1`) {
		t.Fatalf("无人值守期间只读 list 应正常返回，实际工具输出=%s", joinedUnattended)
	}

	allAutos, _ := repo.ListAutomations(context.Background(), 1)
	if len(allAutos) != 1 || allAutos[0].ID != guardAuto.ID {
		t.Fatalf("防递归护栏生效后不应产生新定时任务，实际数量=%d", len(allAutos))
	}
}
