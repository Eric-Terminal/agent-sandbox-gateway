package web

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/automationutil"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

// TestWebAutomationsCRUDCrossTenantAndInvoke 验证控制面 /api/automations 的 CSRF 保护、
// 跨租户渠道隔离校验、暂停/恢复重算、手动触发 /invoke（含 503/201/409）、执行历史查询与删除。
func TestWebAutomationsCRUDCrossTenantAndInvoke(t *testing.T) {
	env := newTestEnv(t)
	aliceID, aliceCookie, bobID, bobCookie := registerTwoUsersForTest(t, env)

	// 为 Alice 与 Bob 分别创建一个原 API 渠道
	chAliceRR := env.doJSON(t, http.MethodPost, "/api/channels", map[string]any{
		"name":          "Alice OpenAI",
		"base_url":      "https://api.openai.com/v1",
		"api_key":       "sk-alice-123",
		"default_model": "gpt-4o-mini",
	}, aliceCookie, true)
	if chAliceRR.Code != http.StatusCreated {
		t.Fatalf("创建 Alice 渠道失败: %d %s", chAliceRR.Code, chAliceRR.Body.String())
	}
	var chAliceResp struct {
		Channel model.UpstreamChannel `json:"channel"`
	}
	_ = json.Unmarshal(chAliceRR.Body.Bytes(), &chAliceResp)

	chBobRR := env.doJSON(t, http.MethodPost, "/api/channels", map[string]any{
		"name":          "Bob OpenAI",
		"base_url":      "https://api.openai.com/v1",
		"api_key":       "sk-bob-456",
		"default_model": "gpt-4o-mini",
	}, bobCookie, true)
	if chBobRR.Code != http.StatusCreated {
		t.Fatalf("创建 Bob 渠道失败: %d %s", chBobRR.Code, chBobRR.Body.String())
	}

	// 1. 缺少 CSRF 头创建被 403 拒绝
	noCSRF := env.doJSON(t, http.MethodPost, "/api/automations", map[string]any{
		"name":       "无 CSRF 测试",
		"channel_id": chAliceResp.Channel.ID,
		"type":       "periodic",
		"expression": "0 9 * * *",
		"timezone":   "Asia/Shanghai",
		"prompt":     "输出日报",
	}, aliceCookie, false)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("缺少 CSRF 头应返回 403，实际=%d", noCSRF.Code)
	}

	// 2. 跨租户渠道校验：Bob 试图绑定 Alice 的 channel_id 必须被拒绝
	crossTenant := env.doJSON(t, http.MethodPost, "/api/automations", map[string]any{
		"name":       "越权绑定渠道",
		"channel_id": chAliceResp.Channel.ID,
		"type":       "periodic",
		"expression": "0 9 * * *",
		"timezone":   "Asia/Shanghai",
		"prompt":     "越权测试",
	}, bobCookie, true)
	if crossTenant.Code != http.StatusBadRequest {
		t.Fatalf("跨租户绑定他人渠道应返回 400，实际=%d body=%s", crossTenant.Code, crossTenant.Body.String())
	}
	if !strings.Contains(crossTenant.Body.String(), "不存在或无权访问") {
		t.Fatalf("跨租户错误提示不符: %s", crossTenant.Body.String())
	}

	// 3. Alice 创建合法周期任务（未指定 model 时可自动继承渠道 default_model）
	createRR := env.doJSON(t, http.MethodPost, "/api/automations", map[string]any{
		"name":        "每日早报",
		"channel_id":  chAliceResp.Channel.ID,
		"type":        "periodic",
		"expression":  "*/15 * * * *",
		"timezone":    "Asia/Shanghai",
		"target_type": "new_session",
		"prompt":      "生成当日业务摘要",
	}, aliceCookie, true)
	if createRR.Code != http.StatusCreated {
		t.Fatalf("创建定时任务失败: %d %s", createRR.Code, createRR.Body.String())
	}
	var createdResp struct {
		Automation model.AgentAutomation `json:"automation"`
	}
	_ = json.Unmarshal(createRR.Body.Bytes(), &createdResp)
	autoID := createdResp.Automation.ID
	if autoID == "" || createdResp.Automation.UserID != aliceID || createdResp.Automation.NextRunAt == nil {
		t.Fatalf("创建的定时任务字段异常: %+v", createdResp.Automation)
	}

	// 4. 列表租户隔离：Alice 可见，Bob 列表为空
	aliceList := env.doJSON(t, http.MethodGet, "/api/automations", nil, aliceCookie, false)
	if aliceList.Code != http.StatusOK || !strings.Contains(aliceList.Body.String(), autoID) {
		t.Fatalf("Alice 列表应包含新建任务: %d %s", aliceList.Code, aliceList.Body.String())
	}
	bobList := env.doJSON(t, http.MethodGet, "/api/automations", nil, bobCookie, false)
	if bobList.Code != http.StatusOK || strings.Contains(bobList.Body.String(), autoID) {
		t.Fatalf("Bob 不应看到 Alice 的定时任务: %d %s", bobList.Code, bobList.Body.String())
	}

	// 5. 暂停与恢复（重算 next_run_at）
	pauseRR := env.doJSON(t, http.MethodPatch, "/api/automations/"+autoID, map[string]any{
		"status": "paused",
	}, aliceCookie, true)
	if pauseRR.Code != http.StatusOK {
		t.Fatalf("暂停任务失败: %d %s", pauseRR.Code, pauseRR.Body.String())
	}
	var pausedResp struct {
		Automation model.AgentAutomation `json:"automation"`
	}
	_ = json.Unmarshal(pauseRR.Body.Bytes(), &pausedResp)
	if pausedResp.Automation.Status != model.AutomationPaused || pausedResp.Automation.NextRunAt != nil {
		t.Fatalf("暂停后状态异常: %+v", pausedResp.Automation)
	}

	resumeRR := env.doJSON(t, http.MethodPatch, "/api/automations/"+autoID, map[string]any{
		"status": "active",
		"name":   "每日早报（已更新）",
	}, aliceCookie, true)
	if resumeRR.Code != http.StatusOK {
		t.Fatalf("恢复任务失败: %d %s", resumeRR.Code, resumeRR.Body.String())
	}
	var resumedResp struct {
		Automation model.AgentAutomation `json:"automation"`
	}
	_ = json.Unmarshal(resumeRR.Body.Bytes(), &resumedResp)
	if resumedResp.Automation.Status != model.AutomationActive || resumedResp.Automation.NextRunAt == nil || resumedResp.Automation.Name != "每日早报（已更新）" {
		t.Fatalf("恢复并编辑后状态异常: %+v", resumedResp.Automation)
	}

	// 6. 未注入触发回调时 /invoke 返回 503
	unavailRR := env.doJSON(t, http.MethodPost, "/api/automations/"+autoID+"/invoke", nil, aliceCookie, true)
	if unavailRR.Code != http.StatusServiceUnavailable {
		t.Fatalf("未配置调度器回调时应返回 503，实际=%d", unavailRR.Code)
	}

	// 7. 注入触发回调并测试 201 成功与 409 并发冲突
	isBusy := false
	env.srv.SetAutomationTrigger(func(ctx context.Context, userID int64, automationID string) (*model.AutomationInvocation, error) {
		if _, err := env.repo.GetAutomation(ctx, userID, automationID); err != nil {
			return nil, err
		}
		if isBusy {
			return nil, automationutil.ErrAlreadyRunning
		}
		now := time.Now().UTC()
		return env.repo.CreateAutomationInvocation(ctx, &model.AutomationInvocation{
			ID:            "inv_manual_01",
			AutomationID:  automationID,
			UserID:        userID,
			TriggerSource: "manual",
			Status:        "completed",
			OutputPreview: "早报已生成",
			StartedAt:     now,
			FinishedAt:    &now,
		})
	})

	invRR := env.doJSON(t, http.MethodPost, "/api/automations/"+autoID+"/invoke", nil, aliceCookie, true)
	if invRR.Code != http.StatusCreated || !strings.Contains(invRR.Body.String(), `"inv_manual_01"`) {
		t.Fatalf("手动触发失败: %d %s", invRR.Code, invRR.Body.String())
	}

	isBusy = true
	busyRR := env.doJSON(t, http.MethodPost, "/api/automations/"+autoID+"/invoke", nil, aliceCookie, true)
	if busyRR.Code != http.StatusConflict {
		t.Fatalf("任务运行中手动触发应返回 409，实际=%d body=%s", busyRR.Code, busyRR.Body.String())
	}

	// 8. 查看执行历史及跨租户隔离（Bob 访问 Alice 任务历史返回 404）
	histRR := env.doJSON(t, http.MethodGet, "/api/automations/"+autoID+"/invocations?limit=10", nil, aliceCookie, false)
	if histRR.Code != http.StatusOK || !strings.Contains(histRR.Body.String(), "早报已生成") {
		t.Fatalf("查询执行历史失败: %d %s", histRR.Code, histRR.Body.String())
	}
	bobHistRR := env.doJSON(t, http.MethodGet, "/api/automations/"+autoID+"/invocations", nil, bobCookie, false)
	if bobHistRR.Code != http.StatusNotFound {
		t.Fatalf("Bob 查询 Alice 执行历史应返回 404，实际=%d", bobHistRR.Code)
	}

	// 9. 删除及跨租户隔离（Bob 删除返回 404，Alice 删除返回 200）
	_ = bobID
	bobDelRR := env.doJSON(t, http.MethodDelete, "/api/automations/"+autoID, nil, bobCookie, true)
	if bobDelRR.Code != http.StatusNotFound {
		t.Fatalf("Bob 删除 Alice 任务应返回 404，实际=%d", bobDelRR.Code)
	}
	aliceDelRR := env.doJSON(t, http.MethodDelete, "/api/automations/"+autoID, nil, aliceCookie, true)
	if aliceDelRR.Code != http.StatusOK || !strings.Contains(aliceDelRR.Body.String(), `"ok":true`) {
		t.Fatalf("Alice 删除任务失败: %d %s", aliceDelRR.Code, aliceDelRR.Body.String())
	}
}
