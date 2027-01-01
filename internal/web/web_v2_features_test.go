package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

func TestSharedChannelProtocolAndKeyLimitsV2(t *testing.T) {
	env := newTestEnv(t)
	aliceID, aliceCookie, bobID, bobCookie := registerTwoUsersForTest(t, env)

	// 1. 普通用户不能设置公共共享渠道
	forbidRR := env.doJSON(t, http.MethodPost, "/api/channels", map[string]any{
		"name":                     "Bob非法共享",
		"protocol":                 "anthropic",
		"base_url":                 "https://api.anthropic.com",
		"api_key":                  "sk-ant-bob-secret-123456",
		"default_model":            "claude-sonnet-4-5",
		"is_shared":                true,
		"shared_daily_token_limit": 100000,
	}, bobCookie, true)
	if forbidRR.Code != http.StatusForbidden {
		t.Fatalf("普通成员设置公共共享渠道期望 403，实际 %d: %s", forbidRR.Code, forbidRR.Body.String())
	}

	// 2. 管理员创建 Anthropic 协议的公共共享渠道
	createChRR := env.doJSON(t, http.MethodPost, "/api/channels", map[string]any{
		"name":                     "全站共享 Claude",
		"protocol":                 "anthropic",
		"base_url":                 "https://api.anthropic.com",
		"api_key":                  "sk-ant-admin-super-secret-9999",
		"default_model":            "claude-sonnet-4-5",
		"is_shared":                true,
		"shared_daily_token_limit": 500000,
	}, aliceCookie, true)
	if createChRR.Code != http.StatusCreated {
		t.Fatalf("管理员创建公共共享渠道失败: %d %s", createChRR.Code, createChRR.Body.String())
	}
	var chCreated struct {
		Channel model.UpstreamChannel `json:"channel"`
	}
	_ = json.Unmarshal(createChRR.Body.Bytes(), &chCreated)
	if chCreated.Channel.Protocol != "anthropic" || !chCreated.Channel.IsShared || chCreated.Channel.SharedDailyTokenLimit != 500000 {
		t.Fatalf("创建共享渠道字段异常: %+v", chCreated.Channel)
	}

	// 管理员提交非法协议或负数限额应返回 400
	badProtoRR := env.doJSON(t, http.MethodPut, fmt.Sprintf("/api/channels/%d", chCreated.Channel.ID), map[string]any{
		"name":      "全站共享 Claude",
		"protocol":  "invalid_proto",
		"base_url":  "https://api.anthropic.com",
		"is_shared": true,
	}, aliceCookie, true)
	if badProtoRR.Code != http.StatusBadRequest {
		t.Fatalf("非法协议期望 400，实际 %d", badProtoRR.Code)
	}

	// 3. 普通成员 GET /api/channels 看到脱敏后的 shared_channels（绝不泄露 BaseURL 与原密钥掩码）
	bobChRR := env.doJSON(t, http.MethodGet, "/api/channels", nil, bobCookie, false)
	if bobChRR.Code != http.StatusOK {
		t.Fatalf("Bob 查询渠道列表失败: %d %s", bobChRR.Code, bobChRR.Body.String())
	}
	var bobChResp struct {
		Channels       []model.UpstreamChannel `json:"channels"`
		SharedChannels []model.UpstreamChannel `json:"shared_channels"`
	}
	_ = json.Unmarshal(bobChRR.Body.Bytes(), &bobChResp)
	if len(bobChResp.Channels) != 0 {
		t.Fatalf("Bob 个人渠道应为空，实际 %d", len(bobChResp.Channels))
	}
	if len(bobChResp.SharedChannels) != 1 {
		t.Fatalf("Bob 应可见 1 个共享渠道，实际 %d", len(bobChResp.SharedChannels))
	}
	sc := bobChResp.SharedChannels[0]
	if sc.BaseURL != "" || sc.MaskedAPIKey != "管理员公共共享" || sc.Protocol != "anthropic" || sc.SharedDailyTokenLimit != 500000 {
		t.Fatalf("共享渠道未彻底脱敏或字段缺失: %+v", sc)
	}

	// 4. 普通成员基于共享渠道签发带每日限额的 ek_ Key
	createKeyRR := env.doJSON(t, http.MethodPost, "/api/keys", map[string]any{
		"name":                "Bob 共享体验 Key",
		"channel_id":          sc.ID,
		"daily_token_limit":   120000,
		"daily_request_limit": 50,
	}, bobCookie, true)
	if createKeyRR.Code != http.StatusCreated {
		t.Fatalf("Bob 绑定共享渠道签发 Key 失败: %d %s", createKeyRR.Code, createKeyRR.Body.String())
	}
	var keyResp struct {
		Key      model.GatewayKey `json:"key"`
		PlainKey string           `json:"plain_key"`
	}
	_ = json.Unmarshal(createKeyRR.Body.Bytes(), &keyResp)
	if !strings.HasPrefix(keyResp.PlainKey, "ek_") || !keyResp.Key.ChannelIsShared || keyResp.Key.DailyTokenLimit != 120000 || keyResp.Key.DailyRequestLimit != 50 {
		t.Fatalf("签发共享渠道 Key 响应不符合预期: %+v", keyResp)
	}

	// 5. PATCH /api/keys/{id} 动态调整每日限额，且严格隔离跨用户越权修改
	patchKeyRR := env.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/keys/%d", keyResp.Key.ID), map[string]any{
		"daily_token_limit":   300000,
		"daily_request_limit": 80,
	}, bobCookie, true)
	if patchKeyRR.Code != http.StatusOK {
		t.Fatalf("修改 Key 限额失败: %d %s", patchKeyRR.Code, patchKeyRR.Body.String())
	}
	var patched struct {
		Key model.GatewayKey `json:"key"`
	}
	_ = json.Unmarshal(patchKeyRR.Body.Bytes(), &patched)
	if patched.Key.DailyTokenLimit != 300000 || patched.Key.DailyRequestLimit != 80 {
		t.Fatalf("修改后的 Key 限额不符合预期: %+v", patched.Key)
	}

	// 跨用户修改应返回 404
	crossPatchRR := env.doJSON(t, http.MethodPatch, fmt.Sprintf("/api/keys/%d", keyResp.Key.ID), map[string]any{
		"daily_token_limit": 1,
	}, aliceCookie, true)
	if crossPatchRR.Code != http.StatusNotFound {
		t.Fatalf("跨用户修改 Key 限额期望 404，实际 %d", crossPatchRR.Code)
	}

	// 6. 记录今日用量并验证 GET /api/keys 返回 today_usage 与每条 Key 消耗，同时验证管理员总览 today_usage
	today := time.Now().UTC().Format("2006-01-02")
	_ = env.repo.RecordTokenUsage(context.Background(), today, bobID, keyResp.Key.ID, sc.ID, 8000, 4400, 6)
	_ = env.repo.RecordTokenUsage(context.Background(), today, aliceID, 999, sc.ID, 10000, 5000, 3)

	listKeysRR := env.doJSON(t, http.MethodGet, "/api/keys", nil, bobCookie, false)
	if listKeysRR.Code != http.StatusOK {
		t.Fatalf("Bob 查询 Keys 失败: %d %s", listKeysRR.Code, listKeysRR.Body.String())
	}
	var listKeysResp struct {
		Keys       []model.GatewayKey      `json:"keys"`
		TodayUsage model.DailyUsageSummary `json:"today_usage"`
	}
	_ = json.Unmarshal(listKeysRR.Body.Bytes(), &listKeysResp)
	if listKeysResp.TodayUsage.TotalTokens != 12400 || listKeysResp.TodayUsage.RequestCount != 6 {
		t.Fatalf("Bob today_usage 统计不准确: %+v", listKeysResp.TodayUsage)
	}
	if len(listKeysResp.Keys) != 1 || listKeysResp.Keys[0].TodayTokens != 12400 || !listKeysResp.Keys[0].ChannelIsShared {
		t.Fatalf("Bob Key 列表用量或共享标志不准确: %+v", listKeysResp.Keys)
	}

	// 管理员总览应汇总全站 today_usage (12400 + 15000 = 27400)
	ovRR := env.doJSON(t, http.MethodGet, "/api/admin/overview", nil, aliceCookie, false)
	if ovRR.Code != http.StatusOK {
		t.Fatalf("获取管理员总览失败: %d %s", ovRR.Code, ovRR.Body.String())
	}
	var ovResp struct {
		TodayUsage model.DailyUsageSummary `json:"today_usage"`
	}
	_ = json.Unmarshal(ovRR.Body.Bytes(), &ovResp)
	if ovResp.TodayUsage.TotalTokens != 27400 || ovResp.TodayUsage.RequestCount != 9 {
		t.Fatalf("管理员总览 today_usage 汇总不准确: %+v", ovResp.TodayUsage)
	}

	// 7. 普通成员可基于管理员共享渠道创建定时任务并指定 notify_policy
	autoRR := env.doJSON(t, http.MethodPost, "/api/automations", map[string]any{
		"name":          "共享渠道日报",
		"channel_id":    sc.ID,
		"type":          "periodic",
		"expression":    "0 9 * * *",
		"timezone":      "Asia/Shanghai",
		"prompt":        "生成每日摘要",
		"notify_policy": "on_failure",
	}, bobCookie, true)
	if autoRR.Code != http.StatusCreated {
		t.Fatalf("Bob 使用共享渠道创建定时任务失败: %d %s", autoRR.Code, autoRR.Body.String())
	}
	var autoResp struct {
		Automation model.AgentAutomation `json:"automation"`
	}
	_ = json.Unmarshal(autoRR.Body.Bytes(), &autoResp)
	if autoResp.Automation.NotifyPolicy != "on_failure" || autoResp.Automation.ChannelID != sc.ID {
		t.Fatalf("定时任务 notify_policy 或共享渠道绑定异常: %+v", autoResp.Automation)
	}

	// 更新 notify_policy
	patchAutoRR := env.doJSON(t, http.MethodPatch, "/api/automations/"+autoResp.Automation.ID, map[string]any{
		"notify_policy": "never",
	}, bobCookie, true)
	if patchAutoRR.Code != http.StatusOK {
		t.Fatalf("更新定时任务 notify_policy 失败: %d %s", patchAutoRR.Code, patchAutoRR.Body.String())
	}
	_ = json.Unmarshal(patchAutoRR.Body.Bytes(), &autoResp)
	if autoResp.Automation.NotifyPolicy != "never" {
		t.Fatalf("更新后的 notify_policy 期望 never，实际 %q", autoResp.Automation.NotifyPolicy)
	}
}

func TestSandboxFilePreviewSigning(t *testing.T) {
	env := newTestEnv(t)
	aliceID, aliceCookie, _, bobCookie := registerTwoUsersForTest(t, env)

	wsDir := t.TempDir()
	reportPath := filepath.Join(wsDir, "reports", "sales report.html")
	if err := os.MkdirAll(filepath.Dir(reportPath), 0o755); err != nil {
		t.Fatalf("创建测试目录失败: %v", err)
	}
	if err := os.WriteFile(reportPath, []byte("<h1>Sales</h1>"), 0o644); err != nil {
		t.Fatalf("写入测试文件失败: %v", err)
	}

	now := time.Now().UTC()
	sbInfo := model.SandboxInfo{
		ID:           "sbx_preview_test",
		UserID:       aliceID,
		State:        model.SandboxHot,
		WorkspaceDir: wsDir,
		DiskQuotaMB:  512,
		LastActiveAt: now,
		CreatedAt:    now,
	}
	_ = env.repo.UpsertSandbox(context.Background(), &sbInfo)
	env.sbx.items[sbInfo.ID] = sbInfo

	// 1. 合法签发预览链接并校验 HMAC 签名
	rr := env.doJSON(t, http.MethodPost, "/api/sandboxes/sbx_preview_test/files/preview", map[string]string{
		"path": "reports/sales report.html",
	}, aliceCookie, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("签发在线预览链接失败: %d %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		PreviewURL string `json:"preview_url"`
		FullURL    string `json:"full_url"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &resp)
	if !strings.HasPrefix(resp.PreviewURL, "/preview/") {
		t.Fatalf("preview_url 必须以 /preview/ 开头，实际: %q", resp.PreviewURL)
	}
	trimmed := strings.TrimPrefix(resp.PreviewURL, "/preview/")
	parts := strings.SplitN(trimmed, "/", 2)
	if len(parts) != 2 {
		t.Fatalf("preview_url 格式异常: %q", resp.PreviewURL)
	}
	unescapedRel, err := url.PathUnescape(parts[1])
	if err != nil {
		t.Fatalf("解码路径失败: %v", err)
	}
	verifiedSbx, err := env.vault.VerifyArtifact(parts[0], unescapedRel, time.Now())
	if err != nil || verifiedSbx != "sbx_preview_test" {
		t.Fatalf("预览签名校验失败: sbx=%q err=%v", verifiedSbx, err)
	}

	// 2. 目录不可预览
	dirRR := env.doJSON(t, http.MethodPost, "/api/sandboxes/sbx_preview_test/files/preview", map[string]string{
		"path": "reports",
	}, aliceCookie, true)
	if dirRR.Code != http.StatusBadRequest {
		t.Fatalf("目录预览期望 400，实际 %d", dirRR.Code)
	}

	// 3. 跨用户越权签发被 404 拦截
	crossRR := env.doJSON(t, http.MethodPost, "/api/sandboxes/sbx_preview_test/files/preview", map[string]string{
		"path": "reports/sales report.html",
	}, bobCookie, true)
	if crossRR.Code != http.StatusNotFound {
		t.Fatalf("跨用户签发预览期望 404，实际 %d", crossRR.Code)
	}

	// 4. 路径逃逸被拦截
	escapeRR := env.doJSON(t, http.MethodPost, "/api/sandboxes/sbx_preview_test/files/preview", map[string]string{
		"path": "../../etc/passwd",
	}, aliceCookie, true)
	if escapeRR.Code != http.StatusBadRequest {
		t.Fatalf("路径逃逸期望 400，实际 %d", escapeRR.Code)
	}
}

func TestNotificationChannelsCRUDAndHooks(t *testing.T) {
	env := newTestEnv(t)
	aliceID, aliceCookie, _, bobCookie := registerTwoUsersForTest(t, env)

	// 1. 拦截私网 SSRF 推送地址
	ssrfRR := env.doJSON(t, http.MethodPost, "/api/notifications", map[string]any{
		"name":     "内网探测",
		"provider": "bark",
		"config":   map[string]string{"url": "https://127.0.0.1/push"},
	}, aliceCookie, true)
	if ssrfRR.Code != http.StatusBadRequest {
		t.Fatalf("SSRF 推送地址期望 400，实际 %d: %s", ssrfRR.Code, ssrfRR.Body.String())
	}

	// 2. 创建合法 Bark 推送渠道
	createRR := env.doJSON(t, http.MethodPost, "/api/notifications", map[string]any{
		"name":       "我的 iPhone",
		"provider":   "bark",
		"config":     map[string]string{"url": "https://api.day.app/AbCdEfGhIjKlMnOp"},
		"enabled":    true,
		"on_success": true,
		"on_failure": true,
	}, aliceCookie, true)
	if createRR.Code != http.StatusCreated {
		t.Fatalf("创建 Bark 渠道失败: %d %s", createRR.Code, createRR.Body.String())
	}
	var createdResp struct {
		Notification model.NotificationChannel `json:"notification"`
	}
	_ = json.Unmarshal(createRR.Body.Bytes(), &createdResp)
	ncID := createdResp.Notification.ID
	if ncID <= 0 || createdResp.Notification.Provider != model.NotifyBark || !strings.Contains(createdResp.Notification.MaskedTarget, "api.day.app/") {
		t.Fatalf("创建的推送渠道不符合预期: %+v", createdResp.Notification)
	}

	// 3. PUT 省略 config 保留原加密配置与 masked_target
	origTarget := createdResp.Notification.MaskedTarget
	updRR := env.doJSON(t, http.MethodPut, fmt.Sprintf("/api/notifications/%d", ncID), map[string]any{
		"name":       "我的主力手机",
		"enabled":    true,
		"on_success": false,
		"on_failure": true,
	}, aliceCookie, true)
	if updRR.Code != http.StatusOK {
		t.Fatalf("更新推送渠道失败: %d %s", updRR.Code, updRR.Body.String())
	}
	var updatedResp struct {
		Notification model.NotificationChannel `json:"notification"`
	}
	_ = json.Unmarshal(updRR.Body.Bytes(), &updatedResp)
	if updatedResp.Notification.Name != "我的主力手机" || updatedResp.Notification.MaskedTarget != origTarget || updatedResp.Notification.OnSuccess {
		t.Fatalf("省略 config 更新后字段异常: %+v", updatedResp.Notification)
	}

	// 4. 未注入 tester 钩子时返回 503
	unreadyTestRR := env.doJSON(t, http.MethodPost, fmt.Sprintf("/api/notifications/%d/test", ncID), map[string]any{}, aliceCookie, true)
	if unreadyTestRR.Code != http.StatusServiceUnavailable {
		t.Fatalf("未注入 tester 钩子期望 503，实际 %d", unreadyTestRR.Code)
	}

	// 5. 注入 tester 钩子后测试成功；跨用户测试被 404 拒绝
	var testedUserID, testedChanID int64
	env.srv.SetNotificationTester(func(_ context.Context, userID, channelID int64) error {
		testedUserID = userID
		testedChanID = channelID
		if channelID == 99999 {
			return errors.New("boom")
		}
		return nil
	})
	testOKRR := env.doJSON(t, http.MethodPost, fmt.Sprintf("/api/notifications/%d/test", ncID), map[string]any{}, aliceCookie, true)
	if testOKRR.Code != http.StatusOK {
		t.Fatalf("测试推送期望 200，实际 %d: %s", testOKRR.Code, testOKRR.Body.String())
	}
	if testedUserID != aliceID || testedChanID != ncID {
		t.Fatalf("测试钩子参数异常: user=%d chan=%d", testedUserID, testedChanID)
	}

	crossTestRR := env.doJSON(t, http.MethodPost, fmt.Sprintf("/api/notifications/%d/test", ncID), map[string]any{}, bobCookie, true)
	if crossTestRR.Code != http.StatusNotFound {
		t.Fatalf("跨用户测试他人推送渠道期望 404，实际 %d", crossTestRR.Code)
	}

	// 6. 单用户最多 10 个推送渠道限制
	for i := 2; i <= maxNotificationsPerUser; i++ {
		rr := env.doJSON(t, http.MethodPost, "/api/notifications", map[string]any{
			"name":     fmt.Sprintf("Telegram #%d", i),
			"provider": "telegram",
			"config":   map[string]string{"bot_token": "123456:token", "chat_id": fmt.Sprintf("%d", 1000+i)},
		}, aliceCookie, true)
		if rr.Code != http.StatusCreated {
			t.Fatalf("创建第 %d 个推送渠道失败: %d %s", i, rr.Code, rr.Body.String())
		}
	}
	overLimitRR := env.doJSON(t, http.MethodPost, "/api/notifications", map[string]any{
		"name":     "超出上限",
		"provider": "wecom",
		"config":   map[string]string{"url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc"},
	}, aliceCookie, true)
	if overLimitRR.Code != http.StatusBadRequest {
		t.Fatalf("超出 10 个推送渠道上限期望 400，实际 %d", overLimitRR.Code)
	}

	// 7. 删除推送渠道并确认已移除
	delRR := env.doJSON(t, http.MethodDelete, fmt.Sprintf("/api/notifications/%d", ncID), nil, aliceCookie, true)
	if delRR.Code != http.StatusOK {
		t.Fatalf("删除推送渠道失败: %d %s", delRR.Code, delRR.Body.String())
	}
	listRR := env.doJSON(t, http.MethodGet, "/api/notifications", nil, aliceCookie, false)
	var listResp struct {
		Notifications []model.NotificationChannel `json:"notifications"`
	}
	_ = json.Unmarshal(listRR.Body.Bytes(), &listResp)
	if len(listResp.Notifications) != maxNotificationsPerUser-1 {
		t.Fatalf("删除后应剩余 %d 个渠道，实际 %d", maxNotificationsPerUser-1, len(listResp.Notifications))
	}
}
