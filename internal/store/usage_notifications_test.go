package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

func TestSharedChannelsTokenMeteringAndNotificationChannels(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	admin, _ := st.CreateUser(ctx, "admin_sh", "h1", model.RoleAdmin, model.StatusActive, 5)
	alice, _ := st.CreateUser(ctx, "alice_sh", "h2", model.RoleUser, model.StatusActive, 3)

	// 1. 管理员创建公共共享 Anthropic 渠道，普通成员可列出并签发绑定该公共渠道的限额 Key
	sharedCh, err := st.CreateUpstreamChannel(ctx, &model.UpstreamChannel{
		UserID:                admin.ID,
		Name:                  "公共 Claude 渠道",
		Protocol:              "anthropic",
		BaseURL:               "https://api.anthropic.com",
		EncryptedAPIKey:       "enc-claude",
		MaskedAPIKey:          "sk-ant-***",
		DefaultModel:          "claude-sonnet-4-5",
		IsShared:              true,
		SharedDailyTokenLimit: 500000,
	})
	if err != nil {
		t.Fatalf("创建共享渠道失败: %v", err)
	}
	if sharedCh.Protocol != "anthropic" || !sharedCh.IsShared {
		t.Fatalf("共享渠道属性保存异常: %+v", sharedCh)
	}

	avail, err := st.ListAvailableChannelsForUser(ctx, alice.ID)
	if err != nil || len(avail) != 1 || avail[0].ID != sharedCh.ID {
		t.Fatalf("普通成员应可见公共共享渠道，实际: %+v err=%v", avail, err)
	}
	// 普通成员不能通过仅查自有渠道的 GetUpstreamChannel 或 DeleteUpstreamChannel 越权修改管理员的共享渠道
	if _, err := st.GetUpstreamChannel(ctx, alice.ID, sharedCh.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetUpstreamChannel 不应允许非所有者读取私有元数据: %v", err)
	}
	if err := st.DeleteUpstreamChannel(ctx, alice.ID, sharedCh.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("非所有者不应能删除公共共享渠道: %v", err)
	}
	if gotAcc, err := st.GetAccessibleUpstreamChannel(ctx, alice.ID, sharedCh.ID); err != nil || gotAcc.ID != sharedCh.ID {
		t.Fatalf("GetAccessibleUpstreamChannel 应允许读取共享渠道: %v", err)
	}

	gk, err := st.CreateGatewayKey(ctx, &model.GatewayKey{
		UserID:            alice.ID,
		ChannelID:         sharedCh.ID,
		Name:              "Claude Code Key",
		KeyPrefix:         "ek_test...",
		KeyHash:           "hash_ek_shared_1",
		DailyTokenLimit:   100000,
		DailyRequestLimit: 50,
	})
	if err != nil || !gk.ChannelIsShared || gk.DailyTokenLimit != 100000 {
		t.Fatalf("普通成员绑定公共共享渠道签发 Key 失败: %+v err=%v", gk, err)
	}

	uLookup, chLookup, kid, err := st.LookupGatewayKey(ctx, "hash_ek_shared_1")
	if err != nil || uLookup.ID != alice.ID || chLookup.ID != sharedCh.ID || chLookup.Protocol != "anthropic" || kid != gk.ID {
		t.Fatalf("LookupGatewayKey 解析共享渠道 Key 失败: u=%+v ch=%+v err=%v", uLookup, chLookup, err)
	}

	// 2. Token 用量记账与每日汇总校验
	today := time.Now().UTC().Format("2006-01-02")
	if err := st.RecordTokenUsage(ctx, today, alice.ID, gk.ID, sharedCh.ID, 1200, 800, 1); err != nil {
		t.Fatalf("第一次记账失败: %v", err)
	}
	if err := st.RecordTokenUsage(ctx, today, alice.ID, gk.ID, sharedCh.ID, 300, 700, 1); err != nil {
		t.Fatalf("第二次累加记账失败: %v", err)
	}

	kTokens, kReqs, err := st.GetKeyDailyUsage(ctx, today, gk.ID)
	if err != nil || kTokens != 3000 || kReqs != 2 {
		t.Fatalf("单 Key 当日用量异常: tokens=%d reqs=%d err=%v", kTokens, kReqs, err)
	}
	shTokens, shReqs, err := st.GetUserSharedChannelDailyUsage(ctx, today, alice.ID, sharedCh.ID)
	if err != nil || shTokens != 3000 || shReqs != 2 {
		t.Fatalf("用户共享渠道当日汇总异常: tokens=%d reqs=%d err=%v", shTokens, shReqs, err)
	}
	glob, err := st.GetGlobalDailyUsage(ctx, today)
	if err != nil || glob.TotalTokens != 3000 || glob.RequestCount != 2 {
		t.Fatalf("全站当日总用量异常: %+v err=%v", glob, err)
	}

	if err := st.UpdateGatewayKeyLimits(ctx, alice.ID, gk.ID, 200000, 80); err != nil {
		t.Fatalf("更新 Key 限额失败: %v", err)
	}
	freshKey, err := st.GetGatewayKeyByID(ctx, alice.ID, gk.ID)
	if err != nil || freshKey.TodayTokens != 3000 || freshKey.TotalPromptTokens != 1500 || freshKey.TotalCompletionTokens != 1500 || freshKey.DailyTokenLimit != 200000 {
		t.Fatalf("GetGatewayKeyByID 返回的今日与累计用量不符: %+v err=%v", freshKey, err)
	}

	// 3. 主动消息推送渠道 CRUD
	nc, err := st.CreateNotificationChannel(ctx, &model.NotificationChannel{
		UserID:              alice.ID,
		Name:                "我的 Bark",
		Provider:            model.NotifyBark,
		EncryptedConfigJSON: "enc-bark-cfg",
		MaskedTarget:        "https://api.day.app/***",
		Enabled:             true,
		OnSuccess:           true,
		OnFailure:           true,
	})
	if err != nil || nc.ID <= 0 {
		t.Fatalf("创建推送渠道失败: %+v err=%v", nc, err)
	}
	nc.Name = "iPhone Bark"
	nc.EncryptedConfigJSON = "" // 留空密文应保留原密文
	nc.OnSuccess = false
	if err := st.UpdateNotificationChannel(ctx, nc); err != nil {
		t.Fatalf("更新推送渠道失败: %v", err)
	}
	gotNC, err := st.GetNotificationChannel(ctx, alice.ID, nc.ID)
	if err != nil || gotNC.Name != "iPhone Bark" || gotNC.EncryptedConfigJSON != "enc-bark-cfg" || gotNC.OnSuccess {
		t.Fatalf("更新后的推送渠道不符: %+v err=%v", gotNC, err)
	}
	if err := st.DeleteNotificationChannel(ctx, alice.ID, nc.ID); err != nil {
		t.Fatalf("删除推送渠道失败: %v", err)
	}
}
