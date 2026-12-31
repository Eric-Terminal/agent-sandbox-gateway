package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

func TestAutomationsAndInvocationsLifecycle(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	u1, err := st.CreateUser(ctx, "alice_auto", "hash1", model.RoleUser, model.StatusActive, 3)
	if err != nil {
		t.Fatalf("创建用户 u1 失败: %v", err)
	}
	u2, err := st.CreateUser(ctx, "bob_disabled", "hash2", model.RoleUser, model.StatusDisabled, 3)
	if err != nil {
		t.Fatalf("创建用户 u2 失败: %v", err)
	}

	ch1, err := st.CreateUpstreamChannel(ctx, &model.UpstreamChannel{
		UserID: u1.ID, Name: "OpenAI 主渠道", BaseURL: "https://api.openai.com/v1", EncryptedAPIKey: "enc1", MaskedAPIKey: "sk-***", DefaultModel: "gpt-4.1",
	})
	if err != nil {
		t.Fatalf("创建渠道 ch1 失败: %v", err)
	}
	ch2, err := st.CreateUpstreamChannel(ctx, &model.UpstreamChannel{
		UserID: u2.ID, Name: "Bob 渠道", BaseURL: "https://api.openai.com/v1", EncryptedAPIKey: "enc2", MaskedAPIKey: "sk-***", DefaultModel: "gpt-4.1",
	})
	if err != nil {
		t.Fatalf("创建渠道 ch2 失败: %v", err)
	}

	ag1, err := st.CreateAgentProfile(ctx, &model.AgentProfile{
		ID: "agt_daily", UserID: u1.ID, Name: "日报助手", Model: "gpt-4.1", Instructions: "汇总日报",
	})
	if err != nil {
		t.Fatalf("创建 Agent 失败: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	duePast := now.Add(-time.Minute)

	auto1, err := st.CreateAutomation(ctx, &model.AgentAutomation{
		ID:             "auto_1",
		UserID:         u1.ID,
		ChannelID:      ch1.ID,
		AgentID:        ag1.ID,
		Name:           "每日早报",
		ScheduleType:   model.AutomationPeriodic,
		CronExpression: "0 9 * * *",
		Timezone:       "Asia/Shanghai",
		TargetType:     model.AutomationTargetNewSession,
		Prompt:         "生成今日摘要",
		Status:         model.AutomationActive,
		NextRunAt:      &duePast,
		CreatedByTool:  true,
	})
	if err != nil {
		t.Fatalf("创建定时任务 auto1 失败: %v", err)
	}
	if auto1.ChannelName != "OpenAI 主渠道" || auto1.AgentName != "日报助手" || !auto1.CreatedByTool {
		t.Fatalf("联表字段填充异常: %+v", auto1)
	}

	// 已禁用用户的到期任务应在 ListDueAutomations 时被自动暂停且不被调度
	_, err = st.CreateAutomation(ctx, &model.AgentAutomation{
		ID:             "auto_disabled",
		UserID:         u2.ID,
		ChannelID:      ch2.ID,
		Name:           "禁用账号任务",
		ScheduleType:   model.AutomationPeriodic,
		CronExpression: "0 * * * *",
		Timezone:       "UTC",
		TargetType:     model.AutomationTargetNewSession,
		Prompt:         "不应执行",
		Status:         model.AutomationActive,
		NextRunAt:      &duePast,
	})
	if err != nil {
		t.Fatalf("创建禁用用户任务失败: %v", err)
	}

	dueList, err := st.ListDueAutomations(ctx, now, 10)
	if err != nil {
		t.Fatalf("查询到期任务失败: %v", err)
	}
	if len(dueList) != 1 || dueList[0].ID != "auto_1" {
		t.Fatalf("期望仅返回激活用户的 auto_1，实际: %+v", dueList)
	}
	pausedCheck, err := st.GetAutomation(ctx, u2.ID, "auto_disabled")
	if err != nil || pausedCheck.Status != model.AutomationPaused {
		t.Fatalf("期望禁用账号的任务被自动置为 paused，实际: %+v, err=%v", pausedCheck, err)
	}

	// 跨租户访问必须返回 ErrNotFound
	if _, err := st.GetAutomation(ctx, u2.ID, "auto_1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望跨用户读取返回 ErrNotFound，实际: %v", err)
	}

	// 写入超过 50 条执行历史，验证自动保留最新 50 条及状态更新
	for i := 1; i <= 55; i++ {
		ts := now.Add(time.Duration(i) * time.Second)
		inv, err := st.CreateAutomationInvocation(ctx, &model.AutomationInvocation{
			ID:            fmt.Sprintf("inv_%02d", i),
			AutomationID:  auto1.ID,
			UserID:        u1.ID,
			TriggerSource: "scheduled",
			Status:        "running",
			StartedAt:     ts,
		})
		if err != nil {
			t.Fatalf("创建执行记录 #%d 失败: %v", i, err)
		}
		if i == 55 {
			fin := ts.Add(2 * time.Second)
			inv.Status = "completed"
			inv.SessionID = "sess_55"
			inv.OutputPreview = "早报已生成"
			inv.FinishedAt = &fin
			if err := st.UpdateAutomationInvocation(ctx, inv); err != nil {
				t.Fatalf("更新执行记录失败: %v", err)
			}
		}
	}

	invs, err := st.ListAutomationInvocations(ctx, u1.ID, auto1.ID, 100)
	if err != nil {
		t.Fatalf("查询执行记录列表失败: %v", err)
	}
	if len(invs) != maxInvocationsPerAutomation {
		t.Fatalf("期望自动修剪保留 %d 条记录，实际 %d 条", maxInvocationsPerAutomation, len(invs))
	}
	if invs[0].ID != "inv_55" || invs[0].Status != "completed" || invs[0].OutputPreview != "早报已生成" {
		t.Fatalf("最新执行记录内容不符合预期: %+v", invs[0])
	}

	if err := st.DeleteAutomation(ctx, u1.ID, auto1.ID); err != nil {
		t.Fatalf("删除定时任务失败: %v", err)
	}
	if _, err := st.GetAutomation(ctx, u1.ID, auto1.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("已删除任务应返回 ErrNotFound，实际: %v", err)
	}
}
