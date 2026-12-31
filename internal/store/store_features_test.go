package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

func TestUserFilesCRUDAndIsolation(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	u1, err := st.CreateUser(ctx, "file-u1", "h1", model.RoleUser, model.StatusActive, 2)
	if err != nil {
		t.Fatalf("创建用户 u1 失败: %v", err)
	}
	u2, err := st.CreateUser(ctx, "file-u2", "h2", model.RoleUser, model.StatusActive, 2)
	if err != nil {
		t.Fatalf("创建用户 u2 失败: %v", err)
	}

	t1 := time.Now().UTC().Add(-2 * time.Minute)
	t2 := time.Now().UTC().Add(-1 * time.Minute)

	f1, err := st.CreateUserFile(ctx, &model.UserFile{
		ID:          "file-001",
		UserID:      u1.ID,
		Filename:    "report.csv",
		Purpose:     "assistants",
		Bytes:       1024,
		StoragePath: "/data/files/file-001",
		CreatedAt:   t1,
	})
	if err != nil {
		t.Fatalf("创建文件 f1 失败: %v", err)
	}
	if f1.ID != "file-001" || f1.StoragePath != "/data/files/file-001" {
		t.Fatalf("创建文件 f1 返回异常: %+v", f1)
	}

	// 同 ID 冲突应返回 ErrAlreadyExists
	if _, err := st.CreateUserFile(ctx, &model.UserFile{
		ID:          "file-001",
		UserID:      u1.ID,
		Filename:    "dup.csv",
		Purpose:     "assistants",
		Bytes:       10,
		StoragePath: "/data/files/dup",
	}); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("期望重复文件 ID 返回 ErrAlreadyExists，实际: %v", err)
	}

	if _, err := st.CreateUserFile(ctx, &model.UserFile{
		ID:          "file-002",
		UserID:      u1.ID,
		Filename:    "chart.png",
		Purpose:     "vision",
		Bytes:       2048,
		StoragePath: "/data/files/file-002",
		CreatedAt:   t2,
	}); err != nil {
		t.Fatalf("创建文件 f2 失败: %v", err)
	}

	// 校验按 created_at DESC 排序
	list, err := st.ListUserFiles(ctx, u1.ID)
	if err != nil {
		t.Fatalf("查询文件列表失败: %v", err)
	}
	if len(list) != 2 || list[0].ID != "file-002" || list[1].ID != "file-001" {
		t.Fatalf("期望按 created_at DESC 排序，实际: %+v", list)
	}

	// 校验用户隔离
	if _, err := st.GetUserFile(ctx, u2.ID, "file-001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望跨用户 GetUserFile 返回 ErrNotFound，实际: %v", err)
	}
	if _, err := st.DeleteUserFile(ctx, u2.ID, "file-001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望跨用户 DeleteUserFile 返回 ErrNotFound，实际: %v", err)
	}

	// 正常删除并返回原记录供磁盘清理
	deleted, err := st.DeleteUserFile(ctx, u1.ID, "file-001")
	if err != nil {
		t.Fatalf("删除文件 f1 失败: %v", err)
	}
	if deleted.StoragePath != "/data/files/file-001" || deleted.Filename != "report.csv" {
		t.Fatalf("删除返回的文件元数据不符合预期: %+v", deleted)
	}
	if _, err := st.GetUserFile(ctx, u1.ID, "file-001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望删除后查询返回 ErrNotFound，实际: %v", err)
	}
}

func TestSkillsCRUDAndUniqueNameConflict(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	u1, err := st.CreateUser(ctx, "skill-u1", "h1", model.RoleUser, model.StatusActive, 2)
	if err != nil {
		t.Fatalf("创建用户 u1 失败: %v", err)
	}
	u2, err := st.CreateUser(ctx, "skill-u2", "h2", model.RoleUser, model.StatusActive, 2)
	if err != nil {
		t.Fatalf("创建用户 u2 失败: %v", err)
	}

	sB, err := st.CreateSkill(ctx, &model.Skill{
		ID:          "sk-b",
		UserID:      u1.ID,
		Name:        "zebra-tool",
		Description: "斑马技能",
		Content:     "# Zebra",
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("创建技能 sk-b 失败: %v", err)
	}
	if !sB.Enabled || sB.Name != "zebra-tool" {
		t.Fatalf("创建技能返回异常: %+v", sB)
	}

	// 同用户重名冲突必须返回 ErrAlreadyExists
	if _, err := st.CreateSkill(ctx, &model.Skill{
		ID:          "sk-dup",
		UserID:      u1.ID,
		Name:        "zebra-tool",
		Description: "重复名称",
		Content:     "# Dup",
		Enabled:     true,
	}); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("期望同用户重名技能返回 ErrAlreadyExists，实际: %v", err)
	}

	// 不同用户允许同名技能
	if _, err := st.CreateSkill(ctx, &model.Skill{
		ID:          "sk-u2",
		UserID:      u2.ID,
		Name:        "zebra-tool",
		Description: "u2 同名技能",
		Content:     "# U2",
		Enabled:     true,
	}); err != nil {
		t.Fatalf("不同用户应允许创建同名技能，实际错误: %v", err)
	}

	if _, err := st.CreateSkill(ctx, &model.Skill{
		ID:          "sk-a",
		UserID:      u1.ID,
		Name:        "alpha-tool",
		Description: "阿尔法技能",
		Content:     "# Alpha",
		Enabled:     false,
	}); err != nil {
		t.Fatalf("创建技能 sk-a 失败: %v", err)
	}

	// 校验按 name ASC 排序
	skills, err := st.ListSkills(ctx, u1.ID)
	if err != nil {
		t.Fatalf("查询技能列表失败: %v", err)
	}
	if len(skills) != 2 || skills[0].Name != "alpha-tool" || skills[1].Name != "zebra-tool" {
		t.Fatalf("期望按 name ASC 排序，实际: %+v", skills)
	}
	if skills[0].Enabled || !skills[1].Enabled {
		t.Fatalf("技能 enabled 状态不符合预期: %+v", skills)
	}

	// 更新技能改名为已存在名称应返回 ErrAlreadyExists
	if _, err := st.UpdateSkill(ctx, &model.Skill{
		ID:          "sk-a",
		UserID:      u1.ID,
		Name:        "zebra-tool",
		Description: "冲突",
		Content:     "# Conflict",
		Enabled:     true,
	}); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("期望更新重名返回 ErrAlreadyExists，实际: %v", err)
	}

	// 跨用户更新应返回 ErrNotFound
	if _, err := st.UpdateSkill(ctx, &model.Skill{
		ID:          "sk-a",
		UserID:      u2.ID,
		Name:        "hijack",
		Description: "越权",
		Content:     "# Hijack",
		Enabled:     true,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望跨用户更新返回 ErrNotFound，实际: %v", err)
	}

	// 正常更新
	updated, err := st.UpdateSkill(ctx, &model.Skill{
		ID:          "sk-a",
		UserID:      u1.ID,
		Name:        "alpha-v2",
		Description: "升级版",
		Content:     "# Alpha v2",
		Enabled:     true,
	})
	if err != nil {
		t.Fatalf("更新技能失败: %v", err)
	}
	if updated.Name != "alpha-v2" || !updated.Enabled || updated.Content != "# Alpha v2" {
		t.Fatalf("更新后技能字段不符合预期: %+v", updated)
	}

	// 删除技能及归属校验
	if err := st.DeleteSkill(ctx, u2.ID, "sk-a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望跨用户删除技能返回 ErrNotFound，实际: %v", err)
	}
	if err := st.DeleteSkill(ctx, u1.ID, "sk-a"); err != nil {
		t.Fatalf("删除技能失败: %v", err)
	}
	if _, err := st.GetSkill(ctx, u1.ID, "sk-a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望删除后查询返回 ErrNotFound，实际: %v", err)
	}
}

func TestAgentProfilesAndGatewayKeyBinding(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	u1, err := st.CreateUser(ctx, "agent-u1", "h1", model.RoleUser, model.StatusActive, 2)
	if err != nil {
		t.Fatalf("创建用户 u1 失败: %v", err)
	}
	u2, err := st.CreateUser(ctx, "agent-u2", "h2", model.RoleUser, model.StatusActive, 2)
	if err != nil {
		t.Fatalf("创建用户 u2 失败: %v", err)
	}

	ch1, err := st.CreateUpstreamChannel(ctx, &model.UpstreamChannel{
		UserID:          u1.ID,
		Name:            "OpenAI",
		BaseURL:         "https://api.openai.com/v1",
		EncryptedAPIKey: "enc-key",
		MaskedAPIKey:    "sk-***1234",
		DefaultModel:    "gpt-4.1",
	})
	if err != nil {
		t.Fatalf("创建上游渠道失败: %v", err)
	}

	t1 := time.Now().UTC().Add(-2 * time.Minute)
	t2 := time.Now().UTC().Add(-1 * time.Minute)

	ag1, err := st.CreateAgentProfile(ctx, &model.AgentProfile{
		ID:               "ag-001",
		UserID:           u1.ID,
		Name:             "代码审计助手",
		Description:      "负责安全审计",
		Model:            "gpt-4.1",
		Instructions:     "你是审计专家",
		SkillIDs:         []string{"sk-1", "sk-2"},
		EncryptedEnvJSON: "cipher-env-json",
		EnvKeys:          []string{"GITHUB_TOKEN", "LOG_LEVEL"},
		CreatedAt:        t1,
	})
	if err != nil {
		t.Fatalf("创建 Agent 蓝图 ag1 失败: %v", err)
	}
	if len(ag1.SkillIDs) != 2 || len(ag1.EnvKeys) != 2 {
		t.Fatalf("Agent 蓝图数组字段异常: %+v", ag1)
	}

	if _, err := st.CreateAgentProfile(ctx, &model.AgentProfile{
		ID:        "ag-002",
		UserID:    u1.ID,
		Name:      "数据分析助手",
		Model:     "gpt-4.1-mini",
		CreatedAt: t2,
	}); err != nil {
		t.Fatalf("创建 Agent 蓝图 ag2 失败: %v", err)
	}

	// 列表按 created_at DESC 排序，且空切片保持非 nil
	agents, err := st.ListAgentProfiles(ctx, u1.ID)
	if err != nil {
		t.Fatalf("查询 Agent 蓝图列表失败: %v", err)
	}
	if len(agents) != 2 || agents[0].ID != "ag-002" || agents[1].ID != "ag-001" {
		t.Fatalf("期望按 created_at DESC 排序，实际: %+v", agents)
	}
	if agents[0].SkillIDs == nil || agents[0].EnvKeys == nil {
		t.Fatalf("空数组字段不应为 nil: %+v", agents[0])
	}

	// 更新 Agent 蓝图与越权校验
	if _, err := st.UpdateAgentProfile(ctx, &model.AgentProfile{
		ID:     "ag-001",
		UserID: u2.ID,
		Name:   "越权更新",
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望跨用户更新 Agent 蓝图返回 ErrNotFound，实际: %v", err)
	}
	updatedAg, err := st.UpdateAgentProfile(ctx, &model.AgentProfile{
		ID:               "ag-001",
		UserID:           u1.ID,
		Name:             "安全审计专家",
		Description:      "升级描述",
		Model:            "o3",
		Instructions:     "深度审计",
		SkillIDs:         []string{"sk-1"},
		EncryptedEnvJSON: "cipher-env-v2",
		EnvKeys:          []string{"GITHUB_TOKEN"},
	})
	if err != nil {
		t.Fatalf("更新 Agent 蓝图失败: %v", err)
	}
	if updatedAg.Name != "安全审计专家" || updatedAg.Model != "o3" || len(updatedAg.SkillIDs) != 1 {
		t.Fatalf("更新后 Agent 蓝图字段不符合预期: %+v", updatedAg)
	}

	// 签发绑定 AgentID 的网关 Key
	gk, err := st.CreateGatewayKey(ctx, &model.GatewayKey{
		UserID:    u1.ID,
		ChannelID: ch1.ID,
		AgentID:   "ag-001",
		Name:      "审计专用 Key",
		KeyPrefix: "ek_audit",
		KeyHash:   "hash-audit-001",
	})
	if err != nil {
		t.Fatalf("创建绑定 Agent 的网关 Key 失败: %v", err)
	}
	if gk.AgentID != "ag-001" || gk.AgentName != "安全审计专家" {
		t.Fatalf("创建网关 Key 应带出 AgentID 与 AgentName，实际: %+v", gk)
	}

	// GetGatewayKeyByID 与用户隔离校验
	gotKey, err := st.GetGatewayKeyByID(ctx, u1.ID, gk.ID)
	if err != nil {
		t.Fatalf("按 ID 查询网关 Key 失败: %v", err)
	}
	if gotKey.AgentID != "ag-001" || gotKey.AgentName != "安全审计专家" || gotKey.ChannelName != "OpenAI" {
		t.Fatalf("GetGatewayKeyByID 返回字段异常: %+v", gotKey)
	}
	if _, err := st.GetGatewayKeyByID(ctx, u2.ID, gk.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望跨用户 GetGatewayKeyByID 返回 ErrNotFound，实际: %v", err)
	}

	// ListGatewayKeys 应通过 LEFT JOIN 带出 AgentID 与 AgentName
	keyList, err := st.ListGatewayKeys(ctx, u1.ID)
	if err != nil || len(keyList) != 1 {
		t.Fatalf("查询网关 Key 列表异常: list=%+v, err=%v", keyList, err)
	}
	if keyList[0].AgentID != "ag-001" || keyList[0].AgentName != "安全审计专家" {
		t.Fatalf("ListGatewayKeys 未正确关联 Agent 信息: %+v", keyList[0])
	}

	// 删除 Agent 后，关联的网关 Key 应自动清空 agent_id
	if err := st.DeleteAgentProfile(ctx, u2.ID, "ag-001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望跨用户删除 Agent 返回 ErrNotFound，实际: %v", err)
	}
	if err := st.DeleteAgentProfile(ctx, u1.ID, "ag-001"); err != nil {
		t.Fatalf("删除 Agent 蓝图失败: %v", err)
	}

	afterDeleteKey, err := st.GetGatewayKeyByID(ctx, u1.ID, gk.ID)
	if err != nil {
		t.Fatalf("删除 Agent 后查询网关 Key 失败: %v", err)
	}
	if afterDeleteKey.AgentID != "" || afterDeleteKey.AgentName != "" {
		t.Fatalf("删除 Agent 后应自动解绑网关 Key，实际: %+v", afterDeleteKey)
	}
}

func TestResponseRecordStatusAndErrorText(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	u1, err := st.CreateUser(ctx, "resp-u1", "h1", model.RoleUser, model.StatusActive, 2)
	if err != nil {
		t.Fatalf("创建用户失败: %v", err)
	}

	// 未显式指定 Status 时默认为 completed
	if err := st.SaveResponseRecord(ctx, &model.ResponseRecord{
		ResponseID:      "resp-default",
		UserID:          u1.ID,
		ChannelID:       1,
		SandboxID:       "sb-resp",
		Model:           "gpt-4.1",
		HistoryMessages: []model.ChatMessage{{Role: "user", Content: json.RawMessage(`"hi"`)}},
		ResponseJSON:    []byte(`{"id":"resp-default"}`),
	}); err != nil {
		t.Fatalf("保存默认状态 ResponseRecord 失败: %v", err)
	}
	gotDefault, err := st.GetResponseRecord(ctx, u1.ID, "resp-default")
	if err != nil {
		t.Fatalf("读取默认状态 ResponseRecord 失败: %v", err)
	}
	if gotDefault.Status != "completed" || gotDefault.ErrorText != "" {
		t.Fatalf("期望默认状态 completed 且无错误文本，实际: %+v", gotDefault)
	}

	// 异步任务先落盘 in_progress，再更新为 failed 并记录 ErrorText
	if err := st.SaveResponseRecord(ctx, &model.ResponseRecord{
		ResponseID:   "resp-bg",
		UserID:       u1.ID,
		ChannelID:    1,
		SandboxID:    "sb-resp",
		Model:        "gpt-4.1",
		Status:       "in_progress",
		ResponseJSON: []byte(`{"id":"resp-bg","status":"in_progress"}`),
	}); err != nil {
		t.Fatalf("保存 in_progress ResponseRecord 失败: %v", err)
	}
	gotInProg, err := st.GetResponseRecord(ctx, u1.ID, "resp-bg")
	if err != nil || gotInProg.Status != "in_progress" {
		t.Fatalf("读取 in_progress 记录异常: rec=%+v, err=%v", gotInProg, err)
	}

	if err := st.SaveResponseRecord(ctx, &model.ResponseRecord{
		ResponseID:   "resp-bg",
		UserID:       u1.ID,
		ChannelID:    1,
		SandboxID:    "sb-resp",
		Model:        "gpt-4.1",
		Status:       "failed",
		ErrorText:    "upstream timeout",
		ResponseJSON: []byte(`{"id":"resp-bg","status":"failed"}`),
	}); err != nil {
		t.Fatalf("更新 failed ResponseRecord 失败: %v", err)
	}
	gotFailed, err := st.GetResponseRecord(ctx, u1.ID, "resp-bg")
	if err != nil {
		t.Fatalf("读取 failed ResponseRecord 失败: %v", err)
	}
	if gotFailed.Status != "failed" || gotFailed.ErrorText != "upstream timeout" {
		t.Fatalf("更新后的状态与错误文本不符合预期: %+v", gotFailed)
	}
}

func TestAgentSessionsEventsCursorAndPrune(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	u1, err := st.CreateUser(ctx, "sess-u1", "h1", model.RoleUser, model.StatusActive, 2)
	if err != nil {
		t.Fatalf("创建用户 u1 失败: %v", err)
	}
	u2, err := st.CreateUser(ctx, "sess-u2", "h2", model.RoleUser, model.StatusActive, 2)
	if err != nil {
		t.Fatalf("创建用户 u2 失败: %v", err)
	}

	now := time.Now().UTC()
	oldTime := now.Add(-48 * time.Hour)

	sess1, err := st.CreateAgentSession(ctx, &model.AgentSession{
		ID:           "sess-001",
		UserID:       u1.ID,
		ChannelID:    10,
		AgentID:      "ag-1",
		SandboxID:    "sb-1",
		Model:        "gpt-4.1",
		Instructions: "保持简洁",
		Title:        "会话一",
		Status:       model.SessionRunning,
		Messages:     []model.ChatMessage{{Role: "user", Content: json.RawMessage(`"hello"`)}},
		CreatedAt:    oldTime,
		UpdatedAt:    oldTime,
	})
	if err != nil {
		t.Fatalf("创建 sess-001 失败: %v", err)
	}
	if sess1.LastSeq != 0 || sess1.Status != model.SessionRunning {
		t.Fatalf("sess-001 初始状态异常: %+v", sess1)
	}

	// 并发追加事件，验证事务内 seq 严格单调递增无冲突
	const totalEvents = 7
	var wg sync.WaitGroup
	errCh := make(chan error, totalEvents)
	for i := 0; i < totalEvents; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := []byte(fmt.Sprintf(`{"idx":%d}`, idx))
			ev, err := st.AppendAgentSessionEvent(ctx, "sess-001", "turn-1", "delta", payload)
			if err != nil {
				errCh <- err
				return
			}
			if ev.Seq <= 0 {
				errCh <- fmt.Errorf("期望正整数 seq，实际 %d", ev.Seq)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("并发追加会话事件失败: %v", err)
	}

	// 对不存在的会话追加事件返回 ErrNotFound
	if _, err := st.AppendAgentSessionEvent(ctx, "sess-missing", "turn-1", "delta", []byte(`{}`)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望不存在会话追加事件返回 ErrNotFound，实际: %v", err)
	}

	// 校验游标分页：limit=3 逐页拉取全部 7 条事件
	page1, err := st.ListAgentSessionEventsAfter(ctx, "sess-001", 0, 3)
	if err != nil || len(page1) != 3 {
		t.Fatalf("第 1 页游标查询异常: len=%d, err=%v", len(page1), err)
	}
	if page1[0].Seq != 1 || page1[1].Seq != 2 || page1[2].Seq != 3 {
		t.Fatalf("第 1 页事件序号不连续: %+v", page1)
	}

	page2, err := st.ListAgentSessionEventsAfter(ctx, "sess-001", page1[len(page1)-1].Seq, 3)
	if err != nil || len(page2) != 3 {
		t.Fatalf("第 2 页游标查询异常: len=%d, err=%v", len(page2), err)
	}
	if page2[0].Seq != 4 || page2[1].Seq != 5 || page2[2].Seq != 6 {
		t.Fatalf("第 2 页事件序号不连续: %+v", page2)
	}

	// limit<=0 时采用默认 500，拉取剩余 1 条
	page3, err := st.ListAgentSessionEventsAfter(ctx, "sess-001", page2[len(page2)-1].Seq, 0)
	if err != nil || len(page3) != 1 || page3[0].Seq != 7 {
		t.Fatalf("第 3 页游标查询异常: page3=%+v, err=%v", page3, err)
	}

	// UpdateAgentSession 更新状态与消息时不应覆写/回退 last_seq
	if err := st.UpdateAgentSession(ctx, &model.AgentSession{
		ID:        "sess-001",
		UserID:    u1.ID,
		ChannelID: 10,
		AgentID:   "ag-1",
		SandboxID: "sb-1",
		Model:     "gpt-4.1",
		Title:     "会话一（进行中）",
		Status:    model.SessionRunning,
		Messages: []model.ChatMessage{
			{Role: "user", Content: json.RawMessage(`"hello"`)},
			{Role: "assistant", Content: json.RawMessage(`"world"`)},
		},
		LastSeq:   0, // 故意传入旧值 0，验证不会覆盖数据库中的 7
		UpdatedAt: oldTime,
	}); err != nil {
		t.Fatalf("更新 sess-001 失败: %v", err)
	}
	gotSess1, err := st.GetAgentSession(ctx, u1.ID, "sess-001")
	if err != nil {
		t.Fatalf("查询 sess-001 失败: %v", err)
	}
	if gotSess1.LastSeq != totalEvents || gotSess1.Title != "会话一（进行中）" || len(gotSess1.Messages) != 2 {
		t.Fatalf("更新后 sess-001 字段异常: %+v", gotSess1)
	}

	// 跨用户访问与更新隔离
	if _, err := st.GetAgentSession(ctx, u2.ID, "sess-001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望跨用户 GetAgentSession 返回 ErrNotFound，实际: %v", err)
	}
	if err := st.UpdateAgentSession(ctx, &model.AgentSession{
		ID:     "sess-001",
		UserID: u2.ID,
		Status: model.SessionFailed,
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望跨用户 UpdateAgentSession 返回 ErrNotFound，实际: %v", err)
	}

	// 创建一条已过期的已完成会话（应被 Prune 清理）与一条近期会话（应保留且排在最前）
	if _, err := st.CreateAgentSession(ctx, &model.AgentSession{
		ID:        "sess-stale-done",
		UserID:    u1.ID,
		ChannelID: 10,
		Model:     "gpt-4.1",
		Title:     "过期已完成会话",
		Status:    model.SessionCompleted,
		CreatedAt: oldTime,
		UpdatedAt: oldTime,
	}); err != nil {
		t.Fatalf("创建过期会话失败: %v", err)
	}
	if _, err := st.AppendAgentSessionEvent(ctx, "sess-stale-done", "t1", "done", []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("给过期会话追加事件失败: %v", err)
	}
	// 将过期会话的 updated_at 调回 oldTime，以便测试 Prune 清理
	if err := st.UpdateAgentSession(ctx, &model.AgentSession{
		ID:        "sess-stale-done",
		UserID:    u1.ID,
		ChannelID: 10,
		Model:     "gpt-4.1",
		Title:     "过期已完成会话",
		Status:    model.SessionCompleted,
		UpdatedAt: oldTime,
	}); err != nil {
		t.Fatalf("回设过期会话时间失败: %v", err)
	}

	if _, err := st.CreateAgentSession(ctx, &model.AgentSession{
		ID:        "sess-recent",
		UserID:    u1.ID,
		ChannelID: 10,
		Model:     "gpt-4.1",
		Title:     "最新会话",
		Status:    model.SessionIdle,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("创建近期会话失败: %v", err)
	}

	// ListAgentSessions 按 updated_at DESC 排序
	sessions, err := st.ListAgentSessions(ctx, u1.ID)
	if err != nil || len(sessions) != 3 {
		t.Fatalf("查询会话列表异常: len=%d, err=%v", len(sessions), err)
	}
	if sessions[0].ID != "sess-recent" {
		t.Fatalf("期望最新会话排在首位，实际: %+v", sessions)
	}

	// 执行 PruneExpiredData：过期已完成会话及其事件应被级联清理，running 会话和近期会话保留
	if err := st.PruneExpiredData(ctx, now, now.Add(-24*time.Hour)); err != nil {
		t.Fatalf("执行 PruneExpiredData 失败: %v", err)
	}
	if _, err := st.GetAgentSession(ctx, u1.ID, "sess-stale-done"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望过期已完成会话被清理，实际: %v", err)
	}
	staleEvents, err := st.ListAgentSessionEventsAfter(ctx, "sess-stale-done", 0, 10)
	if err != nil || len(staleEvents) != 0 {
		t.Fatalf("期望过期会话事件被外键级联清理，实际: events=%+v, err=%v", staleEvents, err)
	}
	if _, err := st.GetAgentSession(ctx, u1.ID, "sess-001"); err != nil {
		t.Fatalf("running 状态会话不应被 Prune 清理: %v", err)
	}
	if _, err := st.GetAgentSession(ctx, u1.ID, "sess-recent"); err != nil {
		t.Fatalf("近期会话不应被 Prune 清理: %v", err)
	}

	// DeleteAgentSession 校验归属并级联删除事件
	if err := st.DeleteAgentSession(ctx, u2.ID, "sess-001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望跨用户删除会话返回 ErrNotFound，实际: %v", err)
	}
	if err := st.DeleteAgentSession(ctx, u1.ID, "sess-001"); err != nil {
		t.Fatalf("删除 sess-001 失败: %v", err)
	}
	afterDelEvents, err := st.ListAgentSessionEventsAfter(ctx, "sess-001", 0, 10)
	if err != nil || len(afterDelEvents) != 0 {
		t.Fatalf("期望删除会话后事件级联清空，实际: events=%+v, err=%v", afterDelEvents, err)
	}
}

func TestSQLiteLegacySchemaMigration(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "legacy.db")

	// 构造不含 agent_id / status / error_text 列的旧版数据库文件
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("打开旧版 SQLite 文件失败: %v", err)
	}
	legacyDDL := []string{
		`CREATE TABLE users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL,
			status TEXT NOT NULL,
			invite_code TEXT NOT NULL DEFAULT '',
			max_concurrent_sandboxes INTEGER NOT NULL,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);`,
		`CREATE TABLE upstream_channels (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			name TEXT NOT NULL,
			base_url TEXT NOT NULL,
			encrypted_api_key TEXT NOT NULL,
			masked_api_key TEXT NOT NULL,
			default_model TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		);`,
		`CREATE TABLE gateway_keys (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			channel_id INTEGER NOT NULL,
			name TEXT NOT NULL,
			key_prefix TEXT NOT NULL,
			key_hash TEXT NOT NULL UNIQUE,
			last_used_at INTEGER,
			created_at INTEGER NOT NULL
		);`,
		`CREATE TABLE response_records (
			response_id TEXT PRIMARY KEY,
			previous_response_id TEXT NOT NULL DEFAULT '',
			user_id INTEGER NOT NULL,
			channel_id INTEGER NOT NULL,
			sandbox_id TEXT NOT NULL,
			model TEXT NOT NULL DEFAULT '',
			history_messages_json TEXT NOT NULL,
			response_json BLOB NOT NULL,
			created_at INTEGER NOT NULL
		);`,
	}
	for _, stmt := range legacyDDL {
		if _, err := rawDB.Exec(stmt); err != nil {
			_ = rawDB.Close()
			t.Fatalf("构造旧版表结构失败: %v", err)
		}
	}
	_ = rawDB.Close()

	// 通过 NewSQLiteStore 打开旧库，应幂等补齐缺失列并支持全部新读写
	st, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("旧版数据库热升级打开失败: %v", err)
	}
	defer func() { _ = st.Close() }()

	u, err := st.CreateUser(ctx, "legacy-u", "h", model.RoleUser, model.StatusActive, 1)
	if err != nil {
		t.Fatalf("升级后创建用户失败: %v", err)
	}
	ch, err := st.CreateUpstreamChannel(ctx, &model.UpstreamChannel{
		UserID: u.ID, Name: "ch", BaseURL: "https://example.com/v1", EncryptedAPIKey: "e", MaskedAPIKey: "m",
	})
	if err != nil {
		t.Fatalf("升级后创建渠道失败: %v", err)
	}
	gk, err := st.CreateGatewayKey(ctx, &model.GatewayKey{
		UserID: u.ID, ChannelID: ch.ID, AgentID: "ag-legacy", Name: "k", KeyPrefix: "ek_l", KeyHash: "hash-l",
	})
	if err != nil || gk.AgentID != "ag-legacy" {
		t.Fatalf("升级后写入 gateway_keys.agent_id 失败: gk=%+v, err=%v", gk, err)
	}
	if err := st.SaveResponseRecord(ctx, &model.ResponseRecord{
		ResponseID: "resp-legacy", UserID: u.ID, ChannelID: ch.ID, SandboxID: "sb-l",
		Model: "gpt-4.1", Status: "failed", ErrorText: "boom",
	}); err != nil {
		t.Fatalf("升级后写入 response_records 新列失败: %v", err)
	}
	rec, err := st.GetResponseRecord(ctx, u.ID, "resp-legacy")
	if err != nil || rec.Status != "failed" || rec.ErrorText != "boom" {
		t.Fatalf("升级后读取 response_records 新列失败: rec=%+v, err=%v", rec, err)
	}
}
