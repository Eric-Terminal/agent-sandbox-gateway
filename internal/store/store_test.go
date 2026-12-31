package store

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

func newTestStore(t *testing.T) *SQLiteStore {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "nested", "gateway.db")
	st, err := NewSQLiteStore(dbPath)
	if err != nil {
		t.Fatalf("初始化测试 SQLiteStore 失败: %v", err)
	}
	t.Cleanup(func() {
		_ = st.Close()
	})
	return st
}

func TestUsersAndWebSessions(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	if n, err := st.CountUsers(ctx); err != nil || n != 0 {
		t.Fatalf("初始用户数应为 0，实际 n=%d, err=%v", n, err)
	}

	admin, err := st.CreateUser(ctx, "admin", "hash-admin", model.RoleAdmin, model.StatusActive, 5)
	if err != nil {
		t.Fatalf("创建管理员失败: %v", err)
	}
	if admin.ID <= 0 {
		t.Fatalf("期望返回正整数 ID，实际 %d", admin.ID)
	}

	// 同名冲突必须返回 ErrAlreadyExists
	if _, err := st.CreateUser(ctx, "admin", "hash-dup", model.RoleUser, model.StatusPending, 3); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("期望重复用户名返回 ErrAlreadyExists，实际: %v", err)
	}

	bob, err := st.CreateUser(ctx, "bob", "hash-bob", model.RoleUser, model.StatusPending, 2)
	if err != nil {
		t.Fatalf("创建普通用户失败: %v", err)
	}

	if n, err := st.CountUsers(ctx); err != nil || n != 2 {
		t.Fatalf("期望用户数为 2，实际 n=%d, err=%v", n, err)
	}

	gotByName, err := st.GetUserByUsername(ctx, "bob")
	if err != nil || gotByName.ID != bob.ID || gotByName.Status != model.StatusPending {
		t.Fatalf("按用户名查询异常: user=%+v, err=%v", gotByName, err)
	}
	if _, err := st.GetUserByUsername(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望不存在的用户返回 ErrNotFound，实际: %v", err)
	}
	if _, err := st.GetUserByID(ctx, 99999); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望不存在的用户 ID 返回 ErrNotFound，实际: %v", err)
	}

	// 审批激活并修改并发配额
	if err := st.UpdateUserStatusAndQuota(ctx, bob.ID, model.StatusActive, 6); err != nil {
		t.Fatalf("更新用户状态与配额失败: %v", err)
	}
	updatedBob, err := st.GetUserByID(ctx, bob.ID)
	if err != nil || updatedBob.Status != model.StatusActive || updatedBob.MaxConcurrentSandboxes != 6 {
		t.Fatalf("更新后的用户字段不符合预期: %+v, err=%v", updatedBob, err)
	}
	if err := st.UpdateUserStatusAndQuota(ctx, 99999, model.StatusDisabled, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望更新不存在用户返回 ErrNotFound，实际: %v", err)
	}

	// 更新用户密码哈希
	if err := st.UpdateUserPassword(ctx, bob.ID, "hash-bob-rotated"); err != nil {
		t.Fatalf("更新用户密码失败: %v", err)
	}
	pwdBob, err := st.GetUserByID(ctx, bob.ID)
	if err != nil || pwdBob.PasswordHash != "hash-bob-rotated" {
		t.Fatalf("更新后的密码哈希不符合预期: %+v, err=%v", pwdBob, err)
	}
	if err := st.UpdateUserPassword(ctx, 99999, "hash-missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望更新不存在用户密码返回 ErrNotFound，实际: %v", err)
	}

	users, err := st.ListUsers(ctx)
	if err != nil || len(users) != 2 || users[0].Username != "admin" || users[1].Username != "bob" {
		t.Fatalf("用户列表异常: %+v, err=%v", users, err)
	}

	// Web 会话创建、查询、过期与清理
	baseNow := time.Now().UTC()
	if err := st.CreateWebSession(ctx, "tok-valid", bob.ID, baseNow.Add(time.Hour)); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	if err := st.CreateWebSession(ctx, "tok-expired", bob.ID, baseNow.Add(-time.Second)); err != nil {
		t.Fatalf("创建已过期会话失败: %v", err)
	}

	sessUser, err := st.GetUserByWebSession(ctx, "tok-valid", baseNow)
	if err != nil || sessUser.ID != bob.ID {
		t.Fatalf("有效会话校验失败: user=%+v, err=%v", sessUser, err)
	}
	if _, err := st.GetUserByWebSession(ctx, "tok-expired", baseNow); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("期望过期会话返回 ErrUnauthorized，实际: %v", err)
	}
	if _, err := st.GetUserByWebSession(ctx, "tok-missing", baseNow); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("期望不存在会话返回 ErrUnauthorized，实际: %v", err)
	}

	if err := st.DeleteWebSession(ctx, "tok-valid"); err != nil {
		t.Fatalf("删除单个会话失败: %v", err)
	}
	if _, err := st.GetUserByWebSession(ctx, "tok-valid", baseNow); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("已删除会话应返回 ErrUnauthorized，实际: %v", err)
	}

	// 批量删除该用户所有会话
	_ = st.CreateWebSession(ctx, "tok-a", bob.ID, baseNow.Add(time.Hour))
	_ = st.CreateWebSession(ctx, "tok-b", bob.ID, baseNow.Add(time.Hour))
	if err := st.DeleteUserWebSessions(ctx, bob.ID); err != nil {
		t.Fatalf("批量删除用户会话失败: %v", err)
	}
	if _, err := st.GetUserByWebSession(ctx, "tok-a", baseNow); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("期望 tok-a 已失效，实际: %v", err)
	}
}

func TestChannelsGatewayKeysAndCascadeDelete(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	alice, err := st.CreateUser(ctx, "alice", "h1", model.RoleUser, model.StatusActive, 3)
	if err != nil {
		t.Fatalf("创建 alice 失败: %v", err)
	}
	bob, err := st.CreateUser(ctx, "bob", "h2", model.RoleUser, model.StatusActive, 3)
	if err != nil {
		t.Fatalf("创建 bob 失败: %v", err)
	}

	ch, err := st.CreateUpstreamChannel(ctx, &model.UpstreamChannel{
		UserID:          alice.ID,
		Name:            "OpenAI 主线",
		BaseURL:         "https://api.openai.com/v1",
		EncryptedAPIKey: "cipher-v1",
		MaskedAPIKey:    "sk-p****1111",
		DefaultModel:    "gpt-4.1",
	})
	if err != nil {
		t.Fatalf("创建上游渠道失败: %v", err)
	}

	// 跨用户访问隔离
	if _, err := st.GetUpstreamChannel(ctx, bob.ID, ch.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望跨用户获取渠道返回 ErrNotFound，实际: %v", err)
	}

	// 更新渠道：空密钥保留旧密钥
	if err := st.UpdateUpstreamChannel(ctx, &model.UpstreamChannel{
		ID:           ch.ID,
		UserID:       alice.ID,
		Name:         "OpenAI 备用",
		BaseURL:      "https://api.openai.com/v1",
		DefaultModel: "gpt-4.1-mini",
	}); err != nil {
		t.Fatalf("更新渠道失败: %v", err)
	}
	gotCh, err := st.GetUpstreamChannel(ctx, alice.ID, ch.ID)
	if err != nil || gotCh.Name != "OpenAI 备用" || gotCh.EncryptedAPIKey != "cipher-v1" || gotCh.DefaultModel != "gpt-4.1-mini" {
		t.Fatalf("更新渠道后字段不符: %+v, err=%v", gotCh, err)
	}

	// 更新渠道：传入新加密密钥
	if err := st.UpdateUpstreamChannel(ctx, &model.UpstreamChannel{
		ID:              ch.ID,
		UserID:          alice.ID,
		Name:            "OpenAI 新密钥",
		BaseURL:         "https://api.openai.com/v1",
		EncryptedAPIKey: "cipher-v2",
		MaskedAPIKey:    "sk-p****2222",
		DefaultModel:    "gpt-4.1",
	}); err != nil {
		t.Fatalf("更新渠道密钥失败: %v", err)
	}
	gotCh, _ = st.GetUpstreamChannel(ctx, alice.ID, ch.ID)
	if gotCh.EncryptedAPIKey != "cipher-v2" || gotCh.MaskedAPIKey != "sk-p****2222" {
		t.Fatalf("渠道加密密钥未正确更新: %+v", gotCh)
	}

	// 跨用户签发网关 Key 绑定他人渠道必须拒绝
	if _, err := st.CreateGatewayKey(ctx, &model.GatewayKey{
		UserID:    bob.ID,
		ChannelID: ch.ID,
		Name:      "非法绑定",
		KeyPrefix: "ek_evil...0000",
		KeyHash:   "hash-evil",
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望越权绑定他人渠道返回 ErrNotFound，实际: %v", err)
	}

	gk, err := st.CreateGatewayKey(ctx, &model.GatewayKey{
		UserID:    alice.ID,
		ChannelID: ch.ID,
		Name:      "桌面客户端",
		KeyPrefix: "ek_12345678...abcd",
		KeyHash:   "hash-alice-key-1",
	})
	if err != nil {
		t.Fatalf("签发网关 Key 失败: %v", err)
	}
	if gk.ChannelName != "OpenAI 新密钥" {
		t.Fatalf("期望带出渠道名称，实际: %q", gk.ChannelName)
	}

	// 联表 LookupGatewayKey 并刷新 last_used_at
	u, lookedCh, keyID, err := st.LookupGatewayKey(ctx, "hash-alice-key-1")
	if err != nil {
		t.Fatalf("LookupGatewayKey 失败: %v", err)
	}
	if u.ID != alice.ID || lookedCh.ID != ch.ID || lookedCh.EncryptedAPIKey != "cipher-v2" || keyID != gk.ID {
		t.Fatalf("LookupGatewayKey 返回值不匹配: u=%+v ch=%+v keyID=%d", u, lookedCh, keyID)
	}
	if _, _, _, err := st.LookupGatewayKey(ctx, "hash-missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望不存在的 Key 返回 ErrNotFound，实际: %v", err)
	}

	keys, err := st.ListGatewayKeys(ctx, alice.ID)
	if err != nil || len(keys) != 1 || keys[0].LastUsedAt == nil {
		t.Fatalf("期望查到 1 个 Key 且已刷新 last_used_at，实际: %+v, err=%v", keys, err)
	}

	// 验证删除上游渠道时，关联的 gateway_keys 被外键级联删除
	if err := st.DeleteUpstreamChannel(ctx, alice.ID, ch.ID); err != nil {
		t.Fatalf("删除上游渠道失败: %v", err)
	}
	if _, _, _, err := st.LookupGatewayKey(ctx, "hash-alice-key-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望删除渠道后关联 Key 被级联删除，实际: %v", err)
	}
	if keysAfter, err := st.ListGatewayKeys(ctx, alice.ID); err != nil || len(keysAfter) != 0 {
		t.Fatalf("期望渠道删除后 Key 列表为空，实际: %+v, err=%v", keysAfter, err)
	}
	if err := st.DeleteGatewayKey(ctx, alice.ID, gk.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望重复删除不存在的 Key 返回 ErrNotFound，实际: %v", err)
	}
}

func TestSandboxesTrajectoriesAndResponses(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	now := time.Now().UTC().Truncate(time.Millisecond)
	sb1 := &model.SandboxInfo{
		ID:            "sbx-1",
		UserID:        10,
		ContainerID:   "cid-1",
		ContainerName: "asg-sbx-1",
		ContainerIP:   "172.28.0.10",
		State:         model.SandboxHot,
		WorkspaceDir:  "/data/ws/sbx-1",
		LoopImagePath: "/data/img/sbx-1.img",
		DiskQuotaMB:   2048,
		LastActiveAt:  now,
		CreatedAt:     now.Add(-time.Minute),
	}
	if err := st.UpsertSandbox(ctx, sb1); err != nil {
		t.Fatalf("插入沙箱记录失败: %v", err)
	}

	// Upsert 更新状态与归档路径
	sb1.State = model.SandboxFrozen
	sb1.LastActiveAt = now.Add(time.Minute)
	if err := st.UpsertSandbox(ctx, sb1); err != nil {
		t.Fatalf("更新沙箱记录失败: %v", err)
	}

	gotSB, err := st.GetSandbox(ctx, "sbx-1")
	if err != nil || gotSB.State != model.SandboxFrozen || gotSB.ContainerIP != "172.28.0.10" {
		t.Fatalf("查询沙箱结果异常: %+v, err=%v", gotSB, err)
	}

	sb2 := &model.SandboxInfo{
		ID:           "sbx-2",
		UserID:       20,
		State:        model.SandboxStopped,
		LastActiveAt: now.Add(2 * time.Minute),
	}
	if err := st.UpsertSandbox(ctx, sb2); err != nil {
		t.Fatalf("插入第二个沙箱失败: %v", err)
	}

	userSBs, err := st.ListSandboxesByUser(ctx, 10)
	if err != nil || len(userSBs) != 1 || userSBs[0].ID != "sbx-1" {
		t.Fatalf("按用户列出沙箱异常: %+v, err=%v", userSBs, err)
	}
	allSBs, err := st.ListAllSandboxes(ctx)
	if err != nil || len(allSBs) != 2 || allSBs[0].ID != "sbx-2" {
		t.Fatalf("列出全部沙箱（按活跃时间倒序）异常: %+v, err=%v", allSBs, err)
	}
	if err := st.DeleteSandboxRecord(ctx, "sbx-2"); err != nil {
		t.Fatalf("删除沙箱记录失败: %v", err)
	}
	if _, err := st.GetSandbox(ctx, "sbx-2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望已删除沙箱返回 ErrNotFound，实际: %v", err)
	}

	// 多轮轨迹锚点保存与批量 IN 查询
	traj1 := &model.TurnTrajectory{
		AnchorHash: "hash-turn-1",
		UserID:     10,
		ChannelID:  1,
		SandboxID:  "sbx-1",
		ExpandedMessages: []model.ChatMessage{
			{
				Role: "assistant",
				ToolCalls: []model.ToolCall{
					{
						ID:   "call_1",
						Type: "function",
						Function: model.ToolFunctionCall{
							Name:      "sandbox_bash",
							Arguments: `{"cmd":"ls -la"}`,
						},
					},
				},
			},
			{
				Role:       "tool",
				ToolCallID: "call_1",
				Content:    json.RawMessage(`"README.md"`),
			},
		},
	}
	traj2 := &model.TurnTrajectory{
		AnchorHash: "hash-turn-2",
		UserID:     10,
		ChannelID:  1,
		SandboxID:  "sbx-1",
		ExpandedMessages: []model.ChatMessage{
			{Role: "assistant", Content: json.RawMessage(`"已完成分析"`)},
		},
	}
	// 其他用户同 hash 必须严格隔离
	trajOther := &model.TurnTrajectory{
		AnchorHash:       "hash-turn-1",
		UserID:           99,
		ChannelID:        2,
		SandboxID:        "sbx-other",
		ExpandedMessages: []model.ChatMessage{{Role: "assistant", Content: json.RawMessage(`"other"`)}},
	}

	for _, tr := range []*model.TurnTrajectory{traj1, traj2, trajOther} {
		if err := st.SaveTurnTrajectory(ctx, tr); err != nil {
			t.Fatalf("保存轨迹失败: %v", err)
		}
	}

	found, err := st.GetTurnTrajectoriesByHashes(ctx, 10, []string{"hash-turn-1", "hash-turn-2", "hash-missing", "hash-turn-1"})
	if err != nil {
		t.Fatalf("批量查询轨迹失败: %v", err)
	}
	if len(found) != 2 {
		t.Fatalf("期望命中 2 条轨迹，实际 %d", len(found))
	}
	if found["hash-turn-1"].SandboxID != "sbx-1" || len(found["hash-turn-1"].ExpandedMessages) != 2 {
		t.Fatalf("hash-turn-1 反序列化内容不符: %+v", found["hash-turn-1"])
	}
	if found["hash-turn-1"].ExpandedMessages[0].ToolCalls[0].Function.Name != "sandbox_bash" {
		t.Fatalf("轨迹中的 ToolCalls 未完整保留: %+v", found["hash-turn-1"].ExpandedMessages[0])
	}

	// Responses API 有状态记录保存与读取
	rec := &model.ResponseRecord{
		ResponseID:         "resp_001",
		PreviousResponseID: "",
		UserID:             10,
		ChannelID:          1,
		SandboxID:          "sbx-1",
		Model:              "gpt-4.1",
		HistoryMessages: []model.ChatMessage{
			{Role: "user", Content: json.RawMessage(`"帮我写个脚本"`)},
			{Role: "assistant", Content: json.RawMessage(`"好的，已写入 main.py"`)},
		},
		ResponseJSON: []byte(`{"id":"resp_001","status":"completed"}`),
	}
	if err := st.SaveResponseRecord(ctx, rec); err != nil {
		t.Fatalf("保存 ResponseRecord 失败: %v", err)
	}

	gotRec, err := st.GetResponseRecord(ctx, 10, "resp_001")
	if err != nil {
		t.Fatalf("查询 ResponseRecord 失败: %v", err)
	}
	if gotRec.SandboxID != "sbx-1" || len(gotRec.HistoryMessages) != 2 || string(gotRec.ResponseJSON) != string(rec.ResponseJSON) {
		t.Fatalf("ResponseRecord 内容不符: %+v", gotRec)
	}
	if _, err := st.GetResponseRecord(ctx, 99, "resp_001"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望跨用户查询 ResponseRecord 返回 ErrNotFound，实际: %v", err)
	}
}

func TestUserSandboxEnvsUpsertIsolationAndCascadeDelete(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	alice, err := st.CreateUser(ctx, "alice_env", "h1", model.RoleUser, model.StatusActive, 3)
	if err != nil {
		t.Fatalf("创建 alice 失败: %v", err)
	}
	bob, err := st.CreateUser(ctx, "bob_env", "h2", model.RoleUser, model.StatusActive, 3)
	if err != nil {
		t.Fatalf("创建 bob 失败: %v", err)
	}

	// 不存在的用户外键必须拒绝并返回 ErrNotFound
	if _, err := st.UpsertUserSandboxEnv(ctx, &model.SandboxEnvVar{
		UserID:         999999,
		Key:            "GHOST_KEY",
		EncryptedValue: "cipher",
		MaskedValue:    "••••••",
	}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望不存在用户写入环境变量返回 ErrNotFound，实际: %v", err)
	}

	// 插入多个环境变量并验证按 env_key ASC 排序返回
	envZ, err := st.UpsertUserSandboxEnv(ctx, &model.SandboxEnvVar{
		UserID:         alice.ID,
		Key:            "Z_TOKEN",
		EncryptedValue: "cipher-z-v1",
		MaskedValue:    "zz••••11",
		Description:    "第三方令牌",
	})
	if err != nil {
		t.Fatalf("插入 Z_TOKEN 失败: %v", err)
	}
	if envZ.ID <= 0 || envZ.CreatedAt.IsZero() || envZ.UpdatedAt.IsZero() {
		t.Fatalf("期望返回完整 ID 与时间戳，实际: %+v", envZ)
	}

	envA, err := st.UpsertUserSandboxEnv(ctx, &model.SandboxEnvVar{
		UserID:         alice.ID,
		Key:            "A_API_KEY",
		EncryptedValue: "cipher-a-v1",
		MaskedValue:    "aa••••11",
		Description:    "初始说明",
	})
	if err != nil {
		t.Fatalf("插入 A_API_KEY 失败: %v", err)
	}

	// 幂等覆盖更新：保留原 ID 与 CreatedAt，覆盖密文、掩码、说明及 UpdatedAt
	time.Sleep(2 * time.Millisecond)
	envAUpdated, err := st.UpsertUserSandboxEnv(ctx, &model.SandboxEnvVar{
		UserID:         alice.ID,
		Key:            "A_API_KEY",
		EncryptedValue: "cipher-a-v2",
		MaskedValue:    "aa••••22",
		Description:    "更新后的说明",
	})
	if err != nil {
		t.Fatalf("幂等覆盖 A_API_KEY 失败: %v", err)
	}
	if envAUpdated.ID != envA.ID {
		t.Fatalf("覆盖更新不应改变记录 ID: 原=%d 新=%d", envA.ID, envAUpdated.ID)
	}
	if !envAUpdated.CreatedAt.Equal(envA.CreatedAt) {
		t.Fatalf("覆盖更新应保留原 CreatedAt: 原=%v 新=%v", envA.CreatedAt, envAUpdated.CreatedAt)
	}
	if !envAUpdated.UpdatedAt.After(envA.UpdatedAt) {
		t.Fatalf("覆盖更新应推进 UpdatedAt: 原=%v 新=%v", envA.UpdatedAt, envAUpdated.UpdatedAt)
	}
	if envAUpdated.EncryptedValue != "cipher-a-v2" || envAUpdated.MaskedValue != "aa••••22" || envAUpdated.Description != "更新后的说明" {
		t.Fatalf("覆盖更新后的字段内容不符: %+v", envAUpdated)
	}

	aliceList, err := st.ListUserSandboxEnvs(ctx, alice.ID)
	if err != nil {
		t.Fatalf("列出 alice 环境变量失败: %v", err)
	}
	if len(aliceList) != 2 || aliceList[0].Key != "A_API_KEY" || aliceList[1].Key != "Z_TOKEN" {
		t.Fatalf("期望按 env_key ASC 返回 2 条记录，实际: %+v", aliceList)
	}

	// 跨用户隔离：bob 同名变量互不干扰，且无法删除 alice 的记录
	bobEnv, err := st.UpsertUserSandboxEnv(ctx, &model.SandboxEnvVar{
		UserID:         bob.ID,
		Key:            "A_API_KEY",
		EncryptedValue: "cipher-bob",
		MaskedValue:    "bb••••99",
		Description:    "bob 专属",
	})
	if err != nil {
		t.Fatalf("bob 插入同名环境变量失败: %v", err)
	}
	if bobEnv.ID == envA.ID {
		t.Fatalf("不同用户的同名环境变量必须独立存储")
	}

	if err := st.DeleteUserSandboxEnv(ctx, bob.ID, envA.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望跨用户越权删除返回 ErrNotFound，实际: %v", err)
	}

	// 本人正常删除及重复删除返回 ErrNotFound
	if err := st.DeleteUserSandboxEnv(ctx, alice.ID, envZ.ID); err != nil {
		t.Fatalf("alice 删除 Z_TOKEN 失败: %v", err)
	}
	if err := st.DeleteUserSandboxEnv(ctx, alice.ID, envZ.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望重复删除返回 ErrNotFound，实际: %v", err)
	}

	// 删除用户时通过 ON DELETE CASCADE 级联清理该用户环境变量，不影响其他用户
	if _, err := st.db.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, alice.ID); err != nil {
		t.Fatalf("删除用户 alice 失败: %v", err)
	}
	aliceAfter, err := st.ListUserSandboxEnvs(ctx, alice.ID)
	if err != nil || len(aliceAfter) != 0 {
		t.Fatalf("期望删除用户后其环境变量被级联清空，实际: %+v, err=%v", aliceAfter, err)
	}
	bobAfter, err := st.ListUserSandboxEnvs(ctx, bob.ID)
	if err != nil || len(bobAfter) != 1 || bobAfter[0].ID != bobEnv.ID {
		t.Fatalf("删除 alice 不应影响 bob 的环境变量，实际: %+v, err=%v", bobAfter, err)
	}
}

func TestBootstrapAndInviteCodes(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	// 1. 首次初始化首个管理员成功，二次调用必须返回 ErrBootstrapClosed
	admin, err := st.BootstrapFirstAdmin(ctx, "root_admin", "hash-root", 8)
	if err != nil {
		t.Fatalf("首次 BootstrapFirstAdmin 失败: %v", err)
	}
	if admin.ID <= 0 || admin.Role != model.RoleAdmin || admin.Status != model.StatusActive ||
		admin.InviteCode != "" || admin.MaxConcurrentSandboxes != 8 {
		t.Fatalf("首个管理员字段不符合预期: %+v", admin)
	}

	if _, err := st.BootstrapFirstAdmin(ctx, "second_admin", "hash-second", 4); !errors.Is(err, ErrBootstrapClosed) {
		t.Fatalf("期望二次 BootstrapFirstAdmin 返回 ErrBootstrapClosed，实际: %v", err)
	}
	if n, err := st.CountUsers(ctx); err != nil || n != 1 {
		t.Fatalf("二次初始化被拒后用户总数应仍为 1，实际 n=%d, err=%v", n, err)
	}

	// 2. 激活码创建（规范化大写去空白、重复报错）、按 id DESC 列表查询、删除
	baseNow := time.Now().UTC().Truncate(time.Millisecond)
	futureExp := baseNow.Add(2 * time.Hour)
	pastExp := baseNow.Add(-time.Minute)

	invSingle, err := st.CreateInviteCode(ctx, &model.InviteCode{
		Code:                   "  asg-test-2222-3333  ",
		Note:                   "单次体验码",
		MaxUses:                1,
		MaxConcurrentSandboxes: 5,
		CreatedBy:              admin.ID,
		ExpiresAt:              &futureExp,
	})
	if err != nil {
		t.Fatalf("创建单次激活码失败: %v", err)
	}
	if invSingle.ID <= 0 || invSingle.Code != "ASG-TEST-2222-3333" || invSingle.UsedCount != 0 || invSingle.CreatedAt.IsZero() {
		t.Fatalf("创建的单次激活码字段不符合预期: %+v", invSingle)
	}
	if invSingle.ExpiresAt == nil || !invSingle.ExpiresAt.Equal(futureExp) {
		t.Fatalf("激活码过期时间不符: got %v, want %v", invSingle.ExpiresAt, futureExp)
	}

	// 相同规范化码重复创建必须返回 ErrAlreadyExists
	if _, err := st.CreateInviteCode(ctx, &model.InviteCode{
		Code:                   "ASG-TEST-2222-3333",
		MaxUses:                3,
		MaxConcurrentSandboxes: 2,
		CreatedBy:              admin.ID,
	}); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("期望重复激活码返回 ErrAlreadyExists，实际: %v", err)
	}

	invExpired, err := st.CreateInviteCode(ctx, &model.InviteCode{
		Code:                   "ASG-EXPD-4444-5555",
		Note:                   "已过期码",
		MaxUses:                5,
		MaxConcurrentSandboxes: 2,
		CreatedBy:              admin.ID,
		ExpiresAt:              &pastExp,
	})
	if err != nil {
		t.Fatalf("创建已过期激活码失败: %v", err)
	}

	invRollback, err := st.CreateInviteCode(ctx, &model.InviteCode{
		Code:                   "ASG-ROLL-6666-7777",
		Note:                   "回滚校验码",
		MaxUses:                1,
		MaxConcurrentSandboxes: 4,
		CreatedBy:              admin.ID,
	})
	if err != nil {
		t.Fatalf("创建回滚校验激活码失败: %v", err)
	}

	listed, err := st.ListInviteCodes(ctx)
	if err != nil {
		t.Fatalf("列出激活码失败: %v", err)
	}
	if len(listed) != 3 || listed[0].ID != invRollback.ID || listed[1].ID != invExpired.ID || listed[2].ID != invSingle.ID {
		t.Fatalf("期望按 id DESC 返回 3 条激活码，实际: %+v", listed)
	}

	// 3. 空激活码 / 不存在激活码 / 已过期激活码均返回 ErrInvalidInviteCode
	for _, badCode := range []string{"", "   ", "ASG-NONE-8888-9999", invExpired.Code} {
		if _, err := st.RegisterUserWithInviteCode(ctx, "invalid_user", "hash-x", badCode, baseNow); !errors.Is(err, ErrInvalidInviteCode) {
			t.Fatalf("期望激活码 %q 注册返回 ErrInvalidInviteCode，实际: %v", badCode, err)
		}
	}

	// 4. 单次激活码核销注册成功：支持大小写与前后空格，直接激活并继承沙箱配额与 InviteCode
	alice, err := st.RegisterUserWithInviteCode(ctx, "alice_invited", "hash-alice", "  asg-test-2222-3333 ", baseNow)
	if err != nil {
		t.Fatalf("单次激活码核销注册失败: %v", err)
	}
	if alice.Role != model.RoleUser || alice.Status != model.StatusActive ||
		alice.MaxConcurrentSandboxes != 5 || alice.InviteCode != "ASG-TEST-2222-3333" {
		t.Fatalf("激活码注册后的用户字段不符合预期: %+v", alice)
	}

	// 确认 users.go 各读取路径均能完整读回 InviteCode
	gotByID, err := st.GetUserByID(ctx, alice.ID)
	if err != nil || gotByID.InviteCode != "ASG-TEST-2222-3333" {
		t.Fatalf("GetUserByID 未读回 InviteCode: user=%+v, err=%v", gotByID, err)
	}
	gotByName, err := st.GetUserByUsername(ctx, "alice_invited")
	if err != nil || gotByName.InviteCode != "ASG-TEST-2222-3333" {
		t.Fatalf("GetUserByUsername 未读回 InviteCode: user=%+v, err=%v", gotByName, err)
	}
	if err := st.CreateWebSession(ctx, "tok-alice-inv", alice.ID, baseNow.Add(time.Hour)); err != nil {
		t.Fatalf("创建会话失败: %v", err)
	}
	gotBySess, err := st.GetUserByWebSession(ctx, "tok-alice-inv", baseNow)
	if err != nil || gotBySess.InviteCode != "ASG-TEST-2222-3333" {
		t.Fatalf("GetUserByWebSession 未读回 InviteCode: user=%+v, err=%v", gotBySess, err)
	}

	// 5. 激活码次数耗尽后再次注册返回 ErrInvalidInviteCode
	if _, err := st.RegisterUserWithInviteCode(ctx, "bob_late", "hash-bob", invSingle.Code, baseNow); !errors.Is(err, ErrInvalidInviteCode) {
		t.Fatalf("期望次数耗尽激活码返回 ErrInvalidInviteCode，实际: %v", err)
	}

	// 6. 用户名重名冲突时返回 ErrAlreadyExists 且事务回滚，激活码 used_count 不被扣减，换用户名后仍可成功注册
	if _, err := st.RegisterUserWithInviteCode(ctx, "alice_invited", "hash-dup", invRollback.Code, baseNow); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("期望重名注册返回 ErrAlreadyExists，实际: %v", err)
	}

	afterConflict, err := st.ListInviteCodes(ctx)
	if err != nil {
		t.Fatalf("重名冲突后查询激活码列表失败: %v", err)
	}
	if afterConflict[0].ID != invRollback.ID || afterConflict[0].UsedCount != 0 {
		t.Fatalf("用户名重名回滚后激活码 used_count 应保持 0，实际: %+v", afterConflict[0])
	}

	charlie, err := st.RegisterUserWithInviteCode(ctx, "charlie_ok", "hash-charlie", invRollback.Code, baseNow)
	if err != nil {
		t.Fatalf("换用户名使用未扣减的激活码注册失败: %v", err)
	}
	if charlie.Status != model.StatusActive || charlie.MaxConcurrentSandboxes != 4 || charlie.InviteCode != invRollback.Code {
		t.Fatalf("charlie 字段不符合预期: %+v", charlie)
	}

	afterRedeem, err := st.ListInviteCodes(ctx)
	if err != nil {
		t.Fatalf("核销后查询激活码列表失败: %v", err)
	}
	if afterRedeem[0].ID != invRollback.ID || afterRedeem[0].UsedCount != 1 {
		t.Fatalf("成功注册后激活码 used_count 应为 1，实际: %+v", afterRedeem[0])
	}

	// 7. 删除激活码与重复删除返回 ErrNotFound
	if err := st.DeleteInviteCode(ctx, invExpired.ID); err != nil {
		t.Fatalf("删除激活码失败: %v", err)
	}
	if err := st.DeleteInviteCode(ctx, invExpired.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望重复删除激活码返回 ErrNotFound，实际: %v", err)
	}
	finalList, err := st.ListInviteCodes(ctx)
	if err != nil || len(finalList) != 2 {
		t.Fatalf("删除后期望剩余 2 条激活码，实际: %+v, err=%v", finalList, err)
	}
}

func TestDeleteSandboxTrajectoriesAndPruneExpiredData(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	u, err := st.CreateUser(ctx, "gc_user", "hash", model.RoleUser, model.StatusActive, 3)
	if err != nil {
		t.Fatalf("创建测试用户失败: %v", err)
	}

	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	oldTime := now.Add(-40 * 24 * time.Hour)
	recentTime := now.Add(-2 * 24 * time.Hour)

	// 1. 准备两套沙箱的多轮轨迹与 Responses 记录，验证按 sandbox_id 精准删除
	trajs := []*model.TurnTrajectory{
		{AnchorHash: "h-del-1", UserID: u.ID, ChannelID: 1, SandboxID: "sbx-del", CreatedAt: recentTime},
		{AnchorHash: "h-old-1", UserID: u.ID, ChannelID: 1, SandboxID: "sbx-keep", CreatedAt: oldTime},
		{AnchorHash: "h-new-1", UserID: u.ID, ChannelID: 1, SandboxID: "sbx-keep", CreatedAt: recentTime},
	}
	for _, tr := range trajs {
		if err := st.SaveTurnTrajectory(ctx, tr); err != nil {
			t.Fatalf("保存轨迹失败: %v", err)
		}
	}
	recs := []*model.ResponseRecord{
		{ResponseID: "resp-del", UserID: u.ID, ChannelID: 1, SandboxID: "sbx-del", CreatedAt: recentTime},
		{ResponseID: "resp-old", UserID: u.ID, ChannelID: 1, SandboxID: "sbx-keep", CreatedAt: oldTime},
		{ResponseID: "resp-new", UserID: u.ID, ChannelID: 1, SandboxID: "sbx-keep", CreatedAt: recentTime},
	}
	for _, rec := range recs {
		if err := st.SaveResponseRecord(ctx, rec); err != nil {
			t.Fatalf("保存 ResponseRecord 失败: %v", err)
		}
	}

	if err := st.DeleteSandboxTrajectories(ctx, "sbx-del"); err != nil {
		t.Fatalf("DeleteSandboxTrajectories 失败: %v", err)
	}
	gotTrajs, err := st.GetTurnTrajectoriesByHashes(ctx, u.ID, []string{"h-del-1", "h-old-1", "h-new-1"})
	if err != nil || len(gotTrajs) != 2 || gotTrajs["h-del-1"].AnchorHash != "" {
		t.Fatalf("期望仅删除 sbx-del 的轨迹，实际剩余: %+v, err=%v", gotTrajs, err)
	}
	if _, err := st.GetResponseRecord(ctx, u.ID, "resp-del"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望 resp-del 已被删除，实际: %v", err)
	}
	if _, err := st.GetResponseRecord(ctx, u.ID, "resp-new"); err != nil {
		t.Fatalf("期望 resp-new 保留，实际: %v", err)
	}

	// 2. 准备过期与有效 Web 会话，验证 PruneExpiredData 零值 cutoff 仅清会话、非零 cutoff 连带清陈旧轨迹
	if err := st.CreateWebSession(ctx, "sess-expired", u.ID, now.Add(-time.Minute)); err != nil {
		t.Fatalf("创建过期会话失败: %v", err)
	}
	if err := st.CreateWebSession(ctx, "sess-valid", u.ID, now.Add(time.Hour)); err != nil {
		t.Fatalf("创建有效会话失败: %v", err)
	}

	if err := st.PruneExpiredData(ctx, now, time.Time{}); err != nil {
		t.Fatalf("零值 cutoff 调用 PruneExpiredData 失败: %v", err)
	}
	var sessCount int
	if err := st.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM web_sessions`).Scan(&sessCount); err != nil || sessCount != 1 {
		t.Fatalf("期望清理过期会话后仅剩 1 条有效会话，实际 count=%d, err=%v", sessCount, err)
	}
	if _, err := st.GetResponseRecord(ctx, u.ID, "resp-old"); err != nil {
		t.Fatalf("零值 cutoff 不应删除陈旧轨迹，实际: %v", err)
	}

	// 使用 30 天 cutoff 清理陈旧轨迹与 Responses 记录，保留近期数据
	if err := st.PruneExpiredData(ctx, now, now.Add(-30*24*time.Hour)); err != nil {
		t.Fatalf("PruneExpiredData 失败: %v", err)
	}
	afterTrajs, err := st.GetTurnTrajectoriesByHashes(ctx, u.ID, []string{"h-old-1", "h-new-1"})
	if err != nil || len(afterTrajs) != 1 || afterTrajs["h-new-1"].AnchorHash != "h-new-1" {
		t.Fatalf("期望仅保留近期轨迹 h-new-1，实际: %+v, err=%v", afterTrajs, err)
	}
	if _, err := st.GetResponseRecord(ctx, u.ID, "resp-old"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("期望陈旧 resp-old 已被清理，实际: %v", err)
	}
	if _, err := st.GetResponseRecord(ctx, u.ID, "resp-new"); err != nil {
		t.Fatalf("期望近期 resp-new 仍保留，实际: %v", err)
	}
	if _, err := st.GetUserByWebSession(ctx, "sess-valid", now); err != nil {
		t.Fatalf("期望有效会话 sess-valid 未被误删，实际: %v", err)
	}
}
