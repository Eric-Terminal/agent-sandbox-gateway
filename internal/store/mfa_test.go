package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

func TestMFATOTPPasskeysRecoveryAndReset(t *testing.T) {
	ctx := context.Background()
	st := newTestStore(t)

	u, err := st.CreateUser(ctx, "mfa_user", "hash", model.RoleUser, model.StatusActive, 3)
	if err != nil {
		t.Fatalf("创建用户失败: %v", err)
	}
	if u.TwoFactorEnabled {
		t.Fatalf("新用户默认不应启用 2FA")
	}

	// 1. TOTP 绑定与原子防重放推进
	if err := st.UpsertUserTOTP(ctx, &model.UserTOTP{
		UserID:          u.ID,
		EncryptedSecret: "enc-secret-1",
		Verified:        true,
		LastUsedStep:    100,
	}); err != nil {
		t.Fatalf("保存 TOTP 失败: %v", err)
	}
	ok, err := st.AdvanceUserTOTPStep(ctx, u.ID, 101)
	if err != nil || !ok {
		t.Fatalf("期望首次推进时间步 101 成功，实际 ok=%v err=%v", ok, err)
	}
	// 重放相同或更旧时间步必须返回 false
	if ok, err := st.AdvanceUserTOTPStep(ctx, u.ID, 101); err != nil || ok {
		t.Fatalf("期望重放时间步 101 被拒绝，实际 ok=%v err=%v", ok, err)
	}

	// 2. Passkey 写入、查询、更新使用时间与重命名
	pk, err := st.CreateUserPasskey(ctx, &model.UserPasskey{
		UserID:       u.ID,
		Name:         "MacBook Touch ID",
		CredentialID: "cred_abc_123",
		PublicKeyDER: "der_base64",
		Algorithm:    -7,
		SignCount:    1,
		Transports:   []string{"internal", "hybrid"},
	})
	if err != nil || pk.ID <= 0 {
		t.Fatalf("创建 Passkey 失败: pk=%+v err=%v", pk, err)
	}
	if _, err := st.CreateUserPasskey(ctx, &model.UserPasskey{
		UserID: u.ID, Name: "Dup", CredentialID: "cred_abc_123", PublicKeyDER: "der", Algorithm: -7,
	}); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("重复 CredentialID 应返回 ErrAlreadyExists，实际: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := st.UpdateUserPasskeyUsage(ctx, pk.ID, 5, now); err != nil {
		t.Fatalf("更新 Passkey 计数失败: %v", err)
	}
	if err := st.RenameUserPasskey(ctx, u.ID, pk.ID, "iCloud 通行密钥"); err != nil {
		t.Fatalf("重命名 Passkey 失败: %v", err)
	}
	gotPK, err := st.GetUserPasskeyByCredentialID(ctx, "cred_abc_123")
	if err != nil || gotPK.SignCount != 5 || gotPK.Name != "iCloud 通行密钥" || gotPK.LastUsedAt == nil {
		t.Fatalf("读取更新后的 Passkey 异常: %+v err=%v", gotPK, err)
	}

	// 3. 开启 2FA 与恢复码一次性消费
	if err := st.SetUserTwoFactorEnabled(ctx, u.ID, true); err != nil {
		t.Fatalf("开启 2FA 失败: %v", err)
	}
	freshUser, err := st.GetUserByID(ctx, u.ID)
	if err != nil || !freshUser.TwoFactorEnabled {
		t.Fatalf("期望 TwoFactorEnabled=true，实际: %+v err=%v", freshUser, err)
	}

	if err := st.ReplaceUserRecoveryCodes(ctx, u.ID, []string{"hash_code_1", "hash_code_2"}); err != nil {
		t.Fatalf("写入恢复码失败: %v", err)
	}
	if rem, err := st.CountUnusedRecoveryCodes(ctx, u.ID); err != nil || rem != 2 {
		t.Fatalf("期望剩余 2 个恢复码，实际 rem=%d err=%v", rem, err)
	}
	if consumed, err := st.ConsumeUserRecoveryCode(ctx, u.ID, "hash_code_1", now); err != nil || !consumed {
		t.Fatalf("期望首次核销恢复码成功，实际 consumed=%v err=%v", consumed, err)
	}
	if consumedAgain, err := st.ConsumeUserRecoveryCode(ctx, u.ID, "hash_code_1", now); err != nil || consumedAgain {
		t.Fatalf("期望重复核销同一恢复码返回 false，实际 consumed=%v err=%v", consumedAgain, err)
	}

	// 4. ResetUserMFA 应原子清空所有 MFA 凭证并关闭 2FA
	if err := st.ResetUserMFA(ctx, u.ID); err != nil {
		t.Fatalf("重置 MFA 失败: %v", err)
	}
	afterReset, _ := st.GetUserByID(ctx, u.ID)
	if afterReset.TwoFactorEnabled {
		t.Fatalf("重置后 TwoFactorEnabled 应为 false")
	}
	if _, err := st.GetUserTOTP(ctx, u.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("重置后 TOTP 应被清除，实际: %v", err)
	}
	if pks, _ := st.ListUserPasskeys(ctx, u.ID); len(pks) != 0 {
		t.Fatalf("重置后 Passkeys 应为空，实际: %d", len(pks))
	}
	if rem, _ := st.CountUnusedRecoveryCodes(ctx, u.ID); rem != 0 {
		t.Fatalf("重置后恢复码应为 0，实际: %d", rem)
	}
}
