package harness

import (
	"context"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

func (r *mockRepo) SetUserTwoFactorEnabled(context.Context, int64, bool) error { return nil }
func (r *mockRepo) UpsertUserTOTP(context.Context, *model.UserTOTP) error      { return nil }
func (r *mockRepo) GetUserTOTP(context.Context, int64) (*model.UserTOTP, error) {
	return nil, store.ErrNotFound
}
func (r *mockRepo) AdvanceUserTOTPStep(context.Context, int64, int64) (bool, error) {
	return false, nil
}
func (r *mockRepo) DeleteUserTOTP(context.Context, int64) error { return store.ErrNotFound }
func (r *mockRepo) CreateUserPasskey(context.Context, *model.UserPasskey) (*model.UserPasskey, error) {
	return nil, nil
}
func (r *mockRepo) GetUserPasskeyByCredentialID(context.Context, string) (*model.UserPasskey, error) {
	return nil, store.ErrNotFound
}
func (r *mockRepo) ListUserPasskeys(context.Context, int64) ([]model.UserPasskey, error) {
	return nil, nil
}
func (r *mockRepo) UpdateUserPasskeyUsage(context.Context, int64, uint32, time.Time) error {
	return nil
}
func (r *mockRepo) RenameUserPasskey(context.Context, int64, int64, string) error { return nil }
func (r *mockRepo) DeleteUserPasskey(context.Context, int64, int64) error         { return nil }
func (r *mockRepo) ReplaceUserRecoveryCodes(context.Context, int64, []string) error {
	return nil
}
func (r *mockRepo) ConsumeUserRecoveryCode(context.Context, int64, string, time.Time) (bool, error) {
	return false, nil
}
func (r *mockRepo) CountUnusedRecoveryCodes(context.Context, int64) (int, error) { return 0, nil }
func (r *mockRepo) ResetUserMFA(context.Context, int64) error                    { return nil }
