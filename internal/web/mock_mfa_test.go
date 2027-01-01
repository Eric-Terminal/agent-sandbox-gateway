package web

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

func (m *mockRepo) SetUserTwoFactorEnabled(_ context.Context, userID int64, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	u.TwoFactorEnabled = enabled
	u.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *mockRepo) UpsertUserTOTP(_ context.Context, totp *model.UserTOTP) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[totp.UserID]; !ok {
		return store.ErrNotFound
	}
	now := time.Now().UTC()
	cp := *totp
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = now
	}
	cp.UpdatedAt = now
	m.totps[totp.UserID] = &cp
	return nil
}

func (m *mockRepo) GetUserTOTP(_ context.Context, userID int64) (*model.UserTOTP, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.totps[userID]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := *t
	return &cp, nil
}

func (m *mockRepo) AdvanceUserTOTPStep(_ context.Context, userID int64, newStep int64) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.totps[userID]
	if !ok || !t.Verified || t.LastUsedStep >= newStep {
		return false, nil
	}
	t.LastUsedStep = newStep
	t.UpdatedAt = time.Now().UTC()
	return true, nil
}

func (m *mockRepo) DeleteUserTOTP(_ context.Context, userID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.totps[userID]; !ok {
		return store.ErrNotFound
	}
	delete(m.totps, userID)
	return nil
}

func clonePasskey(pk *model.UserPasskey) model.UserPasskey {
	cp := *pk
	cp.Transports = append([]string(nil), pk.Transports...)
	if pk.LastUsedAt != nil {
		t := *pk.LastUsedAt
		cp.LastUsedAt = &t
	}
	return cp
}

func (m *mockRepo) CreateUserPasskey(_ context.Context, pk *model.UserPasskey) (*model.UserPasskey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[pk.UserID]; !ok {
		return nil, store.ErrNotFound
	}
	for _, ex := range m.passkeys {
		if ex.CredentialID == pk.CredentialID {
			return nil, store.ErrAlreadyExists
		}
	}
	cp := clonePasskey(pk)
	cp.ID = m.nextPasskeyID
	m.nextPasskeyID++
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now().UTC()
	}
	m.passkeys[cp.ID] = &cp
	out := clonePasskey(&cp)
	return &out, nil
}

func (m *mockRepo) GetUserPasskeyByCredentialID(_ context.Context, credentialID string) (*model.UserPasskey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ex := range m.passkeys {
		if ex.CredentialID == credentialID {
			out := clonePasskey(ex)
			return &out, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *mockRepo) ListUserPasskeys(_ context.Context, userID int64) ([]model.UserPasskey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := make([]model.UserPasskey, 0)
	for _, ex := range m.passkeys {
		if ex.UserID == userID {
			list = append(list, clonePasskey(ex))
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID > list[j].ID })
	return list, nil
}

func (m *mockRepo) UpdateUserPasskeyUsage(_ context.Context, passkeyID int64, signCount uint32, usedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ex, ok := m.passkeys[passkeyID]
	if !ok {
		return store.ErrNotFound
	}
	ex.SignCount = signCount
	t := usedAt.UTC()
	ex.LastUsedAt = &t
	return nil
}

func (m *mockRepo) RenameUserPasskey(_ context.Context, userID, passkeyID int64, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ex, ok := m.passkeys[passkeyID]
	if !ok || ex.UserID != userID {
		return store.ErrNotFound
	}
	ex.Name = name
	return nil
}

func (m *mockRepo) DeleteUserPasskey(_ context.Context, userID, passkeyID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ex, ok := m.passkeys[passkeyID]
	if !ok || ex.UserID != userID {
		return store.ErrNotFound
	}
	delete(m.passkeys, passkeyID)
	return nil
}

func (m *mockRepo) ReplaceUserRecoveryCodes(_ context.Context, userID int64, codeHashes []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[userID]; !ok {
		return store.ErrNotFound
	}
	codes := make(map[string]bool, len(codeHashes))
	for _, h := range codeHashes {
		codes[h] = false
	}
	m.recoveryCodes[userID] = codes
	return nil
}

func (m *mockRepo) ConsumeUserRecoveryCode(_ context.Context, userID int64, codeHash string, _ time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	codes := m.recoveryCodes[userID]
	if codes == nil {
		return false, nil
	}
	used, exists := codes[codeHash]
	if !exists || used {
		return false, nil
	}
	codes[codeHash] = true
	return true, nil
}

func (m *mockRepo) CountUnusedRecoveryCodes(_ context.Context, userID int64) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int
	for _, used := range m.recoveryCodes[userID] {
		if !used {
			n++
		}
	}
	return n, nil
}

func (m *mockRepo) ResetUserMFA(_ context.Context, userID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	u.TwoFactorEnabled = false
	delete(m.totps, userID)
	for id, pk := range m.passkeys {
		if pk.UserID == userID {
			delete(m.passkeys, id)
		}
	}
	delete(m.recoveryCodes, userID)
	return nil
}

func (m *mockRepo) GetAccessibleUpstreamChannel(_ context.Context, userID, channelID int64) (*model.UpstreamChannel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, ok := m.channels[channelID]
	if !ok || (ch.UserID != userID && !ch.IsShared) {
		return nil, store.ErrNotFound
	}
	cp := *ch
	return &cp, nil
}

func (m *mockRepo) ListAvailableChannelsForUser(_ context.Context, userID int64) ([]model.UpstreamChannel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := make([]model.UpstreamChannel, 0)
	for _, ch := range m.channels {
		if ch.UserID == userID || ch.IsShared {
			res = append(res, *ch)
		}
	}
	return res, nil
}

func (m *mockRepo) UpdateGatewayKeyLimits(_ context.Context, userID, keyID int64, dailyTokenLimit int64, dailyRequestLimit int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[keyID]
	if !ok || k.UserID != userID {
		return store.ErrNotFound
	}
	k.DailyTokenLimit = dailyTokenLimit
	k.DailyRequestLimit = dailyRequestLimit
	return nil
}

func (m *mockRepo) RecordTokenUsage(_ context.Context, usageDate string, userID, gatewayKeyID, channelID, promptTokens, completionTokens int64, requests int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := time.Now().UTC().Format("2006-01-02")
	if usageDate != "" {
		key = usageDate
	}
	composite := fmt.Sprintf("%s|%d|%d|%d", key, userID, gatewayKeyID, channelID)
	cur := m.dailyUsage[composite]
	cur.Date = key
	cur.PromptTokens += promptTokens
	cur.CompletionTokens += completionTokens
	cur.TotalTokens = cur.PromptTokens + cur.CompletionTokens
	cur.RequestCount += requests
	m.dailyUsage[composite] = cur
	if k, ok := m.keys[gatewayKeyID]; ok {
		k.TotalPromptTokens += promptTokens
		k.TotalCompletionTokens += completionTokens
		k.TotalRequests += int64(requests)
		k.TodayTokens += promptTokens + completionTokens
		k.TodayRequests += requests
	}
	return nil
}

func (m *mockRepo) GetKeyDailyUsage(_ context.Context, _ string, gatewayKeyID int64) (int64, int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if k, ok := m.keys[gatewayKeyID]; ok {
		return k.TodayTokens, k.TodayRequests, nil
	}
	return 0, 0, nil
}

func (m *mockRepo) GetUserSharedChannelDailyUsage(_ context.Context, _ string, _, _ int64) (int64, int, error) {
	return 0, 0, nil
}

func (m *mockRepo) GetUserDailyUsage(_ context.Context, usageDate string, userID int64) (model.DailyUsageSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := model.DailyUsageSummary{Date: usageDate}
	prefix := fmt.Sprintf("%s|%d|", usageDate, userID)
	for composite, row := range m.dailyUsage {
		if strings.HasPrefix(composite, prefix) {
			out.PromptTokens += row.PromptTokens
			out.CompletionTokens += row.CompletionTokens
			out.RequestCount += row.RequestCount
		}
	}
	out.TotalTokens = out.PromptTokens + out.CompletionTokens
	return out, nil
}

func (m *mockRepo) GetGlobalDailyUsage(_ context.Context, usageDate string) (model.DailyUsageSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := model.DailyUsageSummary{Date: usageDate}
	for _, row := range m.dailyUsage {
		if row.Date == usageDate {
			out.PromptTokens += row.PromptTokens
			out.CompletionTokens += row.CompletionTokens
			out.RequestCount += row.RequestCount
		}
	}
	out.TotalTokens = out.PromptTokens + out.CompletionTokens
	return out, nil
}

func (m *mockRepo) CreateNotificationChannel(_ context.Context, nc *model.NotificationChannel) (*model.NotificationChannel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	cp := *nc
	cp.ID = m.nextNotifyID
	m.nextNotifyID++
	cp.CreatedAt = now
	cp.UpdatedAt = now
	m.notifications[cp.ID] = &cp
	out := cp
	return &out, nil
}

func (m *mockRepo) UpdateNotificationChannel(_ context.Context, nc *model.NotificationChannel) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ex, ok := m.notifications[nc.ID]
	if !ok || ex.UserID != nc.UserID {
		return store.ErrNotFound
	}
	cp := *nc
	if cp.EncryptedConfigJSON == "" {
		cp.EncryptedConfigJSON = ex.EncryptedConfigJSON
		cp.MaskedTarget = ex.MaskedTarget
		cp.Provider = ex.Provider
	}
	cp.CreatedAt = ex.CreatedAt
	cp.UpdatedAt = time.Now().UTC()
	m.notifications[nc.ID] = &cp
	return nil
}

func (m *mockRepo) GetNotificationChannel(_ context.Context, userID, id int64) (*model.NotificationChannel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ex, ok := m.notifications[id]
	if !ok || ex.UserID != userID {
		return nil, store.ErrNotFound
	}
	cp := *ex
	return &cp, nil
}

func (m *mockRepo) ListNotificationChannels(_ context.Context, userID int64) ([]model.NotificationChannel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := make([]model.NotificationChannel, 0)
	for _, ex := range m.notifications {
		if ex.UserID == userID {
			res = append(res, *ex)
		}
	}
	sort.Slice(res, func(i, j int) bool { return res[i].ID > res[j].ID })
	return res, nil
}

func (m *mockRepo) DeleteNotificationChannel(_ context.Context, userID, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ex, ok := m.notifications[id]
	if !ok || ex.UserID != userID {
		return store.ErrNotFound
	}
	delete(m.notifications, id)
	return nil
}
