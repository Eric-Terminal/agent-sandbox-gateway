package harness

import (
	"context"
	"sort"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

type mockUsageRecord struct {
	date       string
	userID     int64
	keyID      int64
	channelID  int64
	prompt     int64
	completion int64
	requests   int
}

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

func (r *mockRepo) GetAccessibleUpstreamChannel(_ context.Context, userID, channelID int64) (*model.UpstreamChannel, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ch, ok := r.channels[channelID]
	if !ok || (ch.UserID != userID && !ch.IsShared) {
		return nil, store.ErrNotFound
	}
	cp := ch
	return &cp, nil
}

func (r *mockRepo) ListAvailableChannelsForUser(_ context.Context, userID int64) ([]model.UpstreamChannel, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []model.UpstreamChannel
	for _, ch := range r.channels {
		if ch.UserID == userID || ch.IsShared {
			out = append(out, ch)
		}
	}
	return out, nil
}

func (r *mockRepo) UpdateGatewayKeyLimits(_ context.Context, userID, keyID int64, dailyTokenLimit int64, dailyRequestLimit int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for h, gk := range r.keysByHash {
		if gk.ID == keyID && gk.UserID == userID {
			gk.DailyTokenLimit = dailyTokenLimit
			gk.DailyRequestLimit = dailyRequestLimit
			r.keysByHash[h] = gk
			return nil
		}
	}
	return store.ErrNotFound
}

func (r *mockRepo) RecordTokenUsage(_ context.Context, usageDate string, userID, gatewayKeyID, channelID, promptTokens, completionTokens int64, requests int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if usageDate == "" {
		usageDate = time.Now().UTC().Format("2006-01-02")
	}
	r.usageRows = append(r.usageRows, mockUsageRecord{
		date:       usageDate,
		userID:     userID,
		keyID:      gatewayKeyID,
		channelID:  channelID,
		prompt:     promptTokens,
		completion: completionTokens,
		requests:   requests,
	})
	for h, gk := range r.keysByHash {
		if gk.ID == gatewayKeyID {
			gk.TotalPromptTokens += promptTokens
			gk.TotalCompletionTokens += completionTokens
			gk.TotalRequests += int64(requests)
			r.keysByHash[h] = gk
		}
	}
	return nil
}

func (r *mockRepo) GetKeyDailyUsage(_ context.Context, usageDate string, gatewayKeyID int64) (int64, int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var tokens int64
	var reqs int
	for _, rec := range r.usageRows {
		if rec.date == usageDate && rec.keyID == gatewayKeyID {
			tokens += rec.prompt + rec.completion
			reqs += rec.requests
		}
	}
	return tokens, reqs, nil
}

func (r *mockRepo) GetUserSharedChannelDailyUsage(_ context.Context, usageDate string, userID, channelID int64) (int64, int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var tokens int64
	var reqs int
	for _, rec := range r.usageRows {
		if rec.date == usageDate && rec.userID == userID && rec.channelID == channelID {
			tokens += rec.prompt + rec.completion
			reqs += rec.requests
		}
	}
	return tokens, reqs, nil
}

func (r *mockRepo) GetUserDailyUsage(_ context.Context, usageDate string, userID int64) (model.DailyUsageSummary, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sum := model.DailyUsageSummary{Date: usageDate}
	for _, rec := range r.usageRows {
		if rec.date == usageDate && rec.userID == userID {
			sum.PromptTokens += rec.prompt
			sum.CompletionTokens += rec.completion
			sum.RequestCount += rec.requests
		}
	}
	sum.TotalTokens = sum.PromptTokens + sum.CompletionTokens
	return sum, nil
}

func (r *mockRepo) GetGlobalDailyUsage(_ context.Context, usageDate string) (model.DailyUsageSummary, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sum := model.DailyUsageSummary{Date: usageDate}
	for _, rec := range r.usageRows {
		if rec.date == usageDate {
			sum.PromptTokens += rec.prompt
			sum.CompletionTokens += rec.completion
			sum.RequestCount += rec.requests
		}
	}
	sum.TotalTokens = sum.PromptTokens + sum.CompletionTokens
	return sum, nil
}

func (r *mockRepo) CreateNotificationChannel(_ context.Context, nc *model.NotificationChannel) (*model.NotificationChannel, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.notifications == nil {
		r.notifications = make(map[int64]model.NotificationChannel)
	}
	cp := *nc
	if cp.ID == 0 {
		cp.ID = int64(len(r.notifications) + 1)
	}
	r.notifications[cp.ID] = cp
	return &cp, nil
}

func (r *mockRepo) UpdateNotificationChannel(_ context.Context, nc *model.NotificationChannel) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.notifications == nil {
		return store.ErrNotFound
	}
	ex, ok := r.notifications[nc.ID]
	if !ok || ex.UserID != nc.UserID {
		return store.ErrNotFound
	}
	r.notifications[nc.ID] = *nc
	return nil
}

func (r *mockRepo) GetNotificationChannel(_ context.Context, userID, id int64) (*model.NotificationChannel, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ex, ok := r.notifications[id]
	if !ok || ex.UserID != userID {
		return nil, store.ErrNotFound
	}
	cp := ex
	return &cp, nil
}

func (r *mockRepo) ListNotificationChannels(_ context.Context, userID int64) ([]model.NotificationChannel, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []model.NotificationChannel
	for _, ex := range r.notifications {
		if ex.UserID == userID {
			out = append(out, ex)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (r *mockRepo) DeleteNotificationChannel(_ context.Context, userID, id int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	ex, ok := r.notifications[id]
	if !ok || ex.UserID != userID {
		return store.ErrNotFound
	}
	delete(r.notifications, id)
	return nil
}
