package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

// mockRepo 提供线程安全的内存存储实现，用于隔离验证控制面业务逻辑与鉴权链路。
type mockRepo struct {
	mu                   sync.Mutex
	nextUserID           int64
	nextInviteID         int64
	nextChanID           int64
	nextKeyID            int64
	nextEnvID            int64
	nextPasskeyID        int64
	nextNotifyID         int64
	forceBootstrapClosed bool
	users                map[int64]*model.User
	invites              map[int64]*model.InviteCode
	sessions             map[string]mockSession
	channels             map[int64]*model.UpstreamChannel
	keys                 map[int64]*model.GatewayKey
	sandboxEnvs          map[int64]*model.SandboxEnvVar
	skills               map[string]*model.Skill
	agents               map[string]*model.AgentProfile
	sandboxes            map[string]*model.SandboxInfo
	automations          map[string]*model.AgentAutomation
	invocations          map[string][]*model.AutomationInvocation
	totps                map[int64]*model.UserTOTP
	passkeys             map[int64]*model.UserPasskey
	recoveryCodes        map[int64]map[string]bool // userID -> codeHash -> used
	notifications        map[int64]*model.NotificationChannel
	dailyUsage           map[string]model.DailyUsageSummary
}

type mockSession struct {
	userID    int64
	expiresAt time.Time
}

func newMockRepo() *mockRepo {
	return &mockRepo{
		nextUserID:   1,
		nextInviteID: 1,
		nextChanID:   1,
		nextKeyID:     1,
		nextEnvID:     1,
		nextPasskeyID: 1,
		nextNotifyID:  1,
		users:         make(map[int64]*model.User),
		invites:      make(map[int64]*model.InviteCode),
		sessions:     make(map[string]mockSession),
		channels:     make(map[int64]*model.UpstreamChannel),
		keys:         make(map[int64]*model.GatewayKey),
		sandboxEnvs:  make(map[int64]*model.SandboxEnvVar),
		skills:       make(map[string]*model.Skill),
		agents:       make(map[string]*model.AgentProfile),
		sandboxes:    make(map[string]*model.SandboxInfo),
		automations:   make(map[string]*model.AgentAutomation),
		invocations:   make(map[string][]*model.AutomationInvocation),
		totps:         make(map[int64]*model.UserTOTP),
		passkeys:      make(map[int64]*model.UserPasskey),
		recoveryCodes: make(map[int64]map[string]bool),
		notifications: make(map[int64]*model.NotificationChannel),
		dailyUsage:    make(map[string]model.DailyUsageSummary),
	}
}

func (m *mockRepo) CreateUser(_ context.Context, username, passwordHash string, role model.UserRole, status model.UserStatus, maxSandboxes int) (*model.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Username == username {
			return nil, store.ErrAlreadyExists
		}
	}
	now := time.Now().UTC()
	u := &model.User{
		ID:                     m.nextUserID,
		Username:               username,
		PasswordHash:           passwordHash,
		Role:                   role,
		Status:                 status,
		MaxConcurrentSandboxes: maxSandboxes,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	m.nextUserID++
	m.users[u.ID] = u
	cp := *u
	return &cp, nil
}

func (m *mockRepo) BootstrapFirstAdmin(_ context.Context, username, passwordHash string, maxSandboxes int) (*model.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.forceBootstrapClosed || len(m.users) > 0 {
		return nil, store.ErrBootstrapClosed
	}
	now := time.Now().UTC()
	u := &model.User{
		ID:                     m.nextUserID,
		Username:               username,
		PasswordHash:           passwordHash,
		Role:                   model.RoleAdmin,
		Status:                 model.StatusActive,
		MaxConcurrentSandboxes: maxSandboxes,
		CreatedAt:              now,
		UpdatedAt:              now,
	}
	m.nextUserID++
	m.users[u.ID] = u
	cp := *u
	return &cp, nil
}

func (m *mockRepo) RegisterUserWithInviteCode(_ context.Context, username, passwordHash, inviteCode string, now time.Time) (*model.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	code := strings.ToUpper(strings.TrimSpace(inviteCode))
	var matched *model.InviteCode
	for _, inv := range m.invites {
		if strings.EqualFold(inv.Code, code) {
			matched = inv
			break
		}
	}
	if matched == nil || matched.UsedCount >= matched.MaxUses {
		return nil, store.ErrInvalidInviteCode
	}
	if matched.ExpiresAt != nil && !now.Before(*matched.ExpiresAt) {
		return nil, store.ErrInvalidInviteCode
	}

	for _, u := range m.users {
		if u.Username == username {
			return nil, store.ErrAlreadyExists
		}
	}

	matched.UsedCount++
	ts := now.UTC()
	u := &model.User{
		ID:                     m.nextUserID,
		Username:               username,
		PasswordHash:           passwordHash,
		Role:                   model.RoleUser,
		Status:                 model.StatusActive,
		InviteCode:             matched.Code,
		MaxConcurrentSandboxes: matched.MaxConcurrentSandboxes,
		CreatedAt:              ts,
		UpdatedAt:              ts,
	}
	m.nextUserID++
	m.users[u.ID] = u
	cp := *u
	return &cp, nil
}

func cloneInvite(inv *model.InviteCode) model.InviteCode {
	cp := *inv
	if inv.ExpiresAt != nil {
		t := *inv.ExpiresAt
		cp.ExpiresAt = &t
	}
	return cp
}

func (m *mockRepo) CreateInviteCode(_ context.Context, invite *model.InviteCode) (*model.InviteCode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.invites {
		if strings.EqualFold(existing.Code, invite.Code) {
			return nil, store.ErrAlreadyExists
		}
	}
	cp := cloneInvite(invite)
	cp.ID = m.nextInviteID
	cp.UsedCount = 0
	cp.CreatedAt = time.Now().UTC()
	m.nextInviteID++
	m.invites[cp.ID] = &cp
	out := cloneInvite(&cp)
	return &out, nil
}

func (m *mockRepo) ListInviteCodes(_ context.Context) ([]model.InviteCode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := make([]model.InviteCode, 0, len(m.invites))
	for _, inv := range m.invites {
		res = append(res, cloneInvite(inv))
	}
	return res, nil
}

func (m *mockRepo) DeleteInviteCode(_ context.Context, inviteID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.invites[inviteID]; !ok {
		return store.ErrNotFound
	}
	delete(m.invites, inviteID)
	return nil
}

func (m *mockRepo) GetUserByUsername(_ context.Context, username string) (*model.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.Username == username {
			cp := *u
			return &cp, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *mockRepo) GetUserByID(_ context.Context, id int64) (*model.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := *u
	return &cp, nil
}

func (m *mockRepo) CountUsers(_ context.Context) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.users), nil
}

func (m *mockRepo) ListUsers(_ context.Context) ([]model.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := make([]model.User, 0, len(m.users))
	for _, u := range m.users {
		res = append(res, *u)
	}
	return res, nil
}

func (m *mockRepo) UpdateUserStatusAndQuota(_ context.Context, userID int64, status model.UserStatus, maxSandboxes int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	u.Status = status
	u.MaxConcurrentSandboxes = maxSandboxes
	u.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *mockRepo) UpdateUserPassword(_ context.Context, userID int64, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[userID]
	if !ok {
		return store.ErrNotFound
	}
	u.PasswordHash = passwordHash
	u.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *mockRepo) CreateWebSession(_ context.Context, tokenHash string, userID int64, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[tokenHash] = mockSession{userID: userID, expiresAt: expiresAt}
	return nil
}

func (m *mockRepo) GetUserByWebSession(_ context.Context, tokenHash string, now time.Time) (*model.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sess, ok := m.sessions[tokenHash]
	if !ok || now.After(sess.expiresAt) {
		return nil, store.ErrUnauthorized
	}
	u, ok := m.users[sess.userID]
	if !ok {
		return nil, store.ErrUnauthorized
	}
	cp := *u
	return &cp, nil
}

func (m *mockRepo) DeleteWebSession(_ context.Context, tokenHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, tokenHash)
	return nil
}

func (m *mockRepo) DeleteUserWebSessions(_ context.Context, userID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, sess := range m.sessions {
		if sess.userID == userID {
			delete(m.sessions, k)
		}
	}
	return nil
}

func (m *mockRepo) CreateUpstreamChannel(_ context.Context, ch *model.UpstreamChannel) (*model.UpstreamChannel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	cp := *ch
	cp.ID = m.nextChanID
	cp.CreatedAt = now
	cp.UpdatedAt = now
	m.nextChanID++
	m.channels[cp.ID] = &cp
	out := cp
	return &out, nil
}

func (m *mockRepo) UpdateUpstreamChannel(_ context.Context, ch *model.UpstreamChannel) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.channels[ch.ID]
	if !ok || existing.UserID != ch.UserID {
		return store.ErrNotFound
	}
	cp := *ch
	cp.UpdatedAt = time.Now().UTC()
	m.channels[ch.ID] = &cp
	return nil
}

func (m *mockRepo) DeleteUpstreamChannel(_ context.Context, userID, channelID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	existing, ok := m.channels[channelID]
	if !ok || existing.UserID != userID {
		return store.ErrNotFound
	}
	delete(m.channels, channelID)
	return nil
}

func (m *mockRepo) GetUpstreamChannel(_ context.Context, userID, channelID int64) (*model.UpstreamChannel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, ok := m.channels[channelID]
	if !ok || ch.UserID != userID {
		return nil, store.ErrNotFound
	}
	cp := *ch
	return &cp, nil
}

func (m *mockRepo) ListUpstreamChannels(_ context.Context, userID int64) ([]model.UpstreamChannel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := make([]model.UpstreamChannel, 0)
	for _, ch := range m.channels {
		if ch.UserID == userID {
			res = append(res, *ch)
		}
	}
	return res, nil
}

func (m *mockRepo) CreateGatewayKey(_ context.Context, key *model.GatewayKey) (*model.GatewayKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *key
	cp.ID = m.nextKeyID
	cp.CreatedAt = time.Now().UTC()
	m.nextKeyID++
	m.keys[cp.ID] = &cp
	out := cp
	return &out, nil
}

func (m *mockRepo) GetGatewayKeyByID(_ context.Context, userID, keyID int64) (*model.GatewayKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[keyID]
	if !ok || k.UserID != userID {
		return nil, store.ErrNotFound
	}
	cp := *k
	return &cp, nil
}

func (m *mockRepo) ListGatewayKeys(_ context.Context, userID int64) ([]model.GatewayKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := make([]model.GatewayKey, 0)
	for _, k := range m.keys {
		if k.UserID == userID {
			cp := *k
			if ch, ok := m.channels[k.ChannelID]; ok {
				cp.ChannelName = ch.Name
			}
			if k.AgentID != "" {
				if ag, ok := m.agents[k.AgentID]; ok {
					cp.AgentName = ag.Name
				}
			}
			res = append(res, cp)
		}
	}
	return res, nil
}

func (m *mockRepo) DeleteGatewayKey(_ context.Context, userID, keyID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.keys[keyID]
	if !ok || k.UserID != userID {
		return store.ErrNotFound
	}
	delete(m.keys, keyID)
	return nil
}

func (m *mockRepo) LookupGatewayKey(_ context.Context, _ string) (*model.User, *model.UpstreamChannel, int64, error) {
	return nil, nil, 0, store.ErrNotFound
}

func (m *mockRepo) UpsertUserSandboxEnv(_ context.Context, env *model.SandboxEnvVar) (*model.SandboxEnvVar, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	for _, existing := range m.sandboxEnvs {
		if existing.UserID == env.UserID && existing.Key == env.Key {
			existing.EncryptedValue = env.EncryptedValue
			existing.MaskedValue = env.MaskedValue
			existing.Description = env.Description
			existing.UpdatedAt = now
			cp := *existing
			return &cp, nil
		}
	}
	cp := *env
	cp.ID = m.nextEnvID
	cp.CreatedAt = now
	cp.UpdatedAt = now
	m.nextEnvID++
	m.sandboxEnvs[cp.ID] = &cp
	out := cp
	return &out, nil
}

func (m *mockRepo) ListUserSandboxEnvs(_ context.Context, userID int64) ([]model.SandboxEnvVar, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := make([]model.SandboxEnvVar, 0)
	for _, item := range m.sandboxEnvs {
		if item.UserID == userID {
			res = append(res, *item)
		}
	}
	sort.Slice(res, func(i, j int) bool {
		return res[i].Key < res[j].Key
	})
	return res, nil
}

func (m *mockRepo) DeleteUserSandboxEnv(_ context.Context, userID, envID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := m.sandboxEnvs[envID]
	if !ok || item.UserID != userID {
		return store.ErrNotFound
	}
	delete(m.sandboxEnvs, envID)
	return nil
}

func (m *mockRepo) SaveTurnTrajectory(_ context.Context, _ *model.TurnTrajectory) error { return nil }
func (m *mockRepo) GetTurnTrajectoriesByHashes(_ context.Context, _ int64, _ []string) (map[string]model.TurnTrajectory, error) {
	return nil, nil
}
func (m *mockRepo) SaveResponseRecord(_ context.Context, _ *model.ResponseRecord) error { return nil }
func (m *mockRepo) GetResponseRecord(_ context.Context, _ int64, _ string) (*model.ResponseRecord, error) {
	return nil, store.ErrNotFound
}
func (m *mockRepo) DeleteSandboxTrajectories(_ context.Context, _ string) error { return nil }
func (m *mockRepo) PruneExpiredData(_ context.Context, _, _ time.Time) error    { return nil }
func (m *mockRepo) Close() error                                                { return nil }

// mockSandboxManager 模拟沙箱列表查询、重置与彻底销毁行为。
type mockSandboxManager struct {
	mu           sync.Mutex
	repo         *mockRepo
	items        map[string]model.SandboxInfo
	resetRecords []struct {
		userID int64
		id     string
		wipe   bool
	}
	destroyRecords []struct {
		userID int64
		id     string
	}
}

func newMockSandboxManager() *mockSandboxManager {
	return &mockSandboxManager{items: make(map[string]model.SandboxInfo)}
}

func (m *mockSandboxManager) Acquire(_ context.Context, _ int64, _ int, _ string) (*model.SandboxInfo, error) {
	return nil, errors.New("not implemented")
}
func (m *mockSandboxManager) Exec(_ context.Context, _ string, _ sandbox.ExecRequest) (*sandbox.ExecResult, error) {
	return nil, errors.New("not implemented")
}
func (m *mockSandboxManager) ReadFile(_ context.Context, _, _ string, _, _ int) (string, error) {
	return "", errors.New("not implemented")
}
func (m *mockSandboxManager) WriteFile(_ context.Context, _, _, _ string) error { return errors.New("not implemented") }
func (m *mockSandboxManager) ApplyPatch(_ context.Context, _, _ string) (string, error) {
	return "", errors.New("not implemented")
}
func (m *mockSandboxManager) ListByUser(_ context.Context, userID int64) ([]model.SandboxInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := make([]model.SandboxInfo, 0)
	for _, item := range m.items {
		if item.UserID == userID {
			res = append(res, item)
		}
	}
	return res, nil
}
func (m *mockSandboxManager) Reset(_ context.Context, userID int64, sandboxID string, wipeWorkspace bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := m.items[sandboxID]
	if !ok || item.UserID != userID {
		return sandbox.ErrSandboxNotFound
	}
	m.resetRecords = append(m.resetRecords, struct {
		userID int64
		id     string
		wipe   bool
	}{userID: userID, id: sandboxID, wipe: wipeWorkspace})
	if wipeWorkspace {
		delete(m.items, sandboxID)
		if m.repo != nil {
			_ = m.repo.DeleteSandboxRecord(context.Background(), sandboxID)
		}
	} else {
		item.State = model.SandboxStopped
		m.items[sandboxID] = item
		if m.repo != nil {
			_ = m.repo.UpsertSandbox(context.Background(), &item)
		}
	}
	return nil
}
func (m *mockSandboxManager) Destroy(_ context.Context, userID int64, sandboxID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	item, ok := m.items[sandboxID]
	if !ok || item.UserID != userID {
		return sandbox.ErrSandboxNotFound
	}
	m.destroyRecords = append(m.destroyRecords, struct {
		userID int64
		id     string
	}{userID: userID, id: sandboxID})
	delete(m.items, sandboxID)
	if m.repo != nil {
		_ = m.repo.DeleteSandboxRecord(context.Background(), sandboxID)
	}
	return nil
}
func (m *mockSandboxManager) FindSandboxByIP(_ string) (string, int64, bool) { return "", 0, false }
func (m *mockSandboxManager) StartLifecycleWorker(_ context.Context)         {}
func (m *mockSandboxManager) Close() error                                   { return nil }

// mockNetRouter 模拟上游 Base URL 校验（强制 HTTPS 且拦截常见内网与保留地址）。
type mockNetRouter struct{}

func (mockNetRouter) NewSafeHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout}
}

func (mockNetRouter) ValidateUpstreamBaseURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return errors.New("仅允许合法的 HTTPS 上游地址")
	}
	host := strings.ToLower(u.Hostname())
	blockedPrefixes := []string{"127.", "10.", "192.168.", "169.254.", "localhost", "::1"}
	for _, p := range blockedPrefixes {
		if host == p || strings.HasPrefix(host, p) {
			return errors.New("禁止访问本地回环或内网保留地址")
		}
	}
	return nil
}
