package harness

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

// mockNetRouter 用于单元测试，放行指向本地 httptest.Server 的请求。
type mockNetRouter struct{}

func (m *mockNetRouter) NewSafeHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout}
}

func (m *mockNetRouter) ValidateUpstreamBaseURL(string) error { return nil }

// mockRepo 提供线程安全的内存存储，实现 store.Repository 契约。
type mockRepo struct {
	mu            sync.Mutex
	users         map[int64]model.User
	channels      map[int64]model.UpstreamChannel
	keysByHash    map[string]model.GatewayKey
	sandboxEnvs   map[int64]map[string]model.SandboxEnvVar
	nextEnvID     int64
	trajectories  map[string]model.TurnTrajectory
	responses     map[string]model.ResponseRecord
	userFiles     map[string]model.UserFile
	skills        map[string]model.Skill
	agents        map[string]model.AgentProfile
	sessions      map[string]model.AgentSession
	sessionEvents map[string][]model.AgentSessionEvent
	automations   map[string]model.AgentAutomation
	invocations   map[string][]model.AutomationInvocation
	usageRows     []mockUsageRecord
	notifications map[int64]model.NotificationChannel
}

func newMockRepo() *mockRepo {
	return &mockRepo{
		users:         make(map[int64]model.User),
		channels:      make(map[int64]model.UpstreamChannel),
		keysByHash:    make(map[string]model.GatewayKey),
		sandboxEnvs:   make(map[int64]map[string]model.SandboxEnvVar),
		trajectories:  make(map[string]model.TurnTrajectory),
		responses:     make(map[string]model.ResponseRecord),
		userFiles:     make(map[string]model.UserFile),
		skills:        make(map[string]model.Skill),
		agents:        make(map[string]model.AgentProfile),
		sessions:      make(map[string]model.AgentSession),
		sessionEvents: make(map[string][]model.AgentSessionEvent),
		automations:   make(map[string]model.AgentAutomation),
		invocations:   make(map[string][]model.AutomationInvocation),
	}
}

func (r *mockRepo) seedAuth(user model.User, ch model.UpstreamChannel, plainKey string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.users[user.ID] = user
	r.channels[ch.ID] = ch
	hash := crypto.HashToken(plainKey)
	r.keysByHash[hash] = model.GatewayKey{
		ID:        user.ID*100 + ch.ID,
		UserID:    user.ID,
		ChannelID: ch.ID,
		KeyHash:   hash,
	}
}

func (r *mockRepo) CreateUser(context.Context, string, string, model.UserRole, model.UserStatus, int) (*model.User, error) {
	return nil, errors.New("未实现")
}
func (r *mockRepo) BootstrapFirstAdmin(context.Context, string, string, int) (*model.User, error) {
	return nil, errors.New("未实现")
}
func (r *mockRepo) RegisterUserWithInviteCode(context.Context, string, string, string, time.Time) (*model.User, error) {
	return nil, errors.New("未实现")
}
func (r *mockRepo) CreateInviteCode(context.Context, *model.InviteCode) (*model.InviteCode, error) {
	return nil, errors.New("未实现")
}
func (r *mockRepo) ListInviteCodes(context.Context) ([]model.InviteCode, error) {
	return nil, nil
}
func (r *mockRepo) DeleteInviteCode(context.Context, int64) error {
	return nil
}
func (r *mockRepo) GetUserByUsername(context.Context, string) (*model.User, error) {
	return nil, store.ErrNotFound
}
func (r *mockRepo) GetUserByID(_ context.Context, id int64) (*model.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.users[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := u
	return &cp, nil
}
func (r *mockRepo) CountUsers(context.Context) (int, error) { return len(r.users), nil }
func (r *mockRepo) ListUsers(context.Context) ([]model.User, error) {
	return nil, nil
}
func (r *mockRepo) UpdateUserStatusAndQuota(context.Context, int64, model.UserStatus, int) error {
	return nil
}
func (r *mockRepo) UpdateUserPassword(context.Context, int64, string) error {
	return nil
}
func (r *mockRepo) CreateWebSession(context.Context, string, int64, time.Time) error { return nil }
func (r *mockRepo) GetUserByWebSession(context.Context, string, time.Time) (*model.User, error) {
	return nil, store.ErrNotFound
}
func (r *mockRepo) DeleteWebSession(context.Context, string) error    { return nil }
func (r *mockRepo) DeleteUserWebSessions(context.Context, int64) error { return nil }
func (r *mockRepo) CreateUpstreamChannel(context.Context, *model.UpstreamChannel) (*model.UpstreamChannel, error) {
	return nil, nil
}
func (r *mockRepo) UpdateUpstreamChannel(context.Context, *model.UpstreamChannel) error { return nil }
func (r *mockRepo) DeleteUpstreamChannel(context.Context, int64, int64) error           { return nil }
func (r *mockRepo) GetUpstreamChannel(_ context.Context, userID, channelID int64) (*model.UpstreamChannel, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ch, ok := r.channels[channelID]
	if !ok || ch.UserID != userID {
		return nil, store.ErrNotFound
	}
	cp := ch
	return &cp, nil
}
func (r *mockRepo) ListUpstreamChannels(_ context.Context, userID int64) ([]model.UpstreamChannel, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []model.UpstreamChannel
	for _, ch := range r.channels {
		if ch.UserID == userID {
			out = append(out, ch)
		}
	}
	return out, nil
}
func (r *mockRepo) CreateGatewayKey(context.Context, *model.GatewayKey) (*model.GatewayKey, error) {
	return nil, nil
}
func (r *mockRepo) GetGatewayKeyByID(_ context.Context, userID, keyID int64) (*model.GatewayKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, gk := range r.keysByHash {
		if gk.UserID == userID && gk.ID == keyID {
			copied := gk
			return &copied, nil
		}
	}
	return nil, store.ErrNotFound
}
func (r *mockRepo) ListGatewayKeys(context.Context, int64) ([]model.GatewayKey, error) {
	return nil, nil
}
func (r *mockRepo) DeleteGatewayKey(context.Context, int64, int64) error { return nil }

func (r *mockRepo) LookupGatewayKey(_ context.Context, keyHash string) (*model.User, *model.UpstreamChannel, int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	gk, ok := r.keysByHash[keyHash]
	if !ok {
		return nil, nil, 0, store.ErrNotFound
	}
	u := r.users[gk.UserID]
	ch := r.channels[gk.ChannelID]
	return &u, &ch, gk.ID, nil
}

func (r *mockRepo) UpsertUserSandboxEnv(_ context.Context, env *model.SandboxEnvVar) (*model.SandboxEnvVar, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sandboxEnvs[env.UserID] == nil {
		r.sandboxEnvs[env.UserID] = make(map[string]model.SandboxEnvVar)
	}
	now := time.Now()
	copied := *env
	if existing, ok := r.sandboxEnvs[env.UserID][env.Key]; ok {
		copied.ID = existing.ID
		copied.CreatedAt = existing.CreatedAt
		copied.UpdatedAt = now
	} else {
		r.nextEnvID++
		copied.ID = r.nextEnvID
		copied.CreatedAt = now
		copied.UpdatedAt = now
	}
	r.sandboxEnvs[env.UserID][env.Key] = copied
	return &copied, nil
}

func (r *mockRepo) ListUserSandboxEnvs(_ context.Context, userID int64) ([]model.SandboxEnvVar, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	userMap := r.sandboxEnvs[userID]
	if len(userMap) == 0 {
		return nil, nil
	}
	keys := make([]string, 0, len(userMap))
	for k := range userMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]model.SandboxEnvVar, 0, len(keys))
	for _, k := range keys {
		out = append(out, userMap[k])
	}
	return out, nil
}

func (r *mockRepo) DeleteUserSandboxEnv(_ context.Context, userID, envID int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	userMap := r.sandboxEnvs[userID]
	for k, v := range userMap {
		if v.ID == envID {
			delete(userMap, k)
			return nil
		}
	}
	return store.ErrNotFound
}

func (r *mockRepo) CreateUserFile(_ context.Context, f *model.UserFile) (*model.UserFile, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	copied := *f
	r.userFiles[f.ID] = copied
	return &copied, nil
}

func (r *mockRepo) GetUserFile(_ context.Context, userID int64, fileID string) (*model.UserFile, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.userFiles[fileID]
	if !ok || f.UserID != userID {
		return nil, store.ErrNotFound
	}
	copied := f
	return &copied, nil
}

func (r *mockRepo) ListUserFiles(_ context.Context, userID int64) ([]model.UserFile, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []model.UserFile
	for _, f := range r.userFiles {
		if f.UserID == userID {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (r *mockRepo) DeleteUserFile(_ context.Context, userID int64, fileID string) (*model.UserFile, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	f, ok := r.userFiles[fileID]
	if !ok || f.UserID != userID {
		return nil, store.ErrNotFound
	}
	delete(r.userFiles, fileID)
	copied := f
	return &copied, nil
}

func (r *mockRepo) CreateSkill(_ context.Context, sk *model.Skill) (*model.Skill, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, existing := range r.skills {
		if existing.UserID == sk.UserID && existing.Name == sk.Name {
			return nil, store.ErrAlreadyExists
		}
	}
	copied := *sk
	r.skills[sk.ID] = copied
	return &copied, nil
}

func (r *mockRepo) UpdateSkill(_ context.Context, sk *model.Skill) (*model.Skill, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	existing, ok := r.skills[sk.ID]
	if !ok || existing.UserID != sk.UserID {
		return nil, store.ErrNotFound
	}
	copied := *sk
	r.skills[sk.ID] = copied
	return &copied, nil
}

func (r *mockRepo) GetSkill(_ context.Context, userID int64, skillID string) (*model.Skill, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sk, ok := r.skills[skillID]
	if !ok || sk.UserID != userID {
		return nil, store.ErrNotFound
	}
	copied := sk
	return &copied, nil
}

func (r *mockRepo) ListSkills(_ context.Context, userID int64) ([]model.Skill, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []model.Skill
	for _, sk := range r.skills {
		if sk.UserID == userID {
			out = append(out, sk)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (r *mockRepo) DeleteSkill(_ context.Context, userID int64, skillID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	sk, ok := r.skills[skillID]
	if !ok || sk.UserID != userID {
		return store.ErrNotFound
	}
	delete(r.skills, skillID)
	return nil
}

func (r *mockRepo) CreateAgentProfile(_ context.Context, ag *model.AgentProfile) (*model.AgentProfile, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	copied := *ag
	copied.SkillIDs = append([]string(nil), ag.SkillIDs...)
	copied.EnvKeys = append([]string(nil), ag.EnvKeys...)
	r.agents[ag.ID] = copied
	return &copied, nil
}

func (r *mockRepo) UpdateAgentProfile(_ context.Context, ag *model.AgentProfile) (*model.AgentProfile, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	existing, ok := r.agents[ag.ID]
	if !ok || existing.UserID != ag.UserID {
		return nil, store.ErrNotFound
	}
	copied := *ag
	copied.SkillIDs = append([]string(nil), ag.SkillIDs...)
	copied.EnvKeys = append([]string(nil), ag.EnvKeys...)
	r.agents[ag.ID] = copied
	return &copied, nil
}

func (r *mockRepo) GetAgentProfile(_ context.Context, userID int64, agentID string) (*model.AgentProfile, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ag, ok := r.agents[agentID]
	if !ok || ag.UserID != userID {
		return nil, store.ErrNotFound
	}
	copied := ag
	copied.SkillIDs = append([]string(nil), ag.SkillIDs...)
	copied.EnvKeys = append([]string(nil), ag.EnvKeys...)
	return &copied, nil
}

func (r *mockRepo) ListAgentProfiles(_ context.Context, userID int64) ([]model.AgentProfile, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []model.AgentProfile
	for _, ag := range r.agents {
		if ag.UserID == userID {
			copied := ag
			copied.SkillIDs = append([]string(nil), ag.SkillIDs...)
			copied.EnvKeys = append([]string(nil), ag.EnvKeys...)
			out = append(out, copied)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (r *mockRepo) DeleteAgentProfile(_ context.Context, userID int64, agentID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	ag, ok := r.agents[agentID]
	if !ok || ag.UserID != userID {
		return store.ErrNotFound
	}
	delete(r.agents, agentID)
	return nil
}

func (r *mockRepo) CreateAgentSession(_ context.Context, sess *model.AgentSession) (*model.AgentSession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	copied := *sess
	copied.Messages = append([]model.ChatMessage(nil), sess.Messages...)
	r.sessions[sess.ID] = copied
	return &copied, nil
}

func (r *mockRepo) GetAgentSession(_ context.Context, userID int64, sessionID string) (*model.AgentSession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sess, ok := r.sessions[sessionID]
	if !ok || sess.UserID != userID {
		return nil, store.ErrNotFound
	}
	copied := sess
	copied.Messages = append([]model.ChatMessage(nil), sess.Messages...)
	return &copied, nil
}

func (r *mockRepo) ListAgentSessions(_ context.Context, userID int64) ([]model.AgentSession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []model.AgentSession
	for _, sess := range r.sessions {
		if sess.UserID == userID {
			copied := sess
			copied.Messages = append([]model.ChatMessage(nil), sess.Messages...)
			out = append(out, copied)
		}
	}
	return out, nil
}

func (r *mockRepo) UpdateAgentSession(_ context.Context, sess *model.AgentSession) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	existing, ok := r.sessions[sess.ID]
	if !ok || existing.UserID != sess.UserID {
		return store.ErrNotFound
	}
	copied := *sess
	copied.Messages = append([]model.ChatMessage(nil), sess.Messages...)
	if existing.LastSeq > copied.LastSeq {
		copied.LastSeq = existing.LastSeq
	}
	r.sessions[sess.ID] = copied
	return nil
}

func (r *mockRepo) DeleteAgentSession(_ context.Context, userID int64, sessionID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	existing, ok := r.sessions[sessionID]
	if !ok || existing.UserID != userID {
		return store.ErrNotFound
	}
	delete(r.sessions, sessionID)
	delete(r.sessionEvents, sessionID)
	return nil
}

func (r *mockRepo) AppendAgentSessionEvent(_ context.Context, sessionID, turnID, eventType string, payload []byte) (*model.AgentSessionEvent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	sess, ok := r.sessions[sessionID]
	if !ok {
		return nil, store.ErrNotFound
	}
	sess.LastSeq++
	ev := model.AgentSessionEvent{
		SessionID: sessionID,
		Seq:       sess.LastSeq,
		TurnID:    turnID,
		Type:      eventType,
		Payload:   append([]byte(nil), payload...),
		CreatedAt: time.Now(),
	}
	r.sessions[sessionID] = sess
	r.sessionEvents[sessionID] = append(r.sessionEvents[sessionID], ev)
	return &ev, nil
}

func (r *mockRepo) ListAgentSessionEventsAfter(_ context.Context, sessionID string, afterSeq int64, limit int) ([]model.AgentSessionEvent, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.sessionEvents[sessionID]
	var out []model.AgentSessionEvent
	for _, ev := range list {
		if ev.Seq > afterSeq {
			out = append(out, ev)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (r *mockRepo) CreateAutomation(_ context.Context, auto *model.AgentAutomation) (*model.AgentAutomation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.automations[auto.ID]; ok {
		return nil, store.ErrAlreadyExists
	}
	now := time.Now().UTC()
	cp := *auto
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = now
	}
	cp.UpdatedAt = now
	if ch, ok := r.channels[cp.ChannelID]; ok {
		cp.ChannelName = ch.Name
	}
	if cp.AgentID != "" {
		if ag, ok := r.agents[cp.AgentID]; ok {
			cp.AgentName = ag.Name
		}
	}
	r.automations[cp.ID] = cp
	return &cp, nil
}

func (r *mockRepo) UpdateAutomation(_ context.Context, auto *model.AgentAutomation) (*model.AgentAutomation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ex, ok := r.automations[auto.ID]
	if !ok || ex.UserID != auto.UserID {
		return nil, store.ErrNotFound
	}
	cp := *auto
	cp.CreatedAt = ex.CreatedAt
	cp.CreatedByTool = ex.CreatedByTool
	cp.UpdatedAt = time.Now().UTC()
	if ch, ok := r.channels[cp.ChannelID]; ok {
		cp.ChannelName = ch.Name
	}
	if cp.AgentID != "" {
		if ag, ok := r.agents[cp.AgentID]; ok {
			cp.AgentName = ag.Name
		}
	}
	r.automations[cp.ID] = cp
	return &cp, nil
}

func (r *mockRepo) GetAutomation(_ context.Context, userID int64, automationID string) (*model.AgentAutomation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ex, ok := r.automations[automationID]
	if !ok || ex.UserID != userID {
		return nil, store.ErrNotFound
	}
	cp := ex
	return &cp, nil
}

func (r *mockRepo) ListAutomations(_ context.Context, userID int64) ([]model.AgentAutomation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]model.AgentAutomation, 0)
	for _, ex := range r.automations {
		if ex.UserID == userID {
			out = append(out, ex)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (r *mockRepo) DeleteAutomation(_ context.Context, userID int64, automationID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	ex, ok := r.automations[automationID]
	if !ok || ex.UserID != userID {
		return store.ErrNotFound
	}
	delete(r.automations, automationID)
	delete(r.invocations, automationID)
	return nil
}

func (r *mockRepo) ListDueAutomations(_ context.Context, now time.Time, limit int) ([]model.AgentAutomation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]model.AgentAutomation, 0)
	for id, ex := range r.automations {
		u, uOK := r.users[ex.UserID]
		if !uOK || u.Status != model.StatusActive {
			if ex.Status == model.AutomationActive {
				ex.Status = model.AutomationPaused
				ex.NextRunAt = nil
				r.automations[id] = ex
			}
			continue
		}
		if ex.Status == model.AutomationActive && ex.NextRunAt != nil && !ex.NextRunAt.After(now) {
			out = append(out, ex)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NextRunAt.Before(*out[j].NextRunAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (r *mockRepo) CreateAutomationInvocation(_ context.Context, inv *model.AutomationInvocation) (*model.AutomationInvocation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *inv
	if cp.StartedAt.IsZero() {
		cp.StartedAt = time.Now().UTC()
	}
	r.invocations[inv.AutomationID] = append([]model.AutomationInvocation{cp}, r.invocations[inv.AutomationID]...)
	return &cp, nil
}

func (r *mockRepo) UpdateAutomationInvocation(_ context.Context, inv *model.AutomationInvocation) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.invocations[inv.AutomationID]
	for i := range list {
		if list[i].ID == inv.ID && list[i].UserID == inv.UserID {
			list[i] = *inv
			r.invocations[inv.AutomationID] = list
			return nil
		}
	}
	return store.ErrNotFound
}

func (r *mockRepo) ListAutomationInvocations(_ context.Context, userID int64, automationID string, limit int) ([]model.AutomationInvocation, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	ex, ok := r.automations[automationID]
	if !ok || ex.UserID != userID {
		return nil, store.ErrNotFound
	}
	list := r.invocations[automationID]
	if limit > 0 && len(list) > limit {
		list = list[:limit]
	}
	out := append([]model.AutomationInvocation(nil), list...)
	return out, nil
}

func (r *mockRepo) UpsertSandbox(context.Context, *model.SandboxInfo) error { return nil }
func (r *mockRepo) GetSandbox(context.Context, string) (*model.SandboxInfo, error) {
	return nil, store.ErrNotFound
}
func (r *mockRepo) ListSandboxesByUser(context.Context, int64) ([]model.SandboxInfo, error) {
	return nil, nil
}
func (r *mockRepo) ListAllSandboxes(context.Context) ([]model.SandboxInfo, error) { return nil, nil }
func (r *mockRepo) DeleteSandboxRecord(context.Context, string) error             { return nil }

func (r *mockRepo) SaveTurnTrajectory(_ context.Context, traj *model.TurnTrajectory) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := fmt.Sprintf("%d:%s", traj.UserID, traj.AnchorHash)
	copied := *traj
	copied.ExpandedMessages = append([]model.ChatMessage(nil), traj.ExpandedMessages...)
	r.trajectories[key] = copied
	return nil
}

func (r *mockRepo) GetTurnTrajectoriesByHashes(_ context.Context, userID int64, hashes []string) (map[string]model.TurnTrajectory, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]model.TurnTrajectory)
	for _, h := range hashes {
		key := fmt.Sprintf("%d:%s", userID, h)
		if traj, ok := r.trajectories[key]; ok {
			out[h] = traj
		}
	}
	return out, nil
}

func (r *mockRepo) SaveResponseRecord(_ context.Context, rec *model.ResponseRecord) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := fmt.Sprintf("%d:%s", rec.UserID, rec.ResponseID)
	copied := *rec
	copied.HistoryMessages = append([]model.ChatMessage(nil), rec.HistoryMessages...)
	r.responses[key] = copied
	return nil
}

func (r *mockRepo) GetResponseRecord(_ context.Context, userID int64, responseID string) (*model.ResponseRecord, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	key := fmt.Sprintf("%d:%s", userID, responseID)
	rec, ok := r.responses[key]
	if !ok {
		return nil, store.ErrNotFound
	}
	copied := rec
	return &copied, nil
}

func (r *mockRepo) DeleteSandboxTrajectories(context.Context, string) error        { return nil }
func (r *mockRepo) PruneExpiredData(context.Context, time.Time, time.Time) error   { return nil }
func (r *mockRepo) Close() error                                                   { return nil }

func setupTestEnv(t *testing.T, upstreamURL string, publicBaseURL string) (*Server, *http.ServeMux, *mockRepo, *mockSandboxManager, *crypto.Vault) {
	t.Helper()
	vault, err := crypto.NewVault("test-master-secret-key-for-harness-suite")
	if err != nil {
		t.Fatalf("初始化 Vault 失败: %v", err)
	}
	encKey, err := vault.EncryptString("sk-stored-upstream-key")
	if err != nil {
		t.Fatalf("加密上游 Key 失败: %v", err)
	}

	repo := newMockRepo()
	repo.seedAuth(
		model.User{ID: 1, Username: "alice", Role: model.RoleUser, Status: model.StatusActive, MaxConcurrentSandboxes: 3},
		model.UpstreamChannel{ID: 10, UserID: 1, Name: "default", BaseURL: upstreamURL, EncryptedAPIKey: encKey, DefaultModel: "gpt-test"},
		"ek_active_key",
	)
	repo.seedAuth(
		model.User{ID: 2, Username: "pending_user", Role: model.RoleUser, Status: model.StatusPending, MaxConcurrentSandboxes: 3},
		model.UpstreamChannel{ID: 20, UserID: 2, Name: "default", BaseURL: upstreamURL, EncryptedAPIKey: encKey},
		"ek_pending_key",
	)
	repo.seedAuth(
		model.User{ID: 3, Username: "disabled_user", Role: model.RoleUser, Status: model.StatusDisabled, MaxConcurrentSandboxes: 3},
		model.UpstreamChannel{ID: 30, UserID: 3, Name: "default", BaseURL: upstreamURL, EncryptedAPIKey: encKey},
		"ek_disabled_key",
	)

	sbx := newMockSandboxManager(t)
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.PublicBaseURL = publicBaseURL
	cfg.Harness.SSEHeartbeatSeconds = 1
	cfg.Harness.ArtifactTTLSeconds = 600

	srv := NewServer(cfg, repo, sbx, vault, &mockNetRouter{})
	t.Cleanup(srv.Close)
	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	return srv, mux, repo, sbx, vault
}

func writeSSEChunk(w http.ResponseWriter, payload any) {
	b, _ := json.Marshal(payload)
	_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func parseClientChatSSE(t *testing.T, raw string) (content, reasoning string, hasToolCalls, sawDone bool) {
	t.Helper()
	var cBuf, rBuf strings.Builder
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "[DONE]" {
			sawDone = true
			continue
		}
		var chunk chatStreamChunk
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			continue
		}
		if len(chunk.Choices) > 0 {
			d := chunk.Choices[0].Delta
			cBuf.WriteString(d.Content)
			rBuf.WriteString(d.ReasoningContent)
			if len(d.ToolCalls) > 0 {
				hasToolCalls = true
			}
		}
	}
	return cBuf.String(), rBuf.String(), hasToolCalls, sawDone
}
