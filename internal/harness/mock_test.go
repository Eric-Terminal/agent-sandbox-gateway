package harness

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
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
	mu           sync.Mutex
	users        map[int64]model.User
	channels     map[int64]model.UpstreamChannel
	keysByHash   map[string]model.GatewayKey
	sandboxEnvs  map[int64]map[string]model.SandboxEnvVar
	nextEnvID    int64
	trajectories map[string]model.TurnTrajectory
	responses    map[string]model.ResponseRecord
}

func newMockRepo() *mockRepo {
	return &mockRepo{
		users:        make(map[int64]model.User),
		channels:     make(map[int64]model.UpstreamChannel),
		keysByHash:   make(map[string]model.GatewayKey),
		sandboxEnvs:  make(map[int64]map[string]model.SandboxEnvVar),
		trajectories: make(map[string]model.TurnTrajectory),
		responses:    make(map[string]model.ResponseRecord),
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
func (r *mockRepo) GetUserByID(context.Context, int64) (*model.User, error) {
	return nil, store.ErrNotFound
}
func (r *mockRepo) CountUsers(context.Context) (int, error) { return len(r.users), nil }
func (r *mockRepo) ListUsers(context.Context) ([]model.User, error) {
	return nil, nil
}
func (r *mockRepo) UpdateUserStatusAndQuota(context.Context, int64, model.UserStatus, int) error {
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
func (r *mockRepo) GetUpstreamChannel(context.Context, int64, int64) (*model.UpstreamChannel, error) {
	return nil, store.ErrNotFound
}
func (r *mockRepo) ListUpstreamChannels(context.Context, int64) ([]model.UpstreamChannel, error) {
	return nil, nil
}
func (r *mockRepo) CreateGatewayKey(context.Context, *model.GatewayKey) (*model.GatewayKey, error) {
	return nil, nil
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

// mockSandboxManager 在临时目录模拟真实工作区文件读写与沙箱分配记录。
type mockSandboxManager struct {
	mu           sync.Mutex
	rootDir      string
	seq          int
	sandboxes    map[string]*model.SandboxInfo
	acquireCalls []string
	execHistory  []string
	execRequests []sandbox.ExecRequest
}

func newMockSandboxManager(t *testing.T) *mockSandboxManager {
	t.Helper()
	return &mockSandboxManager{
		rootDir:   t.TempDir(),
		sandboxes: make(map[string]*model.SandboxInfo),
	}
}

func (m *mockSandboxManager) Acquire(_ context.Context, userID int64, _ int, preferredID string) (*model.SandboxInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.acquireCalls = append(m.acquireCalls, preferredID)
	if preferredID != "" {
		if info, ok := m.sandboxes[preferredID]; ok && info.UserID == userID {
			info.LastActiveAt = time.Now()
			return info, nil
		}
	}
	m.seq++
	id := fmt.Sprintf("sbx-%d", m.seq)
	ws := filepath.Join(m.rootDir, id)
	if err := os.MkdirAll(ws, 0o755); err != nil {
		return nil, err
	}
	info := &model.SandboxInfo{
		ID:           id,
		UserID:       userID,
		State:        model.SandboxHot,
		WorkspaceDir: ws,
		LastActiveAt: time.Now(),
		CreatedAt:    time.Now(),
	}
	m.sandboxes[id] = info
	return info, nil
}

func (m *mockSandboxManager) Exec(_ context.Context, sandboxID string, req sandbox.ExecRequest) (*sandbox.ExecResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sandboxes[sandboxID]; !ok {
		return nil, sandbox.ErrSandboxNotFound
	}
	m.execHistory = append(m.execHistory, sandboxID+":"+req.Command)
	reqCopy := req
	if len(req.Env) > 0 {
		reqCopy.Env = append([]string(nil), req.Env...)
	}
	m.execRequests = append(m.execRequests, reqCopy)
	return &sandbox.ExecResult{
		ExitCode:   0,
		Stdout:     "执行结果: " + req.Command,
		DurationMS: 18,
	}, nil
}

func (m *mockSandboxManager) ReadFile(_ context.Context, sandboxID string, relPath string, _, _ int) (string, error) {
	hostPath, _, err := m.ResolveSafeArtifactPath(context.Background(), sandboxID, relPath)
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(hostPath)
	if err != nil {
		return "", err
	}
	return "1: " + string(b), nil
}

func (m *mockSandboxManager) WriteFile(_ context.Context, sandboxID string, relPath string, content string) error {
	m.mu.Lock()
	info, ok := m.sandboxes[sandboxID]
	m.mu.Unlock()
	if !ok {
		return sandbox.ErrSandboxNotFound
	}
	clean, err := normalizeArtifactRelPath(relPath)
	if err != nil {
		return err
	}
	target := filepath.Join(info.WorkspaceDir, filepath.FromSlash(clean))
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	return os.WriteFile(target, []byte(content), 0o644)
}

func (m *mockSandboxManager) ApplyPatch(_ context.Context, sandboxID string, _ string) (string, error) {
	m.mu.Lock()
	_, ok := m.sandboxes[sandboxID]
	m.mu.Unlock()
	if !ok {
		return "", sandbox.ErrSandboxNotFound
	}
	return "补丁应用成功", nil
}

func (m *mockSandboxManager) ResolveSafeArtifactPath(_ context.Context, sandboxID string, relPath string) (string, int64, error) {
	m.mu.Lock()
	info, ok := m.sandboxes[sandboxID]
	m.mu.Unlock()
	if !ok {
		return "", 0, sandbox.ErrSandboxNotFound
	}
	clean, err := normalizeArtifactRelPath(relPath)
	if err != nil {
		return "", 0, err
	}
	target := filepath.Join(info.WorkspaceDir, filepath.FromSlash(clean))
	fi, err := os.Stat(target)
	if err != nil {
		return "", 0, err
	}
	return target, fi.Size(), nil
}

func (m *mockSandboxManager) ListByUser(context.Context, int64) ([]model.SandboxInfo, error) {
	return nil, nil
}
func (m *mockSandboxManager) Reset(context.Context, int64, string, bool) error { return nil }
func (m *mockSandboxManager) Destroy(context.Context, int64, string) error     { return nil }
func (m *mockSandboxManager) FindSandboxByIP(string) (string, int64, bool)     { return "", 0, false }
func (m *mockSandboxManager) StartLifecycleWorker(context.Context)             {}
func (m *mockSandboxManager) Close() error                                     { return nil }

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
	cfg.PublicBaseURL = publicBaseURL
	cfg.Harness.SSEHeartbeatSeconds = 1
	cfg.Harness.ArtifactTTLSeconds = 600

	srv := NewServer(cfg, repo, sbx, vault, &mockNetRouter{})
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
