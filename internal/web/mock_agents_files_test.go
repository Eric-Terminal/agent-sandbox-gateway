package web

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

func (m *mockRepo) CreateUserFile(_ context.Context, f *model.UserFile) (*model.UserFile, error) {
	return f, nil
}
func (m *mockRepo) GetUserFile(_ context.Context, _ int64, _ string) (*model.UserFile, error) {
	return nil, store.ErrNotFound
}
func (m *mockRepo) ListUserFiles(_ context.Context, _ int64) ([]model.UserFile, error) { return nil, nil }
func (m *mockRepo) DeleteUserFile(_ context.Context, _ int64, _ string) (*model.UserFile, error) {
	return nil, store.ErrNotFound
}

func (m *mockRepo) CreateSkill(_ context.Context, sk *model.Skill) (*model.Skill, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ex := range m.skills {
		if ex.UserID == sk.UserID && ex.Name == sk.Name {
			return nil, store.ErrAlreadyExists
		}
	}
	now := time.Now().UTC()
	cp := *sk
	cp.CreatedAt = now
	cp.UpdatedAt = now
	m.skills[cp.ID] = &cp
	out := cp
	return &out, nil
}

func (m *mockRepo) UpdateSkill(_ context.Context, sk *model.Skill) (*model.Skill, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ex, ok := m.skills[sk.ID]
	if !ok || ex.UserID != sk.UserID {
		return nil, store.ErrNotFound
	}
	for _, other := range m.skills {
		if other.UserID == sk.UserID && other.ID != sk.ID && other.Name == sk.Name {
			return nil, store.ErrAlreadyExists
		}
	}
	cp := *sk
	cp.CreatedAt = ex.CreatedAt
	cp.UpdatedAt = time.Now().UTC()
	m.skills[cp.ID] = &cp
	out := cp
	return &out, nil
}

func (m *mockRepo) GetSkill(_ context.Context, userID int64, skillID string) (*model.Skill, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sk, ok := m.skills[skillID]
	if !ok || sk.UserID != userID {
		return nil, store.ErrNotFound
	}
	cp := *sk
	return &cp, nil
}

func (m *mockRepo) ListSkills(_ context.Context, userID int64) ([]model.Skill, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := make([]model.Skill, 0)
	for _, sk := range m.skills {
		if sk.UserID == userID {
			res = append(res, *sk)
		}
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Name < res[j].Name })
	return res, nil
}

func (m *mockRepo) DeleteSkill(_ context.Context, userID int64, skillID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sk, ok := m.skills[skillID]
	if !ok || sk.UserID != userID {
		return store.ErrNotFound
	}
	delete(m.skills, skillID)
	return nil
}

func cloneAgent(ag *model.AgentProfile) model.AgentProfile {
	cp := *ag
	cp.SkillIDs = append([]string(nil), ag.SkillIDs...)
	cp.EnvKeys = append([]string(nil), ag.EnvKeys...)
	return cp
}

func (m *mockRepo) CreateAgentProfile(_ context.Context, ag *model.AgentProfile) (*model.AgentProfile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	cp := cloneAgent(ag)
	cp.CreatedAt = now
	cp.UpdatedAt = now
	m.agents[cp.ID] = &cp
	out := cloneAgent(&cp)
	return &out, nil
}

func (m *mockRepo) UpdateAgentProfile(_ context.Context, ag *model.AgentProfile) (*model.AgentProfile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ex, ok := m.agents[ag.ID]
	if !ok || ex.UserID != ag.UserID {
		return nil, store.ErrNotFound
	}
	cp := cloneAgent(ag)
	cp.CreatedAt = ex.CreatedAt
	cp.UpdatedAt = time.Now().UTC()
	m.agents[cp.ID] = &cp
	out := cloneAgent(&cp)
	return &out, nil
}

func (m *mockRepo) GetAgentProfile(_ context.Context, userID int64, agentID string) (*model.AgentProfile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ag, ok := m.agents[agentID]
	if !ok || ag.UserID != userID {
		return nil, store.ErrNotFound
	}
	cp := cloneAgent(ag)
	return &cp, nil
}

func (m *mockRepo) ListAgentProfiles(_ context.Context, userID int64) ([]model.AgentProfile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := make([]model.AgentProfile, 0)
	for _, ag := range m.agents {
		if ag.UserID == userID {
			res = append(res, cloneAgent(ag))
		}
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Name < res[j].Name })
	return res, nil
}

func (m *mockRepo) DeleteAgentProfile(_ context.Context, userID int64, agentID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ag, ok := m.agents[agentID]
	if !ok || ag.UserID != userID {
		return store.ErrNotFound
	}
	delete(m.agents, agentID)
	// 删除 Agent 时自动解绑指向该 Agent 的中转 API Key，与数据库外键置空语义保持一致。
	for _, k := range m.keys {
		if k.UserID == userID && k.AgentID == agentID {
			k.AgentID = ""
			k.AgentName = ""
		}
	}
	return nil
}

func (m *mockRepo) CreateAgentSession(_ context.Context, sess *model.AgentSession) (*model.AgentSession, error) {
	return sess, nil
}
func (m *mockRepo) GetAgentSession(_ context.Context, _ int64, _ string) (*model.AgentSession, error) {
	return nil, store.ErrNotFound
}
func (m *mockRepo) ListAgentSessions(_ context.Context, _ int64) ([]model.AgentSession, error) {
	return nil, nil
}
func (m *mockRepo) UpdateAgentSession(_ context.Context, _ *model.AgentSession) error { return nil }
func (m *mockRepo) DeleteAgentSession(_ context.Context, _ int64, _ string) error {
	return store.ErrNotFound
}
func (m *mockRepo) AppendAgentSessionEvent(_ context.Context, _, _, _ string, _ []byte) (*model.AgentSessionEvent, error) {
	return nil, errors.New("not implemented")
}
func (m *mockRepo) ListAgentSessionEventsAfter(_ context.Context, _ string, _ int64, _ int) ([]model.AgentSessionEvent, error) {
	return nil, nil
}

func (m *mockRepo) UpsertSandbox(_ context.Context, info *model.SandboxInfo) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *info
	m.sandboxes[cp.ID] = &cp
	return nil
}
func (m *mockRepo) GetSandbox(_ context.Context, sandboxID string) (*model.SandboxInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sb, ok := m.sandboxes[sandboxID]
	if !ok {
		return nil, store.ErrNotFound
	}
	cp := *sb
	return &cp, nil
}
func (m *mockRepo) ListSandboxesByUser(_ context.Context, userID int64) ([]model.SandboxInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := make([]model.SandboxInfo, 0)
	for _, sb := range m.sandboxes {
		if sb.UserID == userID {
			res = append(res, *sb)
		}
	}
	return res, nil
}
func (m *mockRepo) ListAllSandboxes(_ context.Context) ([]model.SandboxInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res := make([]model.SandboxInfo, 0, len(m.sandboxes))
	for _, sb := range m.sandboxes {
		res = append(res, *sb)
	}
	return res, nil
}
func (m *mockRepo) DeleteSandboxRecord(_ context.Context, sandboxID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sandboxes, sandboxID)
	return nil
}

func (m *mockSandboxManager) ExecPython(_ context.Context, _ string, _ sandbox.PythonExecRequest) (*sandbox.PythonExecResult, error) {
	return nil, errors.New("not implemented")
}

func (m *mockSandboxManager) resolveWorkspacePath(sandboxID, relPath string) (string, string, error) {
	m.mu.Lock()
	item, ok := m.items[sandboxID]
	m.mu.Unlock()
	if !ok {
		return "", "", sandbox.ErrSandboxNotFound
	}
	if item.WorkspaceDir == "" {
		return "", "", errors.New("沙箱未配置工作目录")
	}
	rel := strings.TrimPrefix(strings.ReplaceAll(strings.TrimSpace(relPath), "\\", "/"), "/")
	if rel == "" || rel == "." {
		return item.WorkspaceDir, "", nil
	}
	cleaned := path.Clean(rel)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", "", sandbox.ErrPathEscape
	}
	full := filepath.Join(item.WorkspaceDir, filepath.FromSlash(cleaned))
	absRoot, _ := filepath.Abs(item.WorkspaceDir)
	absFull, _ := filepath.Abs(full)
	if absFull != absRoot && !strings.HasPrefix(absFull, absRoot+string(os.PathSeparator)) {
		return "", "", sandbox.ErrPathEscape
	}
	return full, cleaned, nil
}

func (m *mockSandboxManager) WriteStreamFile(_ context.Context, sandboxID, relPath string, src io.Reader, maxBytes int64) (int64, string, error) {
	full, clean, err := m.resolveWorkspacePath(sandboxID, relPath)
	if err != nil {
		return 0, "", err
	}
	if clean == "" {
		return 0, "", sandbox.ErrPathEscape
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return 0, "", err
	}
	f, err := os.Create(full)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	n, err := io.Copy(f, io.LimitReader(src, maxBytes+1))
	if err != nil {
		return 0, "", err
	}
	if n > maxBytes {
		_ = os.Remove(full)
		return 0, "", errors.New("文件大小超过允许上限")
	}
	return n, clean, nil
}

func (m *mockSandboxManager) ListFiles(_ context.Context, sandboxID, subDir string) ([]model.ContainerFileEntry, error) {
	dirPath, cleanDir, err := m.resolveWorkspacePath(sandboxID, subDir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return nil, err
	}
	out := make([]model.ContainerFileEntry, 0, len(entries))
	for _, e := range entries {
		info, ierr := e.Info()
		if ierr != nil {
			continue
		}
		rel := e.Name()
		if cleanDir != "" {
			rel = cleanDir + "/" + rel
		}
		out = append(out, model.ContainerFileEntry{
			Path:       rel,
			Size:       info.Size(),
			IsDir:      e.IsDir(),
			ModifiedAt: info.ModTime().UTC(),
		})
	}
	return out, nil
}

func (m *mockSandboxManager) DeleteFile(_ context.Context, sandboxID, relPath string) error {
	full, clean, err := m.resolveWorkspacePath(sandboxID, relPath)
	if err != nil {
		return err
	}
	if clean == "" {
		return sandbox.ErrPathEscape
	}
	if _, err := os.Stat(full); err != nil {
		return err
	}
	return os.RemoveAll(full)
}

func (m *mockSandboxManager) ResolveSafeArtifactPath(_ context.Context, sandboxID, relPath string) (string, int64, error) {
	full, clean, err := m.resolveWorkspacePath(sandboxID, relPath)
	if err != nil {
		return "", 0, err
	}
	if clean == "" {
		return "", 0, sandbox.ErrPathEscape
	}
	stat, err := os.Stat(full)
	if err != nil {
		return "", 0, err
	}
	return full, stat.Size(), nil
}

func cloneAutomationPtr(a *model.AgentAutomation) model.AgentAutomation {
	cp := *a
	if a.RunAt != nil {
		t := *a.RunAt
		cp.RunAt = &t
	}
	if a.NextRunAt != nil {
		t := *a.NextRunAt
		cp.NextRunAt = &t
	}
	if a.LastRunAt != nil {
		t := *a.LastRunAt
		cp.LastRunAt = &t
	}
	return cp
}

func (m *mockRepo) populateAutomationNamesLocked(cp *model.AgentAutomation) {
	if ch, ok := m.channels[cp.ChannelID]; ok && (ch.UserID == cp.UserID || ch.IsShared) {
		cp.ChannelName = ch.Name
	}
	if cp.AgentID != "" {
		if ag, ok := m.agents[cp.AgentID]; ok && ag.UserID == cp.UserID {
			cp.AgentName = ag.Name
		}
	}
}

func (m *mockRepo) CreateAutomation(_ context.Context, auto *model.AgentAutomation) (*model.AgentAutomation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.automations[auto.ID]; ok {
		return nil, store.ErrAlreadyExists
	}
	now := time.Now().UTC()
	cp := cloneAutomationPtr(auto)
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = now
	}
	cp.UpdatedAt = now
	m.automations[cp.ID] = &cp
	out := cloneAutomationPtr(&cp)
	m.populateAutomationNamesLocked(&out)
	return &out, nil
}

func (m *mockRepo) UpdateAutomation(_ context.Context, auto *model.AgentAutomation) (*model.AgentAutomation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ex, ok := m.automations[auto.ID]
	if !ok || ex.UserID != auto.UserID {
		return nil, store.ErrNotFound
	}
	cp := cloneAutomationPtr(auto)
	cp.CreatedAt = ex.CreatedAt
	cp.CreatedByTool = ex.CreatedByTool
	cp.UpdatedAt = time.Now().UTC()
	m.automations[cp.ID] = &cp
	out := cloneAutomationPtr(&cp)
	m.populateAutomationNamesLocked(&out)
	return &out, nil
}

func (m *mockRepo) GetAutomation(_ context.Context, userID int64, automationID string) (*model.AgentAutomation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ex, ok := m.automations[automationID]
	if !ok || ex.UserID != userID {
		return nil, store.ErrNotFound
	}
	out := cloneAutomationPtr(ex)
	m.populateAutomationNamesLocked(&out)
	return &out, nil
}

func (m *mockRepo) ListAutomations(_ context.Context, userID int64) ([]model.AgentAutomation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]model.AgentAutomation, 0)
	for _, ex := range m.automations {
		if ex.UserID == userID {
			cp := cloneAutomationPtr(ex)
			m.populateAutomationNamesLocked(&cp)
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *mockRepo) DeleteAutomation(_ context.Context, userID int64, automationID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ex, ok := m.automations[automationID]
	if !ok || ex.UserID != userID {
		return store.ErrNotFound
	}
	delete(m.automations, automationID)
	delete(m.invocations, automationID)
	return nil
}

func (m *mockRepo) ListDueAutomations(_ context.Context, now time.Time, limit int) ([]model.AgentAutomation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]model.AgentAutomation, 0)
	for _, ex := range m.automations {
		u, uOK := m.users[ex.UserID]
		if !uOK || u.Status != model.StatusActive {
			if ex.Status == model.AutomationActive {
				ex.Status = model.AutomationPaused
				ex.NextRunAt = nil
			}
			continue
		}
		if ex.Status == model.AutomationActive && ex.NextRunAt != nil && !ex.NextRunAt.After(now) {
			cp := cloneAutomationPtr(ex)
			m.populateAutomationNamesLocked(&cp)
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NextRunAt.Before(*out[j].NextRunAt) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (m *mockRepo) CreateAutomationInvocation(_ context.Context, inv *model.AutomationInvocation) (*model.AutomationInvocation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *inv
	if cp.StartedAt.IsZero() {
		cp.StartedAt = time.Now().UTC()
	}
	m.invocations[inv.AutomationID] = append([]*model.AutomationInvocation{&cp}, m.invocations[inv.AutomationID]...)
	out := cp
	return &out, nil
}

func (m *mockRepo) UpdateAutomationInvocation(_ context.Context, inv *model.AutomationInvocation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, item := range m.invocations[inv.AutomationID] {
		if item.ID == inv.ID && item.UserID == inv.UserID {
			*item = *inv
			return nil
		}
	}
	return store.ErrNotFound
}

func (m *mockRepo) ListAutomationInvocations(_ context.Context, userID int64, automationID string, limit int) ([]model.AutomationInvocation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ex, ok := m.automations[automationID]
	if !ok || ex.UserID != userID {
		return nil, store.ErrNotFound
	}
	list := m.invocations[automationID]
	if limit > 0 && len(list) > limit {
		list = list[:limit]
	}
	out := make([]model.AutomationInvocation, 0, len(list))
	for _, item := range list {
		out = append(out, *item)
	}
	return out, nil
}
