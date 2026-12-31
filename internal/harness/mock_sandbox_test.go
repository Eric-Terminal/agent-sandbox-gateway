package harness

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
)

// mockSandboxManager 在临时目录模拟真实工作区文件读写、Python 内核与沙箱分配记录。
type mockSandboxManager struct {
	mu           sync.Mutex
	rootDir      string
	seq          int
	sandboxes    map[string]*model.SandboxInfo
	acquireCalls []string
	execHistory  []string
	execRequests []sandbox.ExecRequest
	pythonReqs   []sandbox.PythonExecRequest
	onExec       func(ctx context.Context, sandboxID string, req sandbox.ExecRequest) (*sandbox.ExecResult, error)
	onExecPython func(ctx context.Context, sandboxID string, req sandbox.PythonExecRequest) (*sandbox.PythonExecResult, error)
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

func (m *mockSandboxManager) Exec(ctx context.Context, sandboxID string, req sandbox.ExecRequest) (*sandbox.ExecResult, error) {
	m.mu.Lock()
	if _, ok := m.sandboxes[sandboxID]; !ok {
		m.mu.Unlock()
		return nil, sandbox.ErrSandboxNotFound
	}
	m.execHistory = append(m.execHistory, sandboxID+":"+req.Command)
	reqCopy := req
	if len(req.Env) > 0 {
		reqCopy.Env = append([]string(nil), req.Env...)
	}
	m.execRequests = append(m.execRequests, reqCopy)
	hook := m.onExec
	m.mu.Unlock()
	if hook != nil {
		return hook(ctx, sandboxID, reqCopy)
	}
	return &sandbox.ExecResult{
		ExitCode:   0,
		Stdout:     "执行结果: " + req.Command,
		DurationMS: 18,
	}, nil
}

func (m *mockSandboxManager) ExecPython(ctx context.Context, sandboxID string, req sandbox.PythonExecRequest) (*sandbox.PythonExecResult, error) {
	m.mu.Lock()
	if _, ok := m.sandboxes[sandboxID]; !ok {
		m.mu.Unlock()
		return nil, sandbox.ErrSandboxNotFound
	}
	reqCopy := req
	if len(req.Env) > 0 {
		reqCopy.Env = append([]string(nil), req.Env...)
	}
	m.pythonReqs = append(m.pythonReqs, reqCopy)
	hook := m.onExecPython
	m.mu.Unlock()
	if hook != nil {
		return hook(ctx, sandboxID, reqCopy)
	}
	return &sandbox.PythonExecResult{
		Stdout:     "python_ok",
		ResultRepr: "42",
		DurationMS: 12,
	}, nil
}

func (m *mockSandboxManager) WriteStreamFile(_ context.Context, sandboxID string, relPath string, src io.Reader, maxBytes int64) (int64, string, error) {
	m.mu.Lock()
	info, ok := m.sandboxes[sandboxID]
	m.mu.Unlock()
	if !ok {
		return 0, "", sandbox.ErrSandboxNotFound
	}
	clean, err := normalizeArtifactRelPath(relPath)
	if err != nil {
		return 0, "", err
	}
	target := filepath.Join(info.WorkspaceDir, filepath.FromSlash(clean))
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return 0, "", err
	}
	f, err := os.Create(target)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	r := src
	if maxBytes > 0 {
		r = io.LimitReader(src, maxBytes+1)
	}
	n, err := io.Copy(f, r)
	if err != nil {
		return 0, "", err
	}
	if maxBytes > 0 && n > maxBytes {
		_ = os.Remove(target)
		return 0, "", errors.New("文件超过允许大小上限")
	}
	return n, clean, nil
}

func (m *mockSandboxManager) ListFiles(_ context.Context, sandboxID string, subDir string) ([]model.ContainerFileEntry, error) {
	m.mu.Lock()
	info, ok := m.sandboxes[sandboxID]
	m.mu.Unlock()
	if !ok {
		return nil, sandbox.ErrSandboxNotFound
	}
	base := info.WorkspaceDir
	prefix := ""
	if strings.TrimSpace(subDir) != "" {
		clean, err := normalizeArtifactRelPath(subDir)
		if err != nil {
			return nil, err
		}
		base = filepath.Join(info.WorkspaceDir, filepath.FromSlash(clean))
		prefix = clean + "/"
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []model.ContainerFileEntry{}, nil
		}
		return nil, err
	}
	out := make([]model.ContainerFileEntry, 0, len(entries))
	for _, e := range entries {
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, model.ContainerFileEntry{
			Path:       prefix + e.Name(),
			Size:       fi.Size(),
			IsDir:      e.IsDir(),
			ModifiedAt: fi.ModTime(),
		})
	}
	return out, nil
}

func (m *mockSandboxManager) DeleteFile(_ context.Context, sandboxID string, relPath string) error {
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
	return os.RemoveAll(target)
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

func (m *mockSandboxManager) ListByUser(_ context.Context, userID int64) ([]model.SandboxInfo, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []model.SandboxInfo
	for _, info := range m.sandboxes {
		if info.UserID == userID {
			out = append(out, *info)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
func (m *mockSandboxManager) Reset(context.Context, int64, string, bool) error { return nil }
func (m *mockSandboxManager) Destroy(_ context.Context, userID int64, sandboxID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	info, ok := m.sandboxes[sandboxID]
	if !ok || info.UserID != userID {
		return sandbox.ErrSandboxNotFound
	}
	_ = os.RemoveAll(info.WorkspaceDir)
	delete(m.sandboxes, sandboxID)
	return nil
}
func (m *mockSandboxManager) FindSandboxByIP(string) (string, int64, bool) { return "", 0, false }
func (m *mockSandboxManager) StartLifecycleWorker(context.Context)         {}
func (m *mockSandboxManager) Close() error                                 { return nil }
