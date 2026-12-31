// Package sandbox 实现面向多租户并发配额、跨轮复用与三级冷却状态机的 DockerManager。
package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

const (
	defaultReadFileMaxBytes = 10 * 1024 * 1024
	defaultSweepInterval    = 30 * time.Second
)

var _ Manager = (*DockerManager)(nil)

type ipEntry struct {
	sandboxID string
	userID    int64
}

// ManagerOption 用于在构造 DockerManager 时覆盖可选依赖（如时钟、cgroup 路径或测试参数）。
type ManagerOption func(*DockerManager)

// WithCgroupController 注入自定义 cgroups v2 控制器。
func WithCgroupController(ctrl *CgroupController) ManagerOption {
	return func(m *DockerManager) {
		if ctrl != nil {
			m.cgroup = ctrl
		}
	}
}

// WithClock 注入自定义时钟函数，便于单元测试推进冷却时间。
func WithClock(nowFn func() time.Time) ManagerOption {
	return func(m *DockerManager) {
		if nowFn != nil {
			m.now = nowFn
		}
	}
}

// WithMaxOutputBytes 配置命令执行输出字节截断上限。
func WithMaxOutputBytes(limit int) ManagerOption {
	return func(m *DockerManager) {
		if limit > 0 {
			m.maxOutputBytes = limit
		}
	}
}

// WithDefaultTimeoutMS 配置命令执行默认及最大超时时间（毫秒）。
func WithDefaultTimeoutMS(defaultMS, maxMS int) ManagerOption {
	return func(m *DockerManager) {
		if defaultMS > 0 {
			m.defaultTimeoutMS = defaultMS
		}
		if maxMS > 0 {
			m.maxTimeoutMS = maxMS
		}
	}
}

// WithLifecycleInterval 配置后台冷却巡检周期。
func WithLifecycleInterval(d time.Duration) ManagerOption {
	return func(m *DockerManager) {
		if d > 0 {
			m.sweepInterval = d
		}
	}
}

// DockerManager 实现 sandbox.Manager 接口，统筹容器运行时、稀疏工作区与三级冷却状态机。
type DockerManager struct {
	cfg              config.SandboxConfig
	repo             store.Repository
	docker           *DockerClient
	workspace        *WorkspaceManager
	cgroup           *CgroupController
	now              func() time.Time
	maxOutputBytes   int
	defaultTimeoutMS int
	maxTimeoutMS     int
	sweepInterval    time.Duration

	mu           sync.RWMutex
	ipIndex      map[string]ipEntry // containerIP -> (sandboxID, userID)
	sandboxLocks sync.Map           // sandboxID -> *sync.Mutex
	userLocks    sync.Map           // userID -> *sync.Mutex

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewDockerManager 创建沙箱调度管理器并从持久化账本重建活跃 IP 索引。
func NewDockerManager(cfg config.SandboxConfig, dataDir string, repo store.Repository, client *DockerClient, opts ...ManagerOption) (*DockerManager, error) {
	if repo == nil {
		return nil, errors.New("持久化仓库不能为空")
	}
	if client == nil {
		client = NewDockerClient(cfg.DockerSocket)
	}
	wsMgr, err := NewWorkspaceManager(dataDir)
	if err != nil {
		return nil, err
	}

	m := &DockerManager{
		cfg:              cfg,
		repo:             repo,
		docker:           client,
		workspace:        wsMgr,
		cgroup:           NewCgroupController("/sys/fs/cgroup"),
		now:              func() time.Time { return time.Now().UTC() },
		maxOutputBytes:   32 * 1024,
		defaultTimeoutMS: 30000,
		maxTimeoutMS:     300000,
		sweepInterval:    defaultSweepInterval,
		ipIndex:          make(map[string]ipEntry),
		stopCh:           make(chan struct{}),
	}
	for _, opt := range opts {
		opt(m)
	}

	// 启动时重建活跃容器内网 IP 反查索引，确保出站网关立即可关联历史容器。
	if existing, err := repo.ListAllSandboxes(context.Background()); err == nil {
		for _, item := range existing {
			if (item.State == model.SandboxHot || item.State == model.SandboxFrozen) && item.ContainerIP != "" {
				m.ipIndex[item.ContainerIP] = ipEntry{sandboxID: item.ID, userID: item.UserID}
			}
		}
	}
	return m, nil
}

// Acquire 获取或创建属于 userID 的活跃沙箱；若 preferredID 有效则自动解冻或重建容器并复用原工作区。
func (m *DockerManager) Acquire(ctx context.Context, userID int64, maxConcurrent int, preferredID string) (*model.SandboxInfo, error) {
	if maxConcurrent < 0 {
		maxConcurrent = m.cfg.DefaultMaxConcurrent
		if maxConcurrent <= 0 {
			maxConcurrent = 3
		}
	}

	// 同一用户的并发配额评估与腾位操作需要串行化，防止并发请求穿透配额上限。
	uLock := m.getUserLock(userID)
	uLock.Lock()
	defer uLock.Unlock()

	if strings.TrimSpace(preferredID) != "" {
		info, err := m.repo.GetSandbox(ctx, preferredID)
		if err == nil && info != nil && info.UserID == userID {
			return m.activateExistingLocked(ctx, info, maxConcurrent)
		}
	}

	if err := m.ensureHotCapacityLocked(ctx, userID, maxConcurrent, ""); err != nil {
		return nil, err
	}

	sandboxID, err := generateSandboxID()
	if err != nil {
		return nil, fmt.Errorf("生成沙箱标识失败: %w", err)
	}

	if _, err := m.docker.EnsureIsolatedNetwork(ctx, m.cfg.NetworkName, m.cfg.NetworkSubnet); err != nil {
		return nil, err
	}

	wsDir, loopImgPath, err := m.workspace.Prepare(ctx, sandboxID, m.cfg.DiskQuotaMB, m.cfg.UseLoopDisk)
	if err != nil {
		return nil, err
	}

	containerName := "asg-" + sandboxID
	containerID, containerIP, err := m.docker.CreateAndStartContainer(ctx, m.buildContainerSpec(sandboxID, userID, containerName, wsDir))
	if err != nil {
		_ = m.workspace.Unmount(context.Background(), wsDir, loopImgPath)
		return nil, err
	}

	now := m.now()
	info := &model.SandboxInfo{
		ID:            sandboxID,
		UserID:        userID,
		ContainerID:   containerID,
		ContainerName: containerName,
		ContainerIP:   containerIP,
		State:         model.SandboxHot,
		WorkspaceDir:  wsDir,
		LoopImagePath: loopImgPath,
		DiskQuotaMB:   m.cfg.DiskQuotaMB,
		LastActiveAt:  now,
		CreatedAt:     now,
	}
	if err := m.repo.UpsertSandbox(ctx, info); err != nil {
		_ = m.docker.RemoveContainerForce(context.Background(), containerID)
		_ = m.workspace.Unmount(context.Background(), wsDir, loopImgPath)
		return nil, fmt.Errorf("持久化新沙箱记录失败: %w", err)
	}
	m.registerIP(containerIP, info.ID, info.UserID)
	// 新建沙箱落盘后顺手按单用户存量上限执行 LRU 淘汰，防止短时高频建新会话撑爆宿主机磁盘。
	m.pruneUserExcessSandboxesLocked(ctx, userID, info.ID)
	return info, nil
}

// activateExistingLocked 将指定已有沙箱唤醒或重启至 Hot 状态（调用方已持有用户锁）。
func (m *DockerManager) activateExistingLocked(ctx context.Context, info *model.SandboxInfo, maxConcurrent int) (*model.SandboxInfo, error) {
	sLock := m.getSandboxLock(info.ID)
	sLock.Lock()
	defer sLock.Unlock()

	// 重新读取最新状态避免陈旧副本
	latest, err := m.repo.GetSandbox(ctx, info.ID)
	if err != nil {
		return nil, ErrSandboxNotFound
	}
	info = latest

	switch info.State {
	case model.SandboxHot:
		// 校验容器是否仍在运行；若被外部异常杀掉则无缝挂载原工作区重建容器。
		if info.ContainerID != "" {
			if inspect, iErr := m.docker.InspectContainer(ctx, info.ContainerID, m.cfg.NetworkName); iErr == nil && inspect.Running && !inspect.Paused {
				info.LastActiveAt = m.now()
				if inspect.IP != "" && inspect.IP != info.ContainerIP {
					m.unregisterIP(info.ContainerIP)
					info.ContainerIP = inspect.IP
				}
				m.registerIP(info.ContainerIP, info.ID, info.UserID)
				if err := m.repo.UpsertSandbox(ctx, info); err != nil {
					return nil, err
				}
				return info, nil
			}
		}
		return m.restartContainerWithWorkspaceLocked(ctx, info)

	case model.SandboxFrozen:
		if err := m.ensureHotCapacityLocked(ctx, info.UserID, maxConcurrent, info.ID); err != nil {
			return nil, err
		}
		if info.ContainerID != "" {
			if err := m.cgroup.Thaw(ctx, info.ContainerID, m.docker); err == nil {
				info.State = model.SandboxHot
				info.LastActiveAt = m.now()
				m.registerIP(info.ContainerIP, info.ID, info.UserID)
				if err := m.repo.UpsertSandbox(ctx, info); err != nil {
					return nil, err
				}
				return info, nil
			}
		}
		// 若冻结容器已意外丢失，回退为保留工作区重建新容器
		return m.restartContainerWithWorkspaceLocked(ctx, info)

	case model.SandboxStopped, model.SandboxArchived:
		if err := m.ensureHotCapacityLocked(ctx, info.UserID, maxConcurrent, info.ID); err != nil {
			return nil, err
		}
		return m.restartContainerWithWorkspaceLocked(ctx, info)

	default:
		return m.restartContainerWithWorkspaceLocked(ctx, info)
	}
}

func (m *DockerManager) restartContainerWithWorkspaceLocked(ctx context.Context, info *model.SandboxInfo) (*model.SandboxInfo, error) {
	if info.ContainerID != "" {
		_ = m.docker.RemoveContainerForce(ctx, info.ContainerID)
		m.unregisterIP(info.ContainerIP)
	}

	var wsDir, loopImgPath string
	var err error
	if info.State == model.SandboxArchived && info.ArchivePath != "" {
		wsDir, loopImgPath, err = m.workspace.Restore(ctx, info.ID, info.WorkspaceDir, info.LoopImagePath, info.ArchivePath, m.cfg.DiskQuotaMB, m.cfg.UseLoopDisk)
	} else {
		wsDir, loopImgPath, err = m.workspace.Prepare(ctx, info.ID, m.cfg.DiskQuotaMB, m.cfg.UseLoopDisk)
	}
	if err != nil {
		return nil, err
	}

	if _, err := m.docker.EnsureIsolatedNetwork(ctx, m.cfg.NetworkName, m.cfg.NetworkSubnet); err != nil {
		return nil, err
	}

	containerName := info.ContainerName
	if containerName == "" {
		containerName = "asg-" + info.ID
	}
	containerID, containerIP, err := m.docker.CreateAndStartContainer(ctx, m.buildContainerSpec(info.ID, info.UserID, containerName, wsDir))
	if err != nil {
		return nil, err
	}

	info.ContainerID = containerID
	info.ContainerName = containerName
	info.ContainerIP = containerIP
	info.WorkspaceDir = wsDir
	info.LoopImagePath = loopImgPath
	info.ArchivePath = ""
	info.State = model.SandboxHot
	info.LastActiveAt = m.now()

	if err := m.repo.UpsertSandbox(ctx, info); err != nil {
		_ = m.docker.RemoveContainerForce(context.Background(), containerID)
		return nil, fmt.Errorf("更新重启后沙箱状态失败: %w", err)
	}
	m.registerIP(containerIP, info.ID, info.UserID)
	return info, nil
}

// ensureHotCapacityLocked 校验用户活跃沙箱配额；若已满则尝试自动冻结最久未活跃的同用户 Hot 沙箱腾位。
func (m *DockerManager) ensureHotCapacityLocked(ctx context.Context, userID int64, maxConcurrent int, excludeID string) error {
	if maxConcurrent <= 0 {
		return ErrQuotaExceeded
	}
	list, err := m.repo.ListSandboxesByUser(ctx, userID)
	if err != nil {
		return fmt.Errorf("查询用户沙箱配额失败: %w", err)
	}

	var hotList []model.SandboxInfo
	for _, s := range list {
		if s.State == model.SandboxHot && s.ID != excludeID {
			hotList = append(hotList, s)
		}
	}
	if len(hotList) < maxConcurrent {
		return nil
	}

	// 按最近活跃时间升序排列，优先冻结最久空闲的活跃沙箱以腾出槽位。
	sort.Slice(hotList, func(i, j int) bool {
		return hotList[i].LastActiveAt.Before(hotList[j].LastActiveAt)
	})

	activeCount := len(hotList)
	for idx := range hotList {
		if activeCount < maxConcurrent {
			break
		}
		victim := hotList[idx]
		if err := m.freezeSandbox(ctx, &victim); err == nil {
			activeCount--
		}
	}

	if activeCount >= maxConcurrent {
		return ErrQuotaExceeded
	}
	return nil
}

// Exec 在指定沙箱内执行命令，自动唤醒非 Hot 沙箱并按超时与输出字节上限保护执行过程。
func (m *DockerManager) Exec(ctx context.Context, sandboxID string, req ExecRequest) (*ExecResult, error) {
	info, err := m.ensureHotForOperation(ctx, sandboxID)
	if err != nil {
		return nil, err
	}

	workDir := "/workspace"
	if strings.TrimSpace(req.WorkDir) != "" {
		rel, normErr := normalizeWorkspaceRelPath(req.WorkDir)
		if normErr != nil {
			return nil, normErr
		}
		if rel != "." && rel != "" {
			workDir = "/workspace/" + rel
		}
	}

	timeoutMS := req.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = m.defaultTimeoutMS
	}
	if timeoutMS > m.maxTimeoutMS {
		timeoutMS = m.maxTimeoutMS
	}

	res, err := m.docker.ExecCommand(ctx, info.ContainerID, req.Command, workDir, req.Env, time.Duration(timeoutMS)*time.Millisecond, m.maxOutputBytes)
	if err != nil {
		return nil, err
	}

	m.touchSandbox(ctx, info.ID)
	return res, nil
}

// ReadFile 按 1-indexed 行号范围读取沙箱 /workspace 内文本文件，每行附带 "行号: 内容" 前缀。
func (m *DockerManager) ReadFile(ctx context.Context, sandboxID string, relPath string, startLine, endLine int) (string, error) {
	info, err := m.ensureWorkspaceReady(ctx, sandboxID)
	if err != nil {
		return "", err
	}

	hostPath, err := ResolveSafeHostPath(info.WorkspaceDir, relPath)
	if err != nil {
		return "", err
	}

	fi, err := os.Stat(hostPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("文件不存在: %s", relPath)
		}
		return "", fmt.Errorf("读取文件信息失败: %w", err)
	}
	if fi.IsDir() {
		return "", fmt.Errorf("目标路径是目录而非文件: %s", relPath)
	}
	if fi.Size() > defaultReadFileMaxBytes {
		return "", fmt.Errorf("文件过大 (%d 字节)，超过单次文本读取上限 (%d 字节)", fi.Size(), defaultReadFileMaxBytes)
	}

	raw, err := os.ReadFile(hostPath)
	if err != nil {
		return "", fmt.Errorf("读取文件失败: %w", err)
	}

	m.touchSandbox(ctx, info.ID)

	if len(raw) == 0 {
		return "", nil
	}
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	total := len(lines)

	if startLine <= 0 {
		startLine = 1
	}
	if endLine <= 0 || endLine > total {
		endLine = total
	}
	if startLine > total {
		return fmt.Sprintf("请求起始行 %d 超出文件总行数 %d", startLine, total), nil
	}
	if endLine < startLine {
		endLine = startLine
	}

	var b strings.Builder
	for lineNo := startLine; lineNo <= endLine; lineNo++ {
		if lineNo > startLine {
			b.WriteByte('\n')
		}
		fmt.Fprintf(&b, "%d: %s", lineNo, lines[lineNo-1])
	}
	return b.String(), nil
}

// WriteFile 在沙箱 /workspace 内创建或覆盖写入文本文件，自动创建父目录并严格校验路径安全。
func (m *DockerManager) WriteFile(ctx context.Context, sandboxID string, relPath string, content string) error {
	info, err := m.ensureWorkspaceReady(ctx, sandboxID)
	if err != nil {
		return err
	}

	hostPath, err := ResolveSafeHostPath(info.WorkspaceDir, relPath)
	if err != nil {
		return err
	}
	if fi, statErr := os.Stat(hostPath); statErr == nil && fi.IsDir() {
		return fmt.Errorf("无法将内容写入目录路径: %s", relPath)
	}

	if err := os.MkdirAll(filepath.Dir(hostPath), 0o755); err != nil {
		return fmt.Errorf("创建父目录失败: %w", err)
	}
	if err := os.WriteFile(hostPath, []byte(content), 0o644); err != nil {
		return fmt.Errorf("写入文件失败: %w", err)
	}
	chownForSandbox(hostPath)

	m.touchSandbox(ctx, info.ID)
	return nil
}

// ApplyPatch 在沙箱 /workspace 内应用 V4A Patch 或 Unified Diff。
func (m *DockerManager) ApplyPatch(ctx context.Context, sandboxID string, patchText string) (string, error) {
	info, err := m.ensureWorkspaceReady(ctx, sandboxID)
	if err != nil {
		return "", err
	}

	summary, err := ApplyPatchToDir(info.WorkspaceDir, patchText)
	if err != nil {
		return "", err
	}
	m.touchSandbox(ctx, info.ID)
	return summary, nil
}

// ResolveSafeArtifactPath 解析并校验沙箱内待导出产物的真实宿主机路径，严防软链接逃逸。
func (m *DockerManager) ResolveSafeArtifactPath(ctx context.Context, sandboxID string, relPath string) (string, int64, error) {
	info, err := m.ensureWorkspaceReady(ctx, sandboxID)
	if err != nil {
		return "", 0, err
	}

	hostPath, err := ResolveSafeHostPath(info.WorkspaceDir, relPath)
	if err != nil {
		return "", 0, err
	}
	fi, err := os.Stat(hostPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", 0, fmt.Errorf("导出产物不存在: %s", relPath)
		}
		return "", 0, fmt.Errorf("检查导出产物失败: %w", err)
	}
	if fi.IsDir() {
		return "", 0, fmt.Errorf("不能直接导出目录，请先打包为压缩文件: %s", relPath)
	}
	return hostPath, fi.Size(), nil
}

// ListByUser 返回指定用户名下的全部沙箱记录。
func (m *DockerManager) ListByUser(ctx context.Context, userID int64) ([]model.SandboxInfo, error) {
	return m.repo.ListSandboxesByUser(ctx, userID)
}

// Reset 强制销毁目标沙箱运行态；若 wipeWorkspace 为 true 则同时清空工作区磁盘与归档并重新初始化。
func (m *DockerManager) Reset(ctx context.Context, userID int64, sandboxID string, wipeWorkspace bool) error {
	sLock := m.getSandboxLock(sandboxID)
	sLock.Lock()
	defer sLock.Unlock()

	info, err := m.repo.GetSandbox(ctx, sandboxID)
	if err != nil || info == nil || info.UserID != userID {
		return ErrSandboxNotFound
	}

	if info.ContainerID != "" {
		if err := m.docker.RemoveContainerForce(ctx, info.ContainerID); err != nil {
			return err
		}
		m.unregisterIP(info.ContainerIP)
	}

	info.ContainerID = ""
	info.ContainerIP = ""
	info.State = model.SandboxStopped
	info.LastActiveAt = m.now()

	if wipeWorkspace {
		if err := m.workspace.Wipe(ctx, info.ID, info.WorkspaceDir, info.LoopImagePath, info.ArchivePath); err != nil {
			return err
		}
		wsDir, loopImgPath, err := m.workspace.Prepare(ctx, info.ID, m.cfg.DiskQuotaMB, m.cfg.UseLoopDisk)
		if err != nil {
			return err
		}
		// 保持 Stopped 状态等待下次 Acquire 挂载启动
		_ = m.workspace.Unmount(ctx, wsDir, loopImgPath)
		info.WorkspaceDir = wsDir
		info.LoopImagePath = loopImgPath
		info.ArchivePath = ""
	} else {
		if err := m.workspace.Unmount(ctx, info.WorkspaceDir, info.LoopImagePath); err != nil {
			return err
		}
	}

	return m.repo.UpsertSandbox(ctx, info)
}

// Destroy 彻底物理销毁指定沙箱：强制移除容器、注销 IP 映射、删除宿主机工作区/镜像/归档，并清理数据库沙箱与关联轨迹记录。
func (m *DockerManager) Destroy(ctx context.Context, userID int64, sandboxID string) error {
	return m.destroySandbox(ctx, userID, sandboxID)
}

// FindSandboxByIP 根据沙箱内网 IP 反查所属沙箱与用户标识，供出站代理限流与审计关联。
func (m *DockerManager) FindSandboxByIP(ip string) (string, int64, bool) {
	m.mu.RLock()
	entry, ok := m.ipIndex[ip]
	m.mu.RUnlock()
	if !ok {
		return "", 0, false
	}
	return entry.sandboxID, entry.userID, true
}

// Close 优雅停止后台巡检协程。
func (m *DockerManager) Close() error {
	m.stopOnce.Do(func() {
		close(m.stopCh)
	})
	m.wg.Wait()
	return nil
}

func (m *DockerManager) ensureHotForOperation(ctx context.Context, sandboxID string) (*model.SandboxInfo, error) {
	info, err := m.repo.GetSandbox(ctx, sandboxID)
	if err != nil || info == nil {
		return nil, ErrSandboxNotFound
	}
	if info.State == model.SandboxHot && info.ContainerID != "" {
		return info, nil
	}
	maxConc := m.cfg.DefaultMaxConcurrent
	if maxConc <= 0 {
		maxConc = 3
	}
	return m.Acquire(ctx, info.UserID, maxConc, info.ID)
}

func (m *DockerManager) ensureWorkspaceReady(ctx context.Context, sandboxID string) (*model.SandboxInfo, error) {
	sLock := m.getSandboxLock(sandboxID)
	sLock.Lock()
	defer sLock.Unlock()

	info, err := m.repo.GetSandbox(ctx, sandboxID)
	if err != nil || info == nil {
		return nil, ErrSandboxNotFound
	}
	if info.State == model.SandboxArchived && info.ArchivePath != "" {
		wsDir, loopImgPath, err := m.workspace.Restore(ctx, info.ID, info.WorkspaceDir, info.LoopImagePath, info.ArchivePath, m.cfg.DiskQuotaMB, m.cfg.UseLoopDisk)
		if err != nil {
			return nil, err
		}
		info.WorkspaceDir = wsDir
		info.LoopImagePath = loopImgPath
		info.ArchivePath = ""
		info.State = model.SandboxStopped
		if err := m.repo.UpsertSandbox(ctx, info); err != nil {
			return nil, err
		}
		return info, nil
	}

	if info.WorkspaceDir == "" || (info.LoopImagePath != "" && !isMountPoint(info.WorkspaceDir)) {
		wsDir, loopImgPath, err := m.workspace.Prepare(ctx, info.ID, m.cfg.DiskQuotaMB, m.cfg.UseLoopDisk)
		if err != nil {
			return nil, err
		}
		info.WorkspaceDir = wsDir
		info.LoopImagePath = loopImgPath
		if err := m.repo.UpsertSandbox(ctx, info); err != nil {
			return nil, err
		}
	}
	return info, nil
}

func (m *DockerManager) touchSandbox(ctx context.Context, sandboxID string) {
	sLock := m.getSandboxLock(sandboxID)
	sLock.Lock()
	defer sLock.Unlock()

	info, err := m.repo.GetSandbox(ctx, sandboxID)
	if err != nil || info == nil {
		return
	}
	info.LastActiveAt = m.now()
	_ = m.repo.UpsertSandbox(ctx, info)
}

func (m *DockerManager) buildContainerSpec(sandboxID string, userID int64, containerName, wsDir string) ContainerSpec {
	return ContainerSpec{
		Name:             containerName,
		Image:            m.cfg.Image,
		Runtime:          m.cfg.Runtime,
		NetworkName:      m.cfg.NetworkName,
		HostWorkspaceDir: wsDir,
		CPUCores:         m.cfg.CPUCores,
		MemoryMB:         m.cfg.MemoryMB,
		PidsLimit:        m.cfg.PidsLimit,
		TmpfsSizeMB:      m.cfg.TmpfsSizeMB,
		SandboxProxyURL:  m.cfg.SandboxProxyURL,
		Labels: map[string]string{
			"asg.sandbox_id": sandboxID,
			"asg.user_id":    fmt.Sprintf("%d", userID),
		},
	}
}

func (m *DockerManager) registerIP(ip, sandboxID string, userID int64) {
	if ip == "" {
		return
	}
	m.mu.Lock()
	m.ipIndex[ip] = ipEntry{sandboxID: sandboxID, userID: userID}
	m.mu.Unlock()
}

func (m *DockerManager) unregisterIP(ip string) {
	if ip == "" {
		return
	}
	m.mu.Lock()
	delete(m.ipIndex, ip)
	m.mu.Unlock()
}

func (m *DockerManager) getSandboxLock(sandboxID string) *sync.Mutex {
	v, _ := m.sandboxLocks.LoadOrStore(sandboxID, &sync.Mutex{})
	return v.(*sync.Mutex)
}

func (m *DockerManager) getUserLock(userID int64) *sync.Mutex {
	v, _ := m.userLocks.LoadOrStore(userID, &sync.Mutex{})
	return v.(*sync.Mutex)
}

func generateSandboxID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "sbx_" + hex.EncodeToString(buf), nil
}
