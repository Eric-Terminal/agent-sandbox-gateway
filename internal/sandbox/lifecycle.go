// Package sandbox 实现沙箱后台四级冷却（Hot -> Frozen -> Stopped -> Archived -> Destroyed）、单用户存量上限 LRU 淘汰与数据表瘦身。
package sandbox

import (
	"context"
	"errors"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

// defaultTrajectoryRetentionDays 在未配置 ExpireIdleHours 时作为陈旧轨迹兜底保留天数。
const defaultTrajectoryRetentionDays = 30

// StartLifecycleWorker 启动后台四级冷却与垃圾回收巡检协程。
func (m *DockerManager) StartLifecycleWorker(ctx context.Context) {
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		ticker := time.NewTicker(m.sweepInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-m.stopCh:
				return
			case <-ticker.C:
				m.RunLifecycleSweep(ctx)
			}
		}
	}()
}

// RunLifecycleSweep 执行单次全量冷却状态巡检、单用户存量上限 LRU 淘汰与过期数据表瘦身。
func (m *DockerManager) RunLifecycleSweep(ctx context.Context) {
	now := m.now()

	sandboxes, err := m.repo.ListAllSandboxes(ctx)
	if err != nil {
		log.Printf("[sandbox] 冷却巡检查询沙箱列表失败: %v", err)
	} else {
		freezeDur := time.Duration(m.cfg.FreezeIdleMinutes) * time.Minute
		stopDur := time.Duration(m.cfg.StopIdleMinutes) * time.Minute
		archiveDur := time.Duration(m.cfg.ArchiveIdleHours) * time.Hour
		expireDur := time.Duration(m.cfg.ExpireIdleHours) * time.Hour

		seenUsers := make(map[int64]struct{})
		for idx := range sandboxes {
			sb := sandboxes[idx]
			seenUsers[sb.UserID] = struct{}{}

			idle := now.Sub(sb.LastActiveAt)
			if idle < 0 {
				continue
			}

			// 第四级超期销毁：无论当前处于何种状态，闲置超过 ExpireIdleHours 一律彻底物理回收。
			if expireDur > 0 && idle >= expireDur {
				if err := m.destroySandbox(ctx, sb.UserID, sb.ID); err != nil {
					log.Printf("[sandbox] 自动销毁超期沙箱 %s 失败: %v", sb.ID, err)
				}
				continue
			}

			switch sb.State {
			case model.SandboxHot:
				if stopDur > 0 && idle >= stopDur {
					if err := m.stopSandbox(ctx, &sb); err != nil {
						log.Printf("[sandbox] 自动停止空闲沙箱 %s 失败: %v", sb.ID, err)
					}
				} else if freezeDur > 0 && idle >= freezeDur {
					if err := m.freezeSandbox(ctx, &sb); err != nil {
						log.Printf("[sandbox] 自动冻结空闲沙箱 %s 失败: %v", sb.ID, err)
					}
				}

			case model.SandboxFrozen:
				if stopDur > 0 && idle >= stopDur {
					if err := m.stopSandbox(ctx, &sb); err != nil {
						log.Printf("[sandbox] 自动停止冻结沙箱 %s 失败: %v", sb.ID, err)
					}
				}

			case model.SandboxStopped:
				if archiveDur > 0 && idle >= archiveDur {
					if err := m.archiveSandbox(ctx, &sb); err != nil {
						log.Printf("[sandbox] 自动归档停机沙箱 %s 失败: %v", sb.ID, err)
					}
				}
			}
		}

		// 单用户存量上限 LRU 淘汰：按状态优先级与最近活跃时间回收超出 MaxRetainedPerUser 的最旧沙箱。
		if m.cfg.MaxRetainedPerUser > 0 {
			for userID := range seenUsers {
				m.pruneUserExcessSandboxes(ctx, userID, "")
			}
		}
	}

	// 定期瘦身：清理已过期 Web 登录会话及无沙箱绑定或陈旧的历史对话轨迹与 Responses 记录。
	retention := time.Duration(defaultTrajectoryRetentionDays) * 24 * time.Hour
	if m.cfg.ExpireIdleHours > 0 {
		retention = time.Duration(m.cfg.ExpireIdleHours) * time.Hour
	}
	trajectoryCutoff := now.Add(-retention)
	if err := m.repo.PruneExpiredData(ctx, now, trajectoryCutoff); err != nil {
		log.Printf("[sandbox] 定期清理过期会话与陈旧轨迹失败: %v", err)
	}
}

// destroySandbox 在沙箱级互斥锁保护下彻底销毁容器、宿主机磁盘文件与数据库记录，并回收内存锁条目。
func (m *DockerManager) destroySandbox(ctx context.Context, userID int64, sandboxID string) error {
	cleanID := strings.TrimSpace(sandboxID)
	if cleanID == "" {
		return ErrSandboxNotFound
	}

	sLock := m.getSandboxLock(cleanID)
	sLock.Lock()
	defer sLock.Unlock()

	info, err := m.repo.GetSandbox(ctx, cleanID)
	if err != nil || info == nil {
		return ErrSandboxNotFound
	}
	if userID > 0 && info.UserID != userID {
		return ErrSandboxNotFound
	}

	if info.ContainerID != "" {
		if err := m.docker.RemoveContainerForce(ctx, info.ContainerID); err != nil {
			return err
		}
	}
	m.unregisterIP(info.ContainerIP)

	if err := m.workspace.Destroy(ctx, info.ID, info.WorkspaceDir, info.LoopImagePath, info.ArchivePath); err != nil {
		return err
	}
	if err := m.repo.DeleteSandboxTrajectories(ctx, info.ID); err != nil {
		return err
	}
	if err := m.repo.DeleteSandboxRecord(ctx, info.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}

	// 彻底移除该沙箱对应的锁条目，防止长期运行后 sync.Map 持续膨胀。
	m.sandboxLocks.Delete(cleanID)
	return nil
}

// pruneUserExcessSandboxes 在用户锁保护下将指定用户的留存沙箱数量修剪至 MaxRetainedPerUser 以内。
func (m *DockerManager) pruneUserExcessSandboxes(ctx context.Context, userID int64, excludeID string) {
	if m.cfg.MaxRetainedPerUser <= 0 {
		return
	}
	uLock := m.getUserLock(userID)
	uLock.Lock()
	defer uLock.Unlock()
	m.pruneUserExcessSandboxesLocked(ctx, userID, excludeID)
}

// pruneUserExcessSandboxesLocked 在调用方已持有用户锁的前提下执行单用户存量上限 LRU 淘汰。
func (m *DockerManager) pruneUserExcessSandboxesLocked(ctx context.Context, userID int64, excludeID string) {
	limit := m.cfg.MaxRetainedPerUser
	if limit <= 0 {
		return
	}

	list, err := m.repo.ListSandboxesByUser(ctx, userID)
	if err != nil {
		log.Printf("[sandbox] 查询用户 %d 存量沙箱失败，跳过 LRU 修剪: %v", userID, err)
		return
	}
	if len(list) <= limit {
		return
	}

	candidates := make([]model.SandboxInfo, 0, len(list))
	for _, sb := range list {
		if excludeID != "" && sb.ID == excludeID {
			continue
		}
		candidates = append(candidates, sb)
	}

	// 淘汰顺序：优先淘汰 archived -> stopped -> frozen，最后才是 hot；同状态按 LastActiveAt 从早到晚。
	sort.Slice(candidates, func(i, j int) bool {
		pi := evictionStatePriority(candidates[i].State)
		pj := evictionStatePriority(candidates[j].State)
		if pi != pj {
			return pi < pj
		}
		if !candidates[i].LastActiveAt.Equal(candidates[j].LastActiveAt) {
			return candidates[i].LastActiveAt.Before(candidates[j].LastActiveAt)
		}
		if !candidates[i].CreatedAt.Equal(candidates[j].CreatedAt) {
			return candidates[i].CreatedAt.Before(candidates[j].CreatedAt)
		}
		return candidates[i].ID < candidates[j].ID
	})

	needEvict := len(list) - limit
	evicted := 0
	for idx := range candidates {
		if evicted >= needEvict {
			break
		}
		victim := candidates[idx]
		if err := m.destroySandbox(ctx, userID, victim.ID); err != nil {
			log.Printf("[sandbox] 按用户存量上限淘汰沙箱 %s 失败: %v", victim.ID, err)
			continue
		}
		evicted++
	}
}

func evictionStatePriority(state model.SandboxState) int {
	switch state {
	case model.SandboxArchived:
		return 0
	case model.SandboxStopped:
		return 1
	case model.SandboxFrozen:
		return 2
	case model.SandboxHot:
		return 3
	default:
		return 0
	}
}

func (m *DockerManager) freezeSandbox(ctx context.Context, info *model.SandboxInfo) error {
	sLock := m.getSandboxLock(info.ID)
	sLock.Lock()
	defer sLock.Unlock()

	latest, err := m.repo.GetSandbox(ctx, info.ID)
	if err != nil || latest.State != model.SandboxHot {
		return nil
	}
	if latest.ContainerID != "" {
		if err := m.cgroup.Freeze(ctx, latest.ContainerID, m.docker); err != nil {
			return err
		}
	}
	latest.State = model.SandboxFrozen
	return m.repo.UpsertSandbox(ctx, latest)
}

func (m *DockerManager) stopSandbox(ctx context.Context, info *model.SandboxInfo) error {
	sLock := m.getSandboxLock(info.ID)
	sLock.Lock()
	defer sLock.Unlock()

	latest, err := m.repo.GetSandbox(ctx, info.ID)
	if err != nil || (latest.State != model.SandboxHot && latest.State != model.SandboxFrozen) {
		return nil
	}
	if latest.ContainerID != "" {
		if err := m.docker.RemoveContainerForce(ctx, latest.ContainerID); err != nil {
			return err
		}
		m.unregisterIP(latest.ContainerIP)
	}
	if err := m.workspace.Unmount(ctx, latest.WorkspaceDir, latest.LoopImagePath); err != nil {
		return err
	}
	latest.ContainerID = ""
	latest.ContainerIP = ""
	latest.State = model.SandboxStopped
	return m.repo.UpsertSandbox(ctx, latest)
}

func (m *DockerManager) archiveSandbox(ctx context.Context, info *model.SandboxInfo) error {
	sLock := m.getSandboxLock(info.ID)
	sLock.Lock()
	defer sLock.Unlock()

	latest, err := m.repo.GetSandbox(ctx, info.ID)
	if err != nil || latest.State != model.SandboxStopped {
		return nil
	}
	archivePath, err := m.workspace.Archive(ctx, latest.ID, latest.WorkspaceDir, latest.LoopImagePath)
	if err != nil {
		return err
	}
	latest.ArchivePath = archivePath
	latest.State = model.SandboxArchived
	return m.repo.UpsertSandbox(ctx, latest)
}
