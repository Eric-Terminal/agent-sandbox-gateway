// Package sandbox 实现沙箱后台三级冷却巡检协程（Hot -> Frozen -> Stopped -> Archived）。
package sandbox

import (
	"context"
	"log"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

// StartLifecycleWorker 启动后台三级冷却巡检协程（Hot -> Frozen -> Stopped -> Archived）。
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

// RunLifecycleSweep 执行单次全量冷却状态巡检，便于后台定时触发与单元测试确定性验证。
func (m *DockerManager) RunLifecycleSweep(ctx context.Context) {
	sandboxes, err := m.repo.ListAllSandboxes(ctx)
	if err != nil {
		log.Printf("[sandbox] 冷却巡检查询沙箱列表失败: %v", err)
		return
	}

	now := m.now()
	freezeDur := time.Duration(m.cfg.FreezeIdleMinutes) * time.Minute
	stopDur := time.Duration(m.cfg.StopIdleMinutes) * time.Minute
	archiveDur := time.Duration(m.cfg.ArchiveIdleHours) * time.Hour

	for idx := range sandboxes {
		sb := sandboxes[idx]
		idle := now.Sub(sb.LastActiveAt)
		if idle < 0 {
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
