// Package sandbox 实现 Linux cgroups v2 容器冻结/唤醒与冷页回收控制器，并在不可用时回退至 Docker Pause API。
package sandbox

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// CgroupController 管理容器的 cgroups v2 冻结态及内存冷页回收。
type CgroupController struct {
	root string
}

// NewCgroupController 创建默认指向 /sys/fs/cgroup 的 cgroups v2 控制器。
func NewCgroupController(root string) *CgroupController {
	if strings.TrimSpace(root) == "" {
		root = "/sys/fs/cgroup"
	}
	return &CgroupController{root: root}
}

// FindContainerCgroupDir 在常见 systemd / cgroupfs 目录层级中查找目标容器对应的 cgroup v2 路径。
func (c *CgroupController) FindContainerCgroupDir(containerID string) (string, bool) {
	id := strings.TrimSpace(containerID)
	if id == "" {
		return "", false
	}

	candidates := []string{
		filepath.Join(c.root, "system.slice", fmt.Sprintf("docker-%s.scope", id)),
		filepath.Join(c.root, "docker", id),
		filepath.Join(c.root, "system.slice", fmt.Sprintf("containerd-%s.scope", id)),
	}
	for _, dir := range candidates {
		if hasCgroupFreeze(dir) {
			return dir, true
		}
	}

	// 兼容短容器 ID 或带嵌套前缀的 scope 命名
	shortID := id
	if len(shortID) > 12 {
		shortID = shortID[:12]
	}
	for _, parent := range []string{filepath.Join(c.root, "system.slice"), filepath.Join(c.root, "docker")} {
		entries, err := os.ReadDir(parent)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			if strings.Contains(entry.Name(), shortID) {
				full := filepath.Join(parent, entry.Name())
				if hasCgroupFreeze(full) {
					return full, true
				}
			}
		}
	}
	return "", false
}

// Freeze 冻结目标容器：优先写入 cgroups v2 的 cgroup.freeze=1 并尽力触发 memory.reclaim；
// 若当前宿主机不存在该容器的 cgroup v2 控制文件，则平滑回退至 Docker Pause API。
func (c *CgroupController) Freeze(ctx context.Context, containerID string, docker *DockerClient) error {
	if dir, ok := c.FindContainerCgroupDir(containerID); ok {
		freezeFile := filepath.Join(dir, "cgroup.freeze")
		if err := os.WriteFile(freezeFile, []byte("1"), 0o644); err == nil {
			c.tryReclaimMemory(dir)
			return nil
		}
	}
	if docker != nil {
		return docker.PauseContainer(ctx, containerID)
	}
	return nil
}

// Thaw 毫秒级唤醒冻结容器：优先向 cgroup.freeze 写入 0；若未命中 cgroup 或容器仍处 Docker Paused 状态则同步调用 Unpause。
func (c *CgroupController) Thaw(ctx context.Context, containerID string, docker *DockerClient) error {
	thawedByCgroup := false
	if dir, ok := c.FindContainerCgroupDir(containerID); ok {
		freezeFile := filepath.Join(dir, "cgroup.freeze")
		if err := os.WriteFile(freezeFile, []byte("0"), 0o644); err == nil {
			thawedByCgroup = true
		}
	}
	if docker == nil {
		return nil
	}
	if !thawedByCgroup {
		return docker.UnpauseContainer(ctx, containerID)
	}
	// 若此前曾通过 Docker Pause 冻结，则同步解除 Docker 层面的 Paused 标记
	if info, err := docker.InspectContainer(ctx, containerID, ""); err == nil && info.Paused {
		return docker.UnpauseContainer(ctx, containerID)
	}
	return nil
}

// tryReclaimMemory 尽力向 Linux 5.19+ 的 memory.reclaim 写入冷页回收目标，失败不影响冻结主流程。
func (c *CgroupController) tryReclaimMemory(cgroupDir string) {
	reclaimFile := filepath.Join(cgroupDir, "memory.reclaim")
	if _, err := os.Stat(reclaimFile); err != nil {
		return
	}
	reclaimBytes := int64(64 * 1024 * 1024)
	if curBytes, err := os.ReadFile(filepath.Join(cgroupDir, "memory.current")); err == nil {
		if parsed, parseErr := strconv.ParseInt(strings.TrimSpace(string(curBytes)), 10, 64); parseErr == nil && parsed > 0 {
			reclaimBytes = parsed / 2
		}
	}
	if reclaimBytes <= 0 {
		return
	}
	_ = os.WriteFile(reclaimFile, []byte(strconv.FormatInt(reclaimBytes, 10)), 0o644)
}

func hasCgroupFreeze(dir string) bool {
	info, err := os.Stat(filepath.Join(dir, "cgroup.freeze"))
	return err == nil && !info.IsDir()
}
