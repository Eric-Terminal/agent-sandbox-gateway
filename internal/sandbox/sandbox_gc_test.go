package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

// 为 sandbox_test.go 中的 memoryRepo 补齐 GC 相关接口方法，避免 RunLifecycleSweep 调用时触发空指针。
func (r *memoryRepo) DeleteSandboxTrajectories(_ context.Context, _ string) error {
	return nil
}

func (r *memoryRepo) PruneExpiredData(_ context.Context, _, _ time.Time) error {
	return nil
}

func newTestGCHarness(t *testing.T, cfg config.SandboxConfig, startTime time.Time) (
	*DockerManager,
	*store.SQLiteStore,
	*mockDockerState,
	string,
	func(time.Duration),
) {
	t.Helper()
	srv, st := newMockDockerServer(t)
	dataDir := t.TempDir()
	repo, err := store.NewSQLiteStore(filepath.Join(dataDir, "gateway.db"))
	if err != nil {
		t.Fatalf("初始化测试 SQLiteStore 失败: %v", err)
	}
	t.Cleanup(func() { _ = repo.Close() })

	curTime := startTime
	var timeMu sync.Mutex
	nowFn := func() time.Time {
		timeMu.Lock()
		defer timeMu.Unlock()
		return curTime
	}
	advanceTime := func(d time.Duration) {
		timeMu.Lock()
		curTime = curTime.Add(d)
		timeMu.Unlock()
	}

	client := NewDockerClientWithHTTP(srv.URL, srv.Client())
	mgr, err := NewDockerManager(
		cfg,
		dataDir,
		repo,
		client,
		WithCgroupController(NewCgroupController(filepath.Join(dataDir, "no-cgroup"))),
		WithClock(nowFn),
	)
	if err != nil {
		t.Fatalf("初始化 DockerManager 失败: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	return mgr, repo, st, dataDir, advanceTime
}

func TestDestroySandboxCompleteCleanupAndIsolation(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default().Sandbox
	cfg.UseLoopDisk = false

	baseTime := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	mgr, repo, st, _, _ := newTestGCHarness(t, cfg, baseTime)

	owner, err := repo.CreateUser(ctx, "owner_gc", "h1", model.RoleUser, model.StatusActive, 5)
	if err != nil {
		t.Fatalf("创建 owner 用户失败: %v", err)
	}
	other, err := repo.CreateUser(ctx, "other_gc", "h2", model.RoleUser, model.StatusActive, 5)
	if err != nil {
		t.Fatalf("创建 other 用户失败: %v", err)
	}

	sbOwner, err := mgr.Acquire(ctx, owner.ID, 5, "")
	if err != nil {
		t.Fatalf("创建 owner 沙箱失败: %v", err)
	}
	sbOther, err := mgr.Acquire(ctx, other.ID, 5, "")
	if err != nil {
		t.Fatalf("创建 other 沙箱失败: %v", err)
	}

	// 写入工作区文件并放置额外归档/镜像文件，模拟完整宿主机磁盘占用。
	if err := mgr.WriteFile(ctx, sbOwner.ID, "app/main.py", "print('hello')\n"); err != nil {
		t.Fatalf("写入沙箱文件失败: %v", err)
	}
	baseDir := mgr.workspace.SandboxBaseDir(sbOwner.ID)
	fakeImg := filepath.Join(baseDir, "disk.img")
	fakeArchive := filepath.Join(baseDir, "archive.tar.gz")
	if err := os.WriteFile(fakeImg, []byte("fake-img"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeArchive, []byte("fake-arc"), 0o600); err != nil {
		t.Fatal(err)
	}
	sbOwner.LoopImagePath = fakeImg
	sbOwner.ArchivePath = fakeArchive
	if err := repo.UpsertSandbox(ctx, sbOwner); err != nil {
		t.Fatalf("更新沙箱文件路径失败: %v", err)
	}

	// 写入与两个沙箱关联的多轮轨迹及 Responses 记录。
	if err := repo.SaveTurnTrajectory(ctx, &model.TurnTrajectory{
		AnchorHash:       "anchor-owner-1",
		UserID:           owner.ID,
		ChannelID:        1,
		SandboxID:        sbOwner.ID,
		ExpandedMessages: []model.ChatMessage{{Role: "assistant", Content: json.RawMessage(`"done"`)}},
		CreatedAt:        baseTime,
	}); err != nil {
		t.Fatalf("保存 owner 轨迹失败: %v", err)
	}
	if err := repo.SaveResponseRecord(ctx, &model.ResponseRecord{
		ResponseID: "resp-owner-1",
		UserID:     owner.ID,
		ChannelID:  1,
		SandboxID:  sbOwner.ID,
		CreatedAt:  baseTime,
	}); err != nil {
		t.Fatalf("保存 owner ResponseRecord 失败: %v", err)
	}
	if err := repo.SaveTurnTrajectory(ctx, &model.TurnTrajectory{
		AnchorHash: "anchor-other-1",
		UserID:     other.ID,
		ChannelID:  1,
		SandboxID:  sbOther.ID,
		CreatedAt:  baseTime,
	}); err != nil {
		t.Fatalf("保存 other 轨迹失败: %v", err)
	}

	// 1. 跨用户越权销毁必须返回 ErrSandboxNotFound，且不破坏原沙箱。
	if err := mgr.Destroy(ctx, other.ID, sbOwner.ID); !errors.Is(err, ErrSandboxNotFound) {
		t.Fatalf("期望跨用户越权 Destroy 返回 ErrSandboxNotFound，实际: %v", err)
	}
	if _, err := os.Stat(baseDir); err != nil {
		t.Fatalf("越权调用不应删除原沙箱磁盘目录: %v", err)
	}

	// 2. 本人正常物理销毁。
	if err := mgr.Destroy(ctx, owner.ID, sbOwner.ID); err != nil {
		t.Fatalf("Destroy 失败: %v", err)
	}

	// 校验容器已强制删除、IP 已注销。
	st.mu.Lock()
	_, containerExists := st.containers[sbOwner.ContainerID]
	removeCalls := st.removeCalls
	st.mu.Unlock()
	if containerExists || removeCalls == 0 {
		t.Fatalf("期望容器已被强制移除，containerExists=%v removeCalls=%d", containerExists, removeCalls)
	}
	if _, _, found := mgr.FindSandboxByIP(sbOwner.ContainerIP); found {
		t.Fatalf("期望销毁后沙箱 IP 已从索引移除")
	}

	// 校验宿主机目录、镜像与归档文件已彻底删除。
	for _, p := range []string{baseDir, fakeImg, fakeArchive} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("期望物理路径 %s 已彻底删除，实际 err=%v", p, err)
		}
	}

	// 校验数据库沙箱记录与关联轨迹/Responses 全部清空。
	if _, err := repo.GetSandbox(ctx, sbOwner.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("期望沙箱记录已删除，实际 err=%v", err)
	}
	trajs, err := repo.GetTurnTrajectoriesByHashes(ctx, owner.ID, []string{"anchor-owner-1"})
	if err != nil || len(trajs) != 0 {
		t.Fatalf("期望关联 TurnTrajectory 已全部清除，实际: %+v, err=%v", trajs, err)
	}
	if _, err := repo.GetResponseRecord(ctx, owner.ID, "resp-owner-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("期望关联 ResponseRecord 已清除，实际 err=%v", err)
	}

	// 校验内存沙箱锁条目已释放，防止内存泄漏。
	if _, stillCached := mgr.sandboxLocks.Load(sbOwner.ID); stillCached {
		t.Fatalf("期望 Destroy 清理 sandboxLocks 中的锁条目")
	}

	// 校验重复销毁返回 ErrSandboxNotFound，且其他用户数据未受影响。
	if err := mgr.Destroy(ctx, owner.ID, sbOwner.ID); !errors.Is(err, ErrSandboxNotFound) {
		t.Fatalf("期望重复 Destroy 返回 ErrSandboxNotFound，实际: %v", err)
	}
	if _, err := repo.GetSandbox(ctx, sbOther.ID); err != nil {
		t.Fatalf("其他用户的沙箱不应受影响: %v", err)
	}
	otherTrajs, err := repo.GetTurnTrajectoriesByHashes(ctx, other.ID, []string{"anchor-other-1"})
	if err != nil || len(otherTrajs) != 1 {
		t.Fatalf("其他用户的轨迹不应受影响: %+v, err=%v", otherTrajs, err)
	}
}

func TestLifecycleSweepExpireIdleAndPruneData(t *testing.T) {
	ctx := context.Background()
	cfg := config.Default().Sandbox
	cfg.UseLoopDisk = false
	cfg.FreezeIdleMinutes = 5
	cfg.StopIdleMinutes = 30
	cfg.ArchiveIdleHours = 24
	cfg.ExpireIdleHours = 72
	cfg.MaxRetainedPerUser = 15

	baseTime := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	mgr, repo, _, _, advanceTime := newTestGCHarness(t, cfg, baseTime)

	u, err := repo.CreateUser(ctx, "expire_user", "h", model.RoleUser, model.StatusActive, 5)
	if err != nil {
		t.Fatalf("创建用户失败: %v", err)
	}

	sb, err := mgr.Acquire(ctx, u.ID, 5, "")
	if err != nil {
		t.Fatalf("创建沙箱失败: %v", err)
	}
	if err := mgr.WriteFile(ctx, sb.ID, "notes.txt", "will be archived then expired"); err != nil {
		t.Fatal(err)
	}
	if err := repo.SaveTurnTrajectory(ctx, &model.TurnTrajectory{
		AnchorHash: "anchor-exp-sb",
		UserID:     u.ID,
		ChannelID:  1,
		SandboxID:  sb.ID,
		CreatedAt:  baseTime,
	}); err != nil {
		t.Fatal(err)
	}
	// 无沙箱绑定的陈旧轨迹与过期 Web 会话。
	if err := repo.SaveTurnTrajectory(ctx, &model.TurnTrajectory{
		AnchorHash: "anchor-orphan-old",
		UserID:     u.ID,
		ChannelID:  1,
		SandboxID:  "",
		CreatedAt:  baseTime,
	}); err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateWebSession(ctx, "tok-old-sess", u.ID, baseTime.Add(1*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := repo.CreateWebSession(ctx, "tok-long-sess", u.ID, baseTime.Add(200*time.Hour)); err != nil {
		t.Fatal(err)
	}

	// 推进 1 小时进入 Stopped，再推进 25 小时进入 Archived。
	advanceTime(1 * time.Hour)
	mgr.RunLifecycleSweep(ctx)
	advanceTime(25 * time.Hour)
	mgr.RunLifecycleSweep(ctx)

	archivedSB, err := repo.GetSandbox(ctx, sb.ID)
	if err != nil || archivedSB.State != model.SandboxArchived || archivedSB.ArchivePath == "" {
		t.Fatalf("期望沙箱在 26h 后转为 archived，实际: %+v, err=%v", archivedSB, err)
	}
	if _, err := os.Stat(archivedSB.ArchivePath); err != nil {
		t.Fatalf("归档包应当存在: %v", err)
	}

	// 继续推进 50 小时（总计闲置 76h > ExpireIdleHours=72h），并创建一个新沙箱作为活跃对照。
	advanceTime(50 * time.Hour)
	freshSB, err := mgr.Acquire(ctx, u.ID, 5, "")
	if err != nil {
		t.Fatalf("创建新对照沙箱失败: %v", err)
	}

	mgr.RunLifecycleSweep(ctx)

	// 超期 Archived 沙箱及其归档包、目录与轨迹必须被彻底物理销毁。
	if _, err := repo.GetSandbox(ctx, sb.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("期望超期沙箱已被物理删除，实际 err=%v", err)
	}
	if _, err := os.Stat(archivedSB.ArchivePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("期望超期归档包已删除，实际 err=%v", err)
	}
	if _, err := os.Stat(mgr.workspace.SandboxBaseDir(sb.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("期望超期工作区目录已删除，实际 err=%v", err)
	}

	// 关联轨迹与无主陈旧轨迹应全部被清理。
	gotTrajs, err := repo.GetTurnTrajectoriesByHashes(ctx, u.ID, []string{"anchor-exp-sb", "anchor-orphan-old"})
	if err != nil || len(gotTrajs) != 0 {
		t.Fatalf("期望超期与陈旧轨迹均已清理，实际剩余: %+v, err=%v", gotTrajs, err)
	}

	// 过期会话被清理，长期有效会话与新建沙箱保留。
	if _, err := repo.GetUserByWebSession(ctx, "tok-old-sess", baseTime.Add(76*time.Hour)); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("期望过期会话失效，实际: %v", err)
	}
	if _, err := repo.GetUserByWebSession(ctx, "tok-long-sess", baseTime.Add(76*time.Hour)); err != nil {
		t.Fatalf("期望有效会话保留，实际: %v", err)
	}
	if _, err := repo.GetSandbox(ctx, freshSB.ID); err != nil {
		t.Fatalf("期望新建对照沙箱保留，实际: %v", err)
	}
}

func TestMaxRetainedPerUserLRUEvictionOnAcquireAndSweep(t *testing.T) {
	ctx := context.Background()

	t.Run("连续新建 5 个沙箱自动淘汰最老 2 个并严格保留 3 个", func(t *testing.T) {
		cfg := config.Default().Sandbox
		cfg.UseLoopDisk = false
		cfg.MaxRetainedPerUser = 3
		cfg.ExpireIdleHours = 720

		baseTime := time.Date(2026, 6, 2, 9, 0, 0, 0, time.UTC)
		mgr, repo, _, _, advanceTime := newTestGCHarness(t, cfg, baseTime)

		u, err := repo.CreateUser(ctx, "lru_burst_user", "h", model.RoleUser, model.StatusActive, 5)
		if err != nil {
			t.Fatalf("创建用户失败: %v", err)
		}

		created := make([]*model.SandboxInfo, 0, 5)
		for i := 0; i < 5; i++ {
			advanceTime(1 * time.Minute)
			sb, err := mgr.Acquire(ctx, u.ID, 2, "")
			if err != nil {
				t.Fatalf("第 %d 次 Acquire 失败: %v", i+1, err)
			}
			if err := mgr.WriteFile(ctx, sb.ID, "marker.txt", sb.ID); err != nil {
				t.Fatalf("写入第 %d 个沙箱标记文件失败: %v", i+1, err)
			}
			if err := repo.SaveTurnTrajectory(ctx, &model.TurnTrajectory{
				AnchorHash: "anchor-" + sb.ID,
				UserID:     u.ID,
				ChannelID:  1,
				SandboxID:  sb.ID,
				CreatedAt:  baseTime.Add(time.Duration(i+1) * time.Minute),
			}); err != nil {
				t.Fatalf("保存轨迹失败: %v", err)
			}
			created = append(created, sb)
		}

		retained, err := repo.ListSandboxesByUser(ctx, u.ID)
		if err != nil {
			t.Fatalf("查询留存沙箱失败: %v", err)
		}
		if len(retained) != 3 {
			t.Fatalf("期望单用户留存总数严格为 3，实际为 %d", len(retained))
		}

		// 最老的 2 个沙箱连同宿主机工作区目录与关联轨迹必须被物理淘汰。
		for _, oldSB := range created[:2] {
			if _, err := repo.GetSandbox(ctx, oldSB.ID); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("期望最老沙箱 %s 被 LRU 淘汰，实际 err=%v", oldSB.ID, err)
			}
			if _, err := os.Stat(mgr.workspace.SandboxBaseDir(oldSB.ID)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("期望被淘汰沙箱 %s 的工作区目录已物理删除，实际 err=%v", oldSB.ID, err)
			}
			tr, err := repo.GetTurnTrajectoriesByHashes(ctx, u.ID, []string{"anchor-" + oldSB.ID})
			if err != nil || len(tr) != 0 {
				t.Fatalf("期望被淘汰沙箱 %s 的轨迹已清除，实际: %+v, err=%v", oldSB.ID, tr, err)
			}
		}

		// 最新的 3 个沙箱及其工作区目录应完好保留。
		for _, keepSB := range created[2:] {
			if _, err := repo.GetSandbox(ctx, keepSB.ID); err != nil {
				t.Fatalf("期望较新沙箱 %s 保留，实际 err=%v", keepSB.ID, err)
			}
			if _, err := os.Stat(mgr.workspace.SandboxBaseDir(keepSB.ID)); err != nil {
				t.Fatalf("期望保留沙箱 %s 的工作区目录完好，实际 err=%v", keepSB.ID, err)
			}
		}
	})

	t.Run("巡检按状态优先级淘汰 archived 与 stopped 并保护活跃 hot", func(t *testing.T) {
		cfg := config.Default().Sandbox
		cfg.UseLoopDisk = false
		cfg.MaxRetainedPerUser = 3
		cfg.FreezeIdleMinutes = 0
		cfg.StopIdleMinutes = 0
		cfg.ArchiveIdleHours = 0
		cfg.ExpireIdleHours = 0

		baseTime := time.Date(2026, 6, 3, 9, 0, 0, 0, time.UTC)
		mgr, repo, _, _, _ := newTestGCHarness(t, cfg, baseTime)

		u, err := repo.CreateUser(ctx, "lru_priority_user", "h", model.RoleUser, model.StatusActive, 5)
		if err != nil {
			t.Fatalf("创建用户失败: %v", err)
		}

		// 手工写入不同状态的 5 条记录：即便 hot 的 LastActiveAt 更早，也应优先淘汰 archived 与 stopped。
		seed := []model.SandboxInfo{
			{ID: "sbx-hot-early", UserID: u.ID, State: model.SandboxHot, LastActiveAt: baseTime.Add(-10 * time.Minute), CreatedAt: baseTime.Add(-10 * time.Minute)},
			{ID: "sbx-hot-late", UserID: u.ID, State: model.SandboxHot, LastActiveAt: baseTime.Add(-2 * time.Minute), CreatedAt: baseTime.Add(-2 * time.Minute)},
			{ID: "sbx-frozen", UserID: u.ID, State: model.SandboxFrozen, LastActiveAt: baseTime.Add(-5 * time.Minute), CreatedAt: baseTime.Add(-5 * time.Minute)},
			{ID: "sbx-stopped", UserID: u.ID, State: model.SandboxStopped, LastActiveAt: baseTime.Add(-1 * time.Minute), CreatedAt: baseTime.Add(-1 * time.Minute)},
			{ID: "sbx-archived", UserID: u.ID, State: model.SandboxArchived, LastActiveAt: baseTime, CreatedAt: baseTime},
		}
		for idx := range seed {
			wsDir, _, err := mgr.workspace.Prepare(ctx, seed[idx].ID, cfg.DiskQuotaMB, false)
			if err != nil {
				t.Fatalf("准备测试工作区失败: %v", err)
			}
			seed[idx].WorkspaceDir = wsDir
			if err := repo.UpsertSandbox(ctx, &seed[idx]); err != nil {
				t.Fatalf("写入种子沙箱失败: %v", err)
			}
		}

		mgr.RunLifecycleSweep(ctx)

		retained, err := repo.ListSandboxesByUser(ctx, u.ID)
		if err != nil {
			t.Fatalf("查询留存沙箱失败: %v", err)
		}
		if len(retained) != 3 {
			t.Fatalf("期望淘汰后保留 3 个沙箱，实际 %d", len(retained))
		}
		for _, evictedID := range []string{"sbx-archived", "sbx-stopped"} {
			if _, err := repo.GetSandbox(ctx, evictedID); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("期望低优先级沙箱 %s 被优先淘汰，实际 err=%v", evictedID, err)
			}
			if _, err := os.Stat(mgr.workspace.SandboxBaseDir(evictedID)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("期望被淘汰沙箱 %s 的目录已删除，实际 err=%v", evictedID, err)
			}
		}
		for _, keptID := range []string{"sbx-hot-early", "sbx-hot-late", "sbx-frozen"} {
			if _, err := repo.GetSandbox(ctx, keptID); err != nil {
				t.Fatalf("期望高优先级沙箱 %s 受到保护保留，实际 err=%v", keptID, err)
			}
		}
	})
}
