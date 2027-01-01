package web

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/telemetry"
)

const (
	defaultOverviewLimit = 50
	maxOverviewLimit     = 200
)

type adminUsersSummary struct {
	Total    int `json:"total"`
	Active   int `json:"active"`
	Disabled int `json:"disabled"`
}

type adminSandboxesSummary struct {
	Total              int   `json:"total"`
	Hot                int   `json:"hot"`
	Frozen             int   `json:"frozen"`
	Stopped            int   `json:"stopped"`
	Archived           int   `json:"archived"`
	TotalDiskUsedBytes int64 `json:"total_disk_used_bytes"`
}

type adminServicesSummary struct {
	DatabaseDriver   string                      `json:"database_driver"`
	Runtime          string                      `json:"runtime"`
	EgressListenAddr string                      `json:"egress_listen_addr"`
	Tunnel           telemetry.TunnelProbeResult `json:"tunnel"`
}

// adminSandboxDTO 为管理员全站沙箱视图的脱敏传输对象，严格剔除宿主机内部目录与容器底层标识。
type adminSandboxDTO struct {
	ID            string             `json:"id"`
	UserID        int64              `json:"user_id"`
	Username      string             `json:"username"`
	State         model.SandboxState `json:"state"`
	DiskUsedBytes int64              `json:"disk_used_bytes"`
	DiskQuotaMB   int64              `json:"disk_quota_mb"`
	LastActiveAt  time.Time          `json:"last_active_at"`
	CreatedAt     time.Time          `json:"created_at"`
}

func parseOverviewLimit(r *http.Request) int {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return defaultOverviewLimit
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 1 {
		return defaultOverviewLimit
	}
	if v > maxOverviewLimit {
		return maxOverviewLimit
	}
	return v
}

func resolveAdminUsername(userMap map[int64]string, userID int64) string {
	if userID <= 0 {
		return ""
	}
	if name, ok := userMap[userID]; ok && name != "" {
		return name
	}
	return fmt.Sprintf("user#%d", userID)
}

func sandboxStateSortOrder(st model.SandboxState) int {
	switch st {
	case model.SandboxHot:
		return 0
	case model.SandboxFrozen:
		return 1
	case model.SandboxStopped:
		return 2
	case model.SandboxArchived:
		return 3
	default:
		return 4
	}
}

func (s *ConsoleServer) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	limit := parseOverviewLimit(r)

	users, err := s.repo.ListUsers(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "获取用户统计失败")
		return
	}
	userMap := make(map[int64]string, len(users))
	usersSummary := adminUsersSummary{Total: len(users)}
	for _, u := range users {
		userMap[u.ID] = u.Username
		switch u.Status {
		case model.StatusActive:
			usersSummary.Active++
		case model.StatusDisabled:
			usersSummary.Disabled++
		}
	}

	sandboxes, err := s.repo.ListAllSandboxes(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "获取全站沙箱统计失败")
		return
	}
	sandboxesSummary := adminSandboxesSummary{Total: len(sandboxes)}
	for _, sb := range sandboxes {
		switch sb.State {
		case model.SandboxHot:
			sandboxesSummary.Hot++
		case model.SandboxFrozen:
			sandboxesSummary.Frozen++
		case model.SandboxStopped:
			sandboxesSummary.Stopped++
		case model.SandboxArchived:
			sandboxesSummary.Archived++
		}
		sandboxesSummary.TotalDiskUsedBytes += telemetry.MeasureSandboxDiskBytes(s.cfg.DataDir, sb.ID)
	}

	dbDriver := strings.ToLower(strings.TrimSpace(s.cfg.Database.Driver))
	if dbDriver == "" {
		dbDriver = "sqlite"
	}
	host := telemetry.CollectHostStats(s.cfg.DataDir)
	services := adminServicesSummary{
		DatabaseDriver:   dbDriver,
		Runtime:          s.cfg.Sandbox.Runtime,
		EgressListenAddr: s.cfg.Network.EgressListenAddr,
		Tunnel:           telemetry.ProbeTunnelProxy(s.cfg.Network.TunnelProxyURL, 600*time.Millisecond),
	}

	col := s.telemetry.Load()
	var counters telemetry.CountersSnapshot
	recentCalls := make([]telemetry.APICallEvent, 0)
	recentEgress := make([]telemetry.EgressEvent, 0)
	if col != nil {
		counters = col.SnapshotCounters()
		if calls := col.RecentAPICalls(limit); len(calls) > 0 {
			for i := range calls {
				calls[i].Username = resolveAdminUsername(userMap, calls[i].UserID)
			}
			recentCalls = calls
		}
		if egress := col.RecentEgress(limit); len(egress) > 0 {
			for i := range egress {
				egress[i].Username = resolveAdminUsername(userMap, egress[i].UserID)
			}
			recentEgress = egress
		}
	}

	today := time.Now().UTC().Format("2006-01-02")
	todayUsage, _ := s.repo.GetGlobalDailyUsage(ctx, today)
	if todayUsage.Date == "" {
		todayUsage.Date = today
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"generated_at":  time.Now().UTC().Format(time.RFC3339),
		"users":         usersSummary,
		"sandboxes":     sandboxesSummary,
		"host":          host,
		"services":      services,
		"counters":      counters,
		"today_usage":   todayUsage,
		"recent_calls":  recentCalls,
		"recent_egress": recentEgress,
	})
}

func (s *ConsoleServer) handleAdminListSandboxes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	users, err := s.repo.ListUsers(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "获取用户映射失败")
		return
	}
	userMap := make(map[int64]string, len(users))
	for _, u := range users {
		userMap[u.ID] = u.Username
	}

	list, err := s.repo.ListAllSandboxes(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "获取全站沙箱列表失败")
		return
	}

	sort.SliceStable(list, func(i, j int) bool {
		pi := sandboxStateSortOrder(list[i].State)
		pj := sandboxStateSortOrder(list[j].State)
		if pi != pj {
			return pi < pj
		}
		if !list[i].LastActiveAt.Equal(list[j].LastActiveAt) {
			return list[i].LastActiveAt.After(list[j].LastActiveAt)
		}
		return list[i].ID < list[j].ID
	})

	out := make([]adminSandboxDTO, 0, len(list))
	for _, sb := range list {
		out = append(out, adminSandboxDTO{
			ID:            sb.ID,
			UserID:        sb.UserID,
			Username:      resolveAdminUsername(userMap, sb.UserID),
			State:         sb.State,
			DiskUsedBytes: telemetry.MeasureSandboxDiskBytes(s.cfg.DataDir, sb.ID),
			DiskQuotaMB:   sb.DiskQuotaMB,
			LastActiveAt:  sb.LastActiveAt,
			CreatedAt:     sb.CreatedAt,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{"sandboxes": out})
}

func (s *ConsoleServer) handleAdminStopSandbox(w http.ResponseWriter, r *http.Request) {
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	if sandboxID == "" {
		writeError(w, http.StatusBadRequest, "沙箱 ID 不能为空")
		return
	}

	target, err := s.repo.GetSandbox(r.Context(), sandboxID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "目标沙箱不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "读取目标沙箱信息失败")
		return
	}

	// 管理员强制停机仅销毁运行容器并释放内存，保留用户工作区磁盘数据（wipeWorkspace=false）。
	if err := s.sbx.Reset(r.Context(), target.UserID, target.ID, false); err != nil {
		if errors.Is(err, sandbox.ErrSandboxNotFound) {
			writeError(w, http.StatusNotFound, "目标沙箱不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "停止沙箱失败: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *ConsoleServer) handleAdminDeleteSandbox(w http.ResponseWriter, r *http.Request) {
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	if sandboxID == "" {
		writeError(w, http.StatusBadRequest, "沙箱 ID 不能为空")
		return
	}

	target, err := s.repo.GetSandbox(r.Context(), sandboxID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "目标沙箱不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "读取目标沙箱信息失败")
		return
	}

	if err := s.sbx.Destroy(r.Context(), target.UserID, target.ID); err != nil {
		if errors.Is(err, sandbox.ErrSandboxNotFound) {
			writeError(w, http.StatusNotFound, "目标沙箱不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "清理沙箱失败: "+err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
