package web

import (
	"errors"
	"net/http"
	"sort"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

type adminUpdateUserPayload struct {
	Status                 *model.UserStatus `json:"status"`
	MaxConcurrentSandboxes *int              `json:"max_concurrent_sandboxes"`
}

func (s *ConsoleServer) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.repo.ListUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "获取用户列表失败")
		return
	}
	if users == nil {
		users = []model.User{}
	}

	// 将待审批账号置顶排序，其次按激活态和禁用态分组，组内按最新注册时间倒序排列。
	sort.SliceStable(users, func(i, j int) bool {
		pi := statusSortOrder(users[i].Status)
		pj := statusSortOrder(users[j].Status)
		if pi != pj {
			return pi < pj
		}
		if !users[i].CreatedAt.Equal(users[j].CreatedAt) {
			return users[i].CreatedAt.After(users[j].CreatedAt)
		}
		return users[i].ID < users[j].ID
	})

	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func statusSortOrder(st model.UserStatus) int {
	switch st {
	case model.StatusPending:
		return 0
	case model.StatusActive:
		return 1
	case model.StatusDisabled:
		return 2
	default:
		return 3
	}
}

func (s *ConsoleServer) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request) {
	adminUser := currentUser(r.Context())
	targetID, err := parsePathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	target, err := s.repo.GetUserByID(r.Context(), targetID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "目标用户不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "读取目标用户信息失败")
		return
	}

	var req adminUpdateUserPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Status == nil && req.MaxConcurrentSandboxes == nil {
		writeError(w, http.StatusBadRequest, "请提供要修改的状态或并发沙箱配额")
		return
	}

	newStatus := target.Status
	if req.Status != nil {
		switch *req.Status {
		case model.StatusPending, model.StatusActive, model.StatusDisabled:
			newStatus = *req.Status
		default:
			writeError(w, http.StatusBadRequest, "无效的账号状态，仅支持 pending、active 或 disabled")
			return
		}
	}

	newQuota := target.MaxConcurrentSandboxes
	if req.MaxConcurrentSandboxes != nil {
		if *req.MaxConcurrentSandboxes < 1 || *req.MaxConcurrentSandboxes > 100 {
			writeError(w, http.StatusBadRequest, "最大并发沙箱配额需介于 1 到 100 之间")
			return
		}
		newQuota = *req.MaxConcurrentSandboxes
	}

	// 防止管理员误将当前登录的管理员账号设为非激活状态导致管理锁死。
	if target.ID == adminUser.ID && newStatus != model.StatusActive {
		writeError(w, http.StatusBadRequest, "不能将当前管理员账号设为非激活状态")
		return
	}

	if err := s.repo.UpdateUserStatusAndQuota(r.Context(), target.ID, newStatus, newQuota); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "目标用户不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "更新用户状态与配额失败")
		return
	}

	// 禁用账号后立即撤销其全部 Web 会话，强制踢下线。
	if newStatus == model.StatusDisabled {
		_ = s.repo.DeleteUserWebSessions(r.Context(), target.ID)
	}

	updated, err := s.repo.GetUserByID(r.Context(), target.ID)
	if err != nil {
		target.Status = newStatus
		target.MaxConcurrentSandboxes = newQuota
		updated = target
	}

	writeJSON(w, http.StatusOK, map[string]any{"user": updated})
}
