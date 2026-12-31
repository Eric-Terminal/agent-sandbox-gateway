package web

import (
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

const (
	maxInviteUses         = 1000
	maxInviteQuota        = 32
	maxInviteNoteRunes    = 128
	maxInviteExpiresHours = 24 * 365 * 10
)

type adminCreateInvitePayload struct {
	Note                   string `json:"note"`
	MaxUses                *int   `json:"max_uses"`
	MaxConcurrentSandboxes int    `json:"max_concurrent_sandboxes"`
	ExpiresInHours         int    `json:"expires_in_hours"`
}

type adminUpdateUserPayload struct {
	Status                 *model.UserStatus `json:"status"`
	MaxConcurrentSandboxes *int              `json:"max_concurrent_sandboxes"`
}

type adminResetPasswordPayload struct {
	NewPassword string `json:"new_password"`
}

func (s *ConsoleServer) handleAdminListInvites(w http.ResponseWriter, r *http.Request) {
	invites, err := s.repo.ListInviteCodes(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "获取激活码列表失败")
		return
	}
	if invites == nil {
		invites = []model.InviteCode{}
	}

	sort.SliceStable(invites, func(i, j int) bool {
		if !invites[i].CreatedAt.Equal(invites[j].CreatedAt) {
			return invites[i].CreatedAt.After(invites[j].CreatedAt)
		}
		return invites[i].ID > invites[j].ID
	})

	writeJSON(w, http.StatusOK, map[string]any{"invites": invites})
}

func (s *ConsoleServer) handleAdminCreateInvite(w http.ResponseWriter, r *http.Request) {
	adminUser := currentUser(r.Context())
	var req adminCreateInvitePayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	note := strings.TrimSpace(req.Note)
	if len([]rune(note)) > maxInviteNoteRunes {
		writeError(w, http.StatusBadRequest, "备注长度不能超过 128 个字符")
		return
	}

	maxUses := 1
	if req.MaxUses != nil {
		if *req.MaxUses < 1 || *req.MaxUses > maxInviteUses {
			writeError(w, http.StatusBadRequest, "可用次数需介于 1 到 1000 之间")
			return
		}
		maxUses = *req.MaxUses
	}

	quota := req.MaxConcurrentSandboxes
	if quota <= 0 {
		quota = s.cfg.Sandbox.DefaultMaxConcurrent
		if quota <= 0 {
			quota = 3
		}
	}
	if quota < 1 || quota > maxInviteQuota {
		writeError(w, http.StatusBadRequest, "预设并发沙箱配额需介于 1 到 32 之间")
		return
	}

	if req.ExpiresInHours > maxInviteExpiresHours {
		writeError(w, http.StatusBadRequest, "有效期超出允许范围")
		return
	}
	var expiresAt *time.Time
	if req.ExpiresInHours > 0 {
		t := time.Now().UTC().Add(time.Duration(req.ExpiresInHours) * time.Hour)
		expiresAt = &t
	}

	code, err := crypto.GenerateInviteCode()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成注册激活码失败")
		return
	}

	created, err := s.repo.CreateInviteCode(r.Context(), &model.InviteCode{
		Code:                   code,
		Note:                   note,
		MaxUses:                maxUses,
		MaxConcurrentSandboxes: quota,
		CreatedBy:              adminUser.ID,
		ExpiresAt:              expiresAt,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "保存注册激活码失败")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{"invite": created})
}

func (s *ConsoleServer) handleAdminDeleteInvite(w http.ResponseWriter, r *http.Request) {
	inviteID, err := parsePathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := s.repo.DeleteInviteCode(r.Context(), inviteID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "激活码不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "删除激活码失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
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

	// 按正常态置前、禁用态置后，组内按最新注册时间倒序排列。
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
	case model.StatusActive:
		return 0
	case model.StatusDisabled:
		return 1
	default:
		return 2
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
		case model.StatusActive, model.StatusDisabled:
			newStatus = *req.Status
		default:
			writeError(w, http.StatusBadRequest, "无效的账号状态，仅支持 active 或 disabled")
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

func (s *ConsoleServer) handleAdminResetUserPassword(w http.ResponseWriter, r *http.Request) {
	adminUser := currentUser(r.Context())
	targetID, err := parsePathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// 强制当前管理员修改自身密码时走验证旧密码通道，防止未锁屏会话被直接接管账号。
	if targetID == adminUser.ID {
		writeError(w, http.StatusBadRequest, "修改当前管理员自身密码请使用右上角「修改密码」并验证当前密码")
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

	var req adminResetPasswordPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validatePasswordLength(req.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	newHash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "处理新密码失败")
		return
	}
	if err := s.repo.UpdateUserPassword(r.Context(), target.ID, newHash); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "目标用户不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "重置用户密码失败")
		return
	}

	// 重置密码后立即撤销对方所有现有 Web 会话，强制使用新密码重新登录。
	_ = s.repo.DeleteUserWebSessions(r.Context(), target.ID)

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *ConsoleServer) handleAdminResetUser2FA(w http.ResponseWriter, r *http.Request) {
	adminUser := currentUser(r.Context())
	targetID, err := parsePathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if targetID == adminUser.ID {
		writeError(w, http.StatusBadRequest, "管理当前管理员自身的双因素认证请使用右上角「账号安全」")
		return
	}

	if err := s.repo.ResetUserMFA(r.Context(), targetID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "目标用户不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "重置用户双因素认证失败")
		return
	}

	// 应急清除 MFA 后同步撤销对方全部旧会话，确保对方以最新安全状态重新登录。
	_ = s.repo.DeleteUserWebSessions(r.Context(), targetID)

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
