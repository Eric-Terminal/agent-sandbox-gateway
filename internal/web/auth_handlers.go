package web

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{3,32}$`)

type authCredentialsRequest struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	InviteCode string `json:"invite_code"`
}

func (s *ConsoleServer) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	count, err := s.repo.CountUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询系统初始化状态失败")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{
		"needs_setup": count == 0,
	})
}

func (s *ConsoleServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req authCredentialsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	username := strings.TrimSpace(req.Username)
	if !usernamePattern.MatchString(username) {
		writeError(w, http.StatusBadRequest, "用户名需为 3~32 位字母、数字、下划线或连字符")
		return
	}
	if len(req.Password) < 8 {
		writeError(w, http.StatusBadRequest, "密码长度至少需要 8 位")
		return
	}
	if len(req.Password) > 72 {
		writeError(w, http.StatusBadRequest, "密码长度不能超过 72 字节")
		return
	}

	count, err := s.repo.CountUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询用户状态失败")
		return
	}

	inviteCode := strings.ToUpper(strings.TrimSpace(req.InviteCode))
	if count > 0 && inviteCode == "" {
		writeError(w, http.StatusForbidden, "需要输入有效的注册激活码")
		return
	}

	defaultQuota := s.cfg.Sandbox.DefaultMaxConcurrent
	if defaultQuota <= 0 {
		defaultQuota = 3
	}

	passwordHash, err := crypto.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "处理登录凭据失败")
		return
	}

	var user *model.User
	needInvite := count > 0
	if !needInvite {
		user, err = s.repo.BootstrapFirstAdmin(r.Context(), username, passwordHash, defaultQuota)
		if err != nil {
			// 若并发初始化时已有首个管理员落库，则无缝退回激活码校验分支。
			if errors.Is(err, store.ErrBootstrapClosed) {
				needInvite = true
			} else if errors.Is(err, store.ErrAlreadyExists) {
				writeError(w, http.StatusConflict, "用户名已被占用")
				return
			} else {
				writeError(w, http.StatusInternalServerError, "初始化管理员账号失败")
				return
			}
		}
	}

	if needInvite {
		if inviteCode == "" {
			writeError(w, http.StatusForbidden, "需要输入有效的注册激活码")
			return
		}
		user, err = s.repo.RegisterUserWithInviteCode(r.Context(), username, passwordHash, inviteCode, time.Now().UTC())
		if err != nil {
			switch {
			case errors.Is(err, store.ErrInvalidInviteCode):
				writeError(w, http.StatusForbidden, "激活码无效、已过期或已达使用次数上限")
			case errors.Is(err, store.ErrAlreadyExists):
				writeError(w, http.StatusConflict, "用户名已被占用")
			default:
				writeError(w, http.StatusInternalServerError, "创建账号失败")
			}
			return
		}
	}

	if err := s.createSessionAndSetCookie(w, r, user.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "账号已创建，但建立登录会话失败，请重新登录")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"user":            user,
		"public_base_url": s.resolvePublicBaseURL(r),
	})
}

func (s *ConsoleServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req authCredentialsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	username := strings.TrimSpace(req.Username)
	if username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "请输入用户名和密码")
		return
	}

	user, err := s.repo.GetUserByUsername(r.Context(), username)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "用户名或密码错误")
			return
		}
		writeError(w, http.StatusInternalServerError, "查询账号信息失败")
		return
	}

	if !crypto.CheckPassword(req.Password, user.PasswordHash) {
		writeError(w, http.StatusUnauthorized, "用户名或密码错误")
		return
	}
	if user.Status == model.StatusDisabled {
		writeError(w, http.StatusForbidden, "该账号已被管理员禁用")
		return
	}

	if err := s.createSessionAndSetCookie(w, r, user.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "建立登录会话失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user":            user,
		"public_base_url": s.resolvePublicBaseURL(r),
	})
}

func (s *ConsoleServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookieName); err == nil && strings.TrimSpace(cookie.Value) != "" {
		_ = s.repo.DeleteWebSession(r.Context(), crypto.HashToken(cookie.Value))
	}
	s.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *ConsoleServer) handleMe(w http.ResponseWriter, r *http.Request) {
	user := currentUser(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"user":            user,
		"public_base_url": s.resolvePublicBaseURL(r),
	})
}

func (s *ConsoleServer) createSessionAndSetCookie(w http.ResponseWriter, r *http.Request, userID int64) error {
	plain, hash, err := crypto.GenerateSessionToken()
	if err != nil {
		return err
	}
	expiresAt := time.Now().Add(sessionTTL)
	if err := s.repo.CreateWebSession(r.Context(), hash, userID, expiresAt); err != nil {
		return err
	}

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    plain,
		Path:     "/",
		Expires:  expiresAt,
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

func (s *ConsoleServer) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
	})
}
