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

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func validatePasswordLength(password string) error {
	if len(password) < 8 {
		return errors.New("密码长度至少需要 8 位")
	}
	// bcrypt 仅处理前 72 字节，拒绝超长输入避免截断导致的前缀碰撞假象。
	if len(password) > 72 {
		return errors.New("密码长度不能超过 72 字节")
	}
	return nil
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
	if err := validatePasswordLength(req.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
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

	if user.TwoFactorEnabled {
		methods := make([]string, 0, 3)

		passkeys, err := s.repo.ListUserPasskeys(r.Context(), user.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "查询账号通行密钥失败")
			return
		}
		if len(passkeys) > 0 {
			methods = append(methods, "passkey")
		}

		totpRec, err := s.repo.GetUserTOTP(r.Context(), user.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "查询账号 TOTP 状态失败")
			return
		}
		if err == nil && totpRec != nil && totpRec.Verified {
			methods = append(methods, "totp")
		}

		remCodes, err := s.repo.CountUnusedRecoveryCodes(r.Context(), user.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "查询应急恢复码状态失败")
			return
		}
		if remCodes > 0 {
			methods = append(methods, "recovery_code")
		}

		if len(methods) > 0 {
			token, err := s.challenges.IssuePending2FA(user.ID)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "创建两步验证会话失败")
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"requires_2fa":     true,
				"two_factor_token": token,
				"methods":          methods,
				"username":         user.Username,
			})
			return
		}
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

func (s *ConsoleServer) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	sessionUser := currentUser(r.Context())
	var req changePasswordRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.CurrentPassword == "" {
		writeError(w, http.StatusBadRequest, "请输入当前密码")
		return
	}
	if err := validatePasswordLength(req.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	freshUser, err := s.repo.GetUserByID(r.Context(), sessionUser.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "登录状态已失效，请重新登录")
			return
		}
		writeError(w, http.StatusInternalServerError, "查询账号信息失败")
		return
	}

	if !crypto.CheckPassword(req.CurrentPassword, freshUser.PasswordHash) {
		writeError(w, http.StatusBadRequest, "当前密码不正确")
		return
	}
	if req.NewPassword == req.CurrentPassword {
		writeError(w, http.StatusBadRequest, "新密码不能与当前密码相同")
		return
	}

	newHash, err := crypto.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "处理新密码失败")
		return
	}
	if err := s.repo.UpdateUserPassword(r.Context(), freshUser.ID, newHash); err != nil {
		writeError(w, http.StatusInternalServerError, "保存新密码失败")
		return
	}

	// 改密后立即吊销该账号在所有设备上的旧会话，并为当前浏览器轮换新 Cookie。
	_ = s.repo.DeleteUserWebSessions(r.Context(), freshUser.ID)
	if err := s.createSessionAndSetCookie(w, r, freshUser.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "密码已更新，但刷新当前会话失败，请重新登录")
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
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
