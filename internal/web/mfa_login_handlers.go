package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/authn"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

type login2FAPayload struct {
	TwoFactorToken string `json:"two_factor_token"`
	Method         string `json:"method"`
	Code           string `json:"code"`
}

type passkeyLoginBeginPayload struct {
	Username       string `json:"username"`
	TwoFactorToken string `json:"two_factor_token"`
}

type passkeyLoginFinishPayload struct {
	CeremonyID     string                         `json:"ceremony_id"`
	TwoFactorToken string                         `json:"two_factor_token"`
	Credential     authn.AssertionResponsePayload `json:"credential"`
}

// userHandleForID 生成稳定的 WebAuthn user.id 句柄，用于发现式 Passkey 登录时交叉校验归属账号。
func userHandleForID(uid int64) []byte {
	return []byte(fmt.Sprintf("asg-user-%d", uid))
}

func buildWebAuthnCredentialDescriptors(pks []model.UserPasskey) []map[string]any {
	out := make([]map[string]any, 0, len(pks))
	for _, pk := range pks {
		item := map[string]any{
			"type": "public-key",
			"id":   pk.CredentialID,
		}
		if len(pk.Transports) > 0 {
			item["transports"] = pk.Transports
		}
		out = append(out, item)
	}
	return out
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return errors.New("请求体超过允许的最大尺寸")
		}
		return errors.New("请求 JSON 格式无效")
	}
	return nil
}

func (s *ConsoleServer) handleLogin2FA(w http.ResponseWriter, r *http.Request) {
	var req login2FAPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	token := strings.TrimSpace(req.TwoFactorToken)
	userID, err := s.challenges.PeekPending2FA(token)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "两步验证会话已过期，请重新登录")
		return
	}

	ctx := r.Context()
	user, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "两步验证会话已过期，请重新登录")
			return
		}
		writeError(w, http.StatusInternalServerError, "查询账号信息失败")
		return
	}
	if user.Status == model.StatusDisabled {
		writeError(w, http.StatusForbidden, "该账号已被管理员禁用")
		return
	}

	switch strings.ToLower(strings.TrimSpace(req.Method)) {
	case "totp":
		totpRec, err := s.repo.GetUserTOTP(ctx, user.ID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeError(w, http.StatusBadRequest, "当前账号未启用 TOTP 验证器")
				return
			}
			writeError(w, http.StatusInternalServerError, "读取 TOTP 配置失败")
			return
		}
		if !totpRec.Verified {
			writeError(w, http.StatusBadRequest, "当前账号未启用 TOTP 验证器")
			return
		}

		secret, err := s.vault.DecryptString(totpRec.EncryptedSecret)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "解密 TOTP 密钥失败")
			return
		}

		matchedStep, ok := authn.VerifyTOTP(secret, req.Code, time.Now().UTC(), totpRec.LastUsedStep)
		if ok {
			advanced, err := s.repo.AdvanceUserTOTPStep(ctx, user.ID, matchedStep)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "校验 TOTP 重放保护状态失败")
				return
			}
			ok = advanced
		}
		if !ok {
			fErr := s.challenges.Record2FAFailure(token)
			if errors.Is(fErr, authn.ErrTooManyVerifyAttempts) {
				writeError(w, http.StatusTooManyRequests, fErr.Error())
				return
			}
			if errors.Is(fErr, authn.ErrTicketExpiredOrInvalid) {
				writeError(w, http.StatusUnauthorized, "两步验证会话已过期，请重新登录")
				return
			}
			writeError(w, http.StatusBadRequest, "动态验证码不正确或已被使用")
			return
		}

	case "recovery_code":
		consumed, err := s.repo.ConsumeUserRecoveryCode(ctx, user.ID, authn.HashRecoveryCode(req.Code), time.Now().UTC())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "核销应急恢复码失败")
			return
		}
		if !consumed {
			fErr := s.challenges.Record2FAFailure(token)
			if errors.Is(fErr, authn.ErrTooManyVerifyAttempts) {
				writeError(w, http.StatusTooManyRequests, fErr.Error())
				return
			}
			if errors.Is(fErr, authn.ErrTicketExpiredOrInvalid) {
				writeError(w, http.StatusUnauthorized, "两步验证会话已过期，请重新登录")
				return
			}
			writeError(w, http.StatusBadRequest, "应急恢复码无效或已使用")
			return
		}

	default:
		writeError(w, http.StatusBadRequest, "不支持的两步验证方式")
		return
	}

	if _, err := s.challenges.ConsumePending2FA(token); err != nil {
		writeError(w, http.StatusUnauthorized, "两步验证会话已过期，请重新登录")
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

func (s *ConsoleServer) handlePasskeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	var req passkeyLoginBeginPayload
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	rpID, expectedOrigin, err := authn.ResolveRPFromRequest(r, s.cfg.PublicBaseURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx := r.Context()
	twoFactorToken := strings.TrimSpace(req.TwoFactorToken)

	var (
		ceremonyID       string
		chal             []byte
		allowCreds       []map[string]any
		userVerification string
	)

	if twoFactorToken != "" {
		userID, err := s.challenges.PeekPending2FA(twoFactorToken)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "两步验证会话已过期，请重新登录")
			return
		}
		pks, err := s.repo.ListUserPasskeys(ctx, userID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "查询账号通行密钥失败")
			return
		}
		if len(pks) == 0 {
			writeError(w, http.StatusBadRequest, "当前账号未绑定任何 Passkey")
			return
		}
		allowCreds = buildWebAuthnCredentialDescriptors(pks)
		userVerification = "preferred"
		ceremonyID, chal, err = s.challenges.IssueWebAuthnCeremony("login_2fa", userID, twoFactorToken, rpID, expectedOrigin)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "生成 Passkey 验证挑战失败")
			return
		}
	} else {
		var targetUserID int64
		allowCreds = []map[string]any{}
		if uname := strings.TrimSpace(req.Username); uname != "" {
			if u, err := s.repo.GetUserByUsername(ctx, uname); err == nil && u.Status != model.StatusDisabled {
				targetUserID = u.ID
				if pks, pErr := s.repo.ListUserPasskeys(ctx, u.ID); pErr == nil && len(pks) > 0 {
					allowCreds = buildWebAuthnCredentialDescriptors(pks)
				}
			}
		}
		userVerification = "required"
		ceremonyID, chal, err = s.challenges.IssueWebAuthnCeremony("login_passwordless", targetUserID, "", rpID, expectedOrigin)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "生成 Passkey 登录挑战失败")
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ceremony_id": ceremonyID,
		"publicKey": map[string]any{
			"challenge":        authn.EncodeBase64URL(chal),
			"rpId":             rpID,
			"timeout":          60000,
			"userVerification": userVerification,
			"allowCredentials": allowCreds,
		},
	})
}

func (s *ConsoleServer) handlePasskeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	var req passkeyLoginFinishPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	twoFactorToken := strings.TrimSpace(req.TwoFactorToken)
	is2FA := twoFactorToken != ""
	expectedKind := "login_passwordless"
	requireUV := true
	if is2FA {
		expectedKind = "login_2fa"
		requireUV = false
	}

	ceremony, err := s.challenges.ConsumeWebAuthnCeremony(strings.TrimSpace(req.CeremonyID), expectedKind)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	rawCredID := strings.TrimSpace(req.Credential.ID)
	if rawCredID == "" {
		rawCredID = strings.TrimSpace(req.Credential.RawID)
	}
	credBytes, err := authn.DecodeBase64URL(rawCredID)
	if err != nil || len(credBytes) == 0 {
		writeError(w, http.StatusUnauthorized, "未找到匹配的 Passkey 通行密钥")
		return
	}
	credID := authn.EncodeBase64URL(credBytes)

	ctx := r.Context()
	pk, err := s.repo.GetUserPasskeyByCredentialID(ctx, credID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "未找到匹配的 Passkey 通行密钥")
			return
		}
		writeError(w, http.StatusInternalServerError, "查询 Passkey 凭证失败")
		return
	}

	if is2FA {
		pendingUID, err := s.challenges.PeekPending2FA(twoFactorToken)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "两步验证会话已过期，请重新登录")
			return
		}
		if ceremony.Pending2FAID != twoFactorToken || pendingUID != pk.UserID || ceremony.UserID != pk.UserID {
			writeError(w, http.StatusUnauthorized, "Passkey 与当前待验证账号不匹配")
			return
		}
	} else {
		if ceremony.UserID > 0 && pk.UserID != ceremony.UserID {
			writeError(w, http.StatusUnauthorized, "Passkey 与所输入的用户名不匹配")
			return
		}
		if rawUH := strings.TrimSpace(req.Credential.Response.UserHandle); rawUH != "" {
			uh, uhErr := authn.DecodeBase64URL(rawUH)
			if uhErr != nil || (len(uh) > 0 && !bytes.Equal(uh, userHandleForID(pk.UserID))) {
				writeError(w, http.StatusUnauthorized, "Passkey 用户句柄不匹配")
				return
			}
		}
	}

	user, err := s.repo.GetUserByID(ctx, pk.UserID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "未找到匹配的 Passkey 通行密钥")
			return
		}
		writeError(w, http.StatusInternalServerError, "查询账号信息失败")
		return
	}
	if user.Status == model.StatusDisabled {
		writeError(w, http.StatusForbidden, "该账号已被管理员禁用")
		return
	}

	newCount, err := authn.VerifyAssertion(
		req.Credential,
		ceremony.Challenge,
		ceremony.RPID,
		ceremony.ExpectedOrigin,
		pk.PublicKeyDER,
		pk.Algorithm,
		pk.SignCount,
		requireUV,
	)
	if err != nil {
		if is2FA {
			if fErr := s.challenges.Record2FAFailure(twoFactorToken); errors.Is(fErr, authn.ErrTooManyVerifyAttempts) {
				writeError(w, http.StatusTooManyRequests, fErr.Error())
				return
			}
		}
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	if is2FA {
		if _, err := s.challenges.ConsumePending2FA(twoFactorToken); err != nil {
			writeError(w, http.StatusUnauthorized, "两步验证会话已过期，请重新登录")
			return
		}
	}

	_ = s.repo.UpdateUserPasskeyUsage(ctx, pk.ID, newCount, time.Now().UTC())

	if err := s.createSessionAndSetCookie(w, r, user.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "建立登录会话失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"user":            user,
		"public_base_url": s.resolvePublicBaseURL(r),
	})
}
