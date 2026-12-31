package web

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/authn"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
)

const (
	maxPasskeysPerUser   = 10
	maxPasskeyNameRunes  = 64
	defaultRecoveryCount = 8
	totpIssuerName       = "Sandbox Gateway"
)

type currentPasswordPayload struct {
	CurrentPassword string `json:"current_password"`
}

type totpVerifyPayload struct {
	Code      string `json:"code"`
	Enable2FA bool   `json:"enable_2fa"`
}

type passkeyRegisterFinishPayload struct {
	CeremonyID string                            `json:"ceremony_id"`
	Name       string                            `json:"name"`
	Enable2FA  bool                              `json:"enable_2fa"`
	Credential authn.RegistrationResponsePayload `json:"credential"`
}

type passkeyRenamePayload struct {
	Name string `json:"name"`
}

type toggle2FAPayload struct {
	Enabled         bool   `json:"enabled"`
	CurrentPassword string `json:"current_password"`
}

type securityStatusResponse struct {
	TwoFactorEnabled       bool                `json:"two_factor_enabled"`
	TOTPBound              bool                `json:"totp_bound"`
	TOTPUpdatedAt          *time.Time          `json:"totp_updated_at,omitempty"`
	Passkeys               []model.UserPasskey `json:"passkeys"`
	RecoveryCodesRemaining int                 `json:"recovery_codes_remaining"`
}

func (s *ConsoleServer) verifyCurrentUserPassword(ctx context.Context, userID int64, plainPassword string) (*model.User, int, string) {
	if plainPassword == "" {
		return nil, http.StatusBadRequest, "请输入当前登录密码"
	}
	freshUser, err := s.repo.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, http.StatusUnauthorized, "登录状态已失效，请重新登录"
		}
		return nil, http.StatusInternalServerError, "查询账号信息失败"
	}
	if !crypto.CheckPassword(plainPassword, freshUser.PasswordHash) {
		return nil, http.StatusBadRequest, "当前密码不正确"
	}
	return freshUser, 0, ""
}

// enable2FAAndEnsureRecoveryCodes 开启用户 2FA 并在尚无可用应急恢复码时生成全新一组恢复码。
func (s *ConsoleServer) enable2FAAndEnsureRecoveryCodes(ctx context.Context, userID int64) ([]string, error) {
	if err := s.repo.SetUserTwoFactorEnabled(ctx, userID, true); err != nil {
		return nil, err
	}
	rem, err := s.repo.CountUnusedRecoveryCodes(ctx, userID)
	if err != nil {
		return nil, err
	}
	if rem > 0 {
		return nil, nil
	}
	plainCodes, hashes, err := authn.GenerateRecoveryCodes(defaultRecoveryCount)
	if err != nil {
		return nil, err
	}
	if err := s.repo.ReplaceUserRecoveryCodes(ctx, userID, hashes); err != nil {
		return nil, err
	}
	return plainCodes, nil
}

func (s *ConsoleServer) handleGetSecurity(w http.ResponseWriter, r *http.Request) {
	sessionUser := currentUser(r.Context())
	ctx := r.Context()

	freshUser, err := s.repo.GetUserByID(ctx, sessionUser.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "登录状态已失效，请重新登录")
			return
		}
		writeError(w, http.StatusInternalServerError, "查询账号信息失败")
		return
	}

	totpRec, err := s.repo.GetUserTOTP(ctx, freshUser.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "查询 TOTP 绑定状态失败")
		return
	}
	totpBound := err == nil && totpRec != nil && totpRec.Verified

	passkeys, err := s.repo.ListUserPasskeys(ctx, freshUser.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询 Passkey 列表失败")
		return
	}
	if passkeys == nil {
		passkeys = []model.UserPasskey{}
	}

	rem, err := s.repo.CountUnusedRecoveryCodes(ctx, freshUser.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询应急恢复码数量失败")
		return
	}

	resp := securityStatusResponse{
		TwoFactorEnabled:       freshUser.TwoFactorEnabled,
		TOTPBound:              totpBound,
		Passkeys:               passkeys,
		RecoveryCodesRemaining: rem,
	}
	if totpBound {
		t := totpRec.UpdatedAt
		resp.TOTPUpdatedAt = &t
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *ConsoleServer) handleTOTPSetup(w http.ResponseWriter, r *http.Request) {
	sessionUser := currentUser(r.Context())
	var req currentPasswordPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx := r.Context()
	freshUser, status, errMsg := s.verifyCurrentUserPassword(ctx, sessionUser.ID, req.CurrentPassword)
	if status != 0 {
		writeError(w, status, errMsg)
		return
	}

	existing, err := s.repo.GetUserTOTP(ctx, freshUser.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "查询 TOTP 状态失败")
		return
	}
	if err == nil && existing != nil && existing.Verified {
		writeError(w, http.StatusConflict, "当前已绑定 TOTP 验证器，如需更换请先解绑")
		return
	}

	secret, err := authn.GenerateTOTPSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成 TOTP 密钥失败")
		return
	}
	uri := authn.BuildOTPAuthURI(totpIssuerName, freshUser.Username, secret)
	qrSVG, err := authn.RenderQRSVGDataURI(uri)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成 TOTP 二维码失败")
		return
	}

	encSecret, err := s.vault.EncryptString(secret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "加密保存 TOTP 密钥失败")
		return
	}

	if err := s.repo.UpsertUserTOTP(ctx, &model.UserTOTP{
		UserID:          freshUser.ID,
		EncryptedSecret: encSecret,
		Verified:        false,
		LastUsedStep:    0,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "保存 TOTP 绑定草稿失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"secret":          secret,
		"otpauth_uri":     uri,
		"qr_svg_data_uri": qrSVG,
	})
}

func (s *ConsoleServer) handleTOTPVerify(w http.ResponseWriter, r *http.Request) {
	sessionUser := currentUser(r.Context())
	var req totpVerifyPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx := r.Context()
	freshUser, err := s.repo.GetUserByID(ctx, sessionUser.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "登录状态已失效，请重新登录")
			return
		}
		writeError(w, http.StatusInternalServerError, "查询账号信息失败")
		return
	}

	totpRec, err := s.repo.GetUserTOTP(ctx, freshUser.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusBadRequest, "请先生成 TOTP 绑定密钥")
			return
		}
		writeError(w, http.StatusInternalServerError, "读取 TOTP 配置失败")
		return
	}

	secret, err := s.vault.DecryptString(totpRec.EncryptedSecret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "解密 TOTP 密钥失败")
		return
	}

	matchedStep, ok := authn.VerifyTOTP(secret, req.Code, time.Now().UTC(), totpRec.LastUsedStep)
	if !ok {
		writeError(w, http.StatusBadRequest, "6 位动态验证码不正确或已过期")
		return
	}

	if err := s.repo.UpsertUserTOTP(ctx, &model.UserTOTP{
		UserID:          freshUser.ID,
		EncryptedSecret: totpRec.EncryptedSecret,
		Verified:        true,
		LastUsedStep:    matchedStep,
		CreatedAt:       totpRec.CreatedAt,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "激活 TOTP 验证器失败")
		return
	}

	twoFA := freshUser.TwoFactorEnabled
	var newRecovery []string
	if req.Enable2FA && !twoFA {
		codes, err := s.enable2FAAndEnsureRecoveryCodes(ctx, freshUser.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "开启双因素认证失败")
			return
		}
		newRecovery = codes
		twoFA = true
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"two_factor_enabled": twoFA,
		"recovery_codes":     newRecovery,
	})
}

func (s *ConsoleServer) handleTOTPDelete(w http.ResponseWriter, r *http.Request) {
	sessionUser := currentUser(r.Context())
	var req currentPasswordPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx := r.Context()
	freshUser, status, errMsg := s.verifyCurrentUserPassword(ctx, sessionUser.ID, req.CurrentPassword)
	if status != 0 {
		writeError(w, status, errMsg)
		return
	}

	// 防锁死保护：开启 2FA 时禁止删除最后一个可用双因素凭证。
	if freshUser.TwoFactorEnabled {
		passkeys, err := s.repo.ListUserPasskeys(ctx, freshUser.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "查询 Passkey 状态失败")
			return
		}
		if len(passkeys) == 0 {
			writeError(w, http.StatusBadRequest, "TOTP 是当前唯一的双因素验证方式，请先关闭双因素认证 (2FA) 或添加 Passkey 后再解绑")
			return
		}
	}

	if err := s.repo.DeleteUserTOTP(ctx, freshUser.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "当前未绑定 TOTP 验证器")
			return
		}
		writeError(w, http.StatusInternalServerError, "解绑 TOTP 验证器失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *ConsoleServer) handlePasskeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	sessionUser := currentUser(r.Context())
	var req currentPasswordPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx := r.Context()
	freshUser, status, errMsg := s.verifyCurrentUserPassword(ctx, sessionUser.ID, req.CurrentPassword)
	if status != 0 {
		writeError(w, status, errMsg)
		return
	}

	pks, err := s.repo.ListUserPasskeys(ctx, freshUser.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询已绑定 Passkey 失败")
		return
	}
	if len(pks) >= maxPasskeysPerUser {
		writeError(w, http.StatusBadRequest, "单个账号最多绑定 10 个 Passkey")
		return
	}

	rpID, expectedOrigin, err := authn.ResolveRPFromRequest(r, s.cfg.PublicBaseURL)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ceremonyID, chal, err := s.challenges.IssueWebAuthnCeremony("register", freshUser.ID, "", rpID, expectedOrigin)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成 Passkey 注册挑战失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ceremony_id": ceremonyID,
		"publicKey": map[string]any{
			"rp": map[string]string{
				"id":   rpID,
				"name": totpIssuerName,
			},
			"user": map[string]string{
				"id":          authn.EncodeBase64URL(userHandleForID(freshUser.ID)),
				"name":        freshUser.Username,
				"displayName": freshUser.Username,
			},
			"challenge": authn.EncodeBase64URL(chal),
			"pubKeyCredParams": []map[string]any{
				{"type": "public-key", "alg": authn.COSEAlgES256},
				{"type": "public-key", "alg": authn.COSEAlgEdDSA},
				{"type": "public-key", "alg": authn.COSEAlgRS256},
			},
			"timeout":     60000,
			"attestation": "none",
			"authenticatorSelection": map[string]string{
				"residentKey":      "preferred",
				"userVerification": "preferred",
			},
			"excludeCredentials": buildWebAuthnCredentialDescriptors(pks),
		},
	})
}

func (s *ConsoleServer) handlePasskeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	sessionUser := currentUser(r.Context())
	var req passkeyRegisterFinishPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ceremony, err := s.challenges.ConsumeWebAuthnCeremony(strings.TrimSpace(req.CeremonyID), "register")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if ceremony.UserID != sessionUser.ID {
		writeError(w, http.StatusForbidden, "Passkey 注册会话与当前登录账号不匹配")
		return
	}

	verified, err := authn.VerifyRegistration(req.Credential, ceremony.Challenge, ceremony.RPID, ceremony.ExpectedOrigin)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Passkey 通行密钥"
	}
	if len([]rune(name)) > maxPasskeyNameRunes {
		writeError(w, http.StatusBadRequest, "Passkey 名称不能超过 64 个字符")
		return
	}

	ctx := r.Context()
	pks, err := s.repo.ListUserPasskeys(ctx, sessionUser.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询已绑定 Passkey 失败")
		return
	}
	if len(pks) >= maxPasskeysPerUser {
		writeError(w, http.StatusBadRequest, "单个账号最多绑定 10 个 Passkey")
		return
	}

	created, err := s.repo.CreateUserPasskey(ctx, &model.UserPasskey{
		UserID:       sessionUser.ID,
		Name:         name,
		CredentialID: verified.CredentialID,
		PublicKeyDER: verified.PublicKeyDER,
		Algorithm:    verified.Algorithm,
		SignCount:    verified.SignCount,
		AAGUID:       verified.AAGUID,
		Transports:   verified.Transports,
	})
	if err != nil {
		if errors.Is(err, store.ErrAlreadyExists) {
			writeError(w, http.StatusConflict, "该 Passkey 已绑定")
			return
		}
		writeError(w, http.StatusInternalServerError, "保存 Passkey 凭证失败")
		return
	}

	freshUser, err := s.repo.GetUserByID(ctx, sessionUser.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "查询账号状态失败")
		return
	}

	twoFA := freshUser.TwoFactorEnabled
	var newRecovery []string
	if req.Enable2FA && !twoFA {
		codes, err := s.enable2FAAndEnsureRecoveryCodes(ctx, freshUser.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "Passkey 已绑定，但开启双因素认证失败")
			return
		}
		newRecovery = codes
		twoFA = true
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"passkey":            created,
		"two_factor_enabled": twoFA,
		"recovery_codes":     newRecovery,
	})
}

func (s *ConsoleServer) handlePasskeyRename(w http.ResponseWriter, r *http.Request) {
	sessionUser := currentUser(r.Context())
	passkeyID, err := parsePathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var req passkeyRenamePayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	name := strings.TrimSpace(req.Name)
	if name == "" || len([]rune(name)) > maxPasskeyNameRunes {
		writeError(w, http.StatusBadRequest, "Passkey 名称需为 1~64 个字符")
		return
	}

	if err := s.repo.RenameUserPasskey(r.Context(), sessionUser.ID, passkeyID, name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Passkey 不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "重命名 Passkey 失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *ConsoleServer) handlePasskeyDelete(w http.ResponseWriter, r *http.Request) {
	sessionUser := currentUser(r.Context())
	passkeyID, err := parsePathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	var req currentPasswordPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx := r.Context()
	freshUser, status, errMsg := s.verifyCurrentUserPassword(ctx, sessionUser.ID, req.CurrentPassword)
	if status != 0 {
		writeError(w, status, errMsg)
		return
	}

	// 防锁死保护：开启 2FA 且无已验证 TOTP 时，禁止删除最后一把 Passkey。
	if freshUser.TwoFactorEnabled {
		totpRec, err := s.repo.GetUserTOTP(ctx, freshUser.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "查询 TOTP 状态失败")
			return
		}
		hasVerifiedTOTP := err == nil && totpRec != nil && totpRec.Verified
		if !hasVerifiedTOTP {
			passkeys, err := s.repo.ListUserPasskeys(ctx, freshUser.ID)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "查询 Passkey 状态失败")
				return
			}
			if len(passkeys) == 1 && passkeys[0].ID == passkeyID {
				writeError(w, http.StatusBadRequest, "这是当前唯一的双因素验证凭证，请先关闭双因素认证 (2FA) 或绑定 TOTP 后再删除")
				return
			}
		}
	}

	if err := s.repo.DeleteUserPasskey(ctx, freshUser.ID, passkeyID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "Passkey 不存在")
			return
		}
		writeError(w, http.StatusInternalServerError, "删除 Passkey 失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *ConsoleServer) handleToggle2FA(w http.ResponseWriter, r *http.Request) {
	sessionUser := currentUser(r.Context())
	var req toggle2FAPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx := r.Context()
	freshUser, status, errMsg := s.verifyCurrentUserPassword(ctx, sessionUser.ID, req.CurrentPassword)
	if status != 0 {
		writeError(w, status, errMsg)
		return
	}

	var newRecovery []string
	if req.Enabled {
		totpRec, err := s.repo.GetUserTOTP(ctx, freshUser.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "查询 TOTP 状态失败")
			return
		}
		hasVerifiedTOTP := err == nil && totpRec != nil && totpRec.Verified

		passkeys, err := s.repo.ListUserPasskeys(ctx, freshUser.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "查询 Passkey 状态失败")
			return
		}
		if !hasVerifiedTOTP && len(passkeys) == 0 {
			writeError(w, http.StatusBadRequest, "开启双因素认证前，请先绑定 TOTP 验证器或添加至少一个 Passkey")
			return
		}

		codes, err := s.enable2FAAndEnsureRecoveryCodes(ctx, freshUser.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "开启双因素认证失败")
			return
		}
		newRecovery = codes
	} else {
		if err := s.repo.SetUserTwoFactorEnabled(ctx, freshUser.ID, false); err != nil {
			writeError(w, http.StatusInternalServerError, "关闭双因素认证失败")
			return
		}
		if err := s.repo.ReplaceUserRecoveryCodes(ctx, freshUser.ID, nil); err != nil {
			writeError(w, http.StatusInternalServerError, "清理应急恢复码失败")
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"two_factor_enabled": req.Enabled,
		"recovery_codes":     newRecovery,
	})
}

func (s *ConsoleServer) handleRegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	sessionUser := currentUser(r.Context())
	var req currentPasswordPayload
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx := r.Context()
	freshUser, status, errMsg := s.verifyCurrentUserPassword(ctx, sessionUser.ID, req.CurrentPassword)
	if status != 0 {
		writeError(w, status, errMsg)
		return
	}
	if !freshUser.TwoFactorEnabled {
		writeError(w, http.StatusBadRequest, "请先开启双因素认证 (2FA)")
		return
	}

	plainCodes, hashes, err := authn.GenerateRecoveryCodes(defaultRecoveryCount)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "生成应急恢复码失败")
		return
	}
	if err := s.repo.ReplaceUserRecoveryCodes(ctx, freshUser.ID, hashes); err != nil {
		writeError(w, http.StatusInternalServerError, "保存应急恢复码失败")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"recovery_codes": plainCodes,
	})
}
