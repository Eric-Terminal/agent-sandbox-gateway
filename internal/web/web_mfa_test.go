package web

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/authn"
)

func newMFATestEnv(t *testing.T) *testEnv {
	t.Helper()
	e := newTestEnv(t)
	// 单测中同一模拟 IP 会连续触发多次登录/2FA 失败锁定与重放验证，放宽 IP 令牌桶避免干扰业务断言。
	e.srv.limiter = newIPRateLimiter(rate.Inf, 1000)
	return e
}

func (e *testEnv) doJSONWithOrigin(t *testing.T, method, target string, body any, cookie *http.Cookie, origin string) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatalf("序列化请求体失败: %v", err)
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	req.Host = "gateway.example.com"
	req.RemoteAddr = "203.0.113.10:54321"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rr := httptest.NewRecorder()
	e.mux.ServeHTTP(rr, req)
	return rr
}

func hasSessionCookie(rr *httptest.ResponseRecorder) bool {
	for _, c := range rr.Result().Cookies() {
		if c.Name == sessionCookieName && c.Value != "" && c.MaxAge >= 0 {
			return true
		}
	}
	return false
}

func TestTOTP2FALoginReplayLockoutAndRecoveryCodeFlow(t *testing.T) {
	e := newMFATestEnv(t)
	_, _, memberCookie := registerAdminAndMemberForPwdTest(t, e)

	// 1. 初始安全状态应未开启 2FA、未绑定 TOTP
	rrSecInit := e.doJSON(t, http.MethodGet, "/api/auth/security", nil, memberCookie, false)
	if rrSecInit.Code != http.StatusOK {
		t.Fatalf("获取初始安全状态失败: status=%d body=%s", rrSecInit.Code, rrSecInit.Body.String())
	}
	var secInit struct {
		TwoFactorEnabled       bool   `json:"two_factor_enabled"`
		TOTPBound              bool   `json:"totp_bound"`
		TOTPUpdatedAt          string `json:"totp_updated_at"`
		RecoveryCodesRemaining int    `json:"recovery_codes_remaining"`
	}
	if err := json.Unmarshal(rrSecInit.Body.Bytes(), &secInit); err != nil {
		t.Fatalf("解析初始安全状态失败: %v", err)
	}
	if secInit.TwoFactorEnabled || secInit.TOTPBound || secInit.TOTPUpdatedAt != "" || secInit.RecoveryCodesRemaining != 0 {
		t.Fatalf("初始安全状态异常: %+v", secInit)
	}

	// 2. TOTP setup 需要验证当前密码
	rrWrongPwd := e.doJSON(t, http.MethodPost, "/api/auth/totp/setup", map[string]string{
		"current_password": "WrongPassword!123",
	}, memberCookie, true)
	if rrWrongPwd.Code != http.StatusBadRequest {
		t.Fatalf("期望错误密码调用 TOTP setup 返回 400，实际: %d", rrWrongPwd.Code)
	}

	rrSetup := e.doJSON(t, http.MethodPost, "/api/auth/totp/setup", map[string]string{
		"current_password": "AliceInit!123",
	}, memberCookie, true)
	if rrSetup.Code != http.StatusOK {
		t.Fatalf("TOTP setup 失败: status=%d body=%s", rrSetup.Code, rrSetup.Body.String())
	}
	var setupResp struct {
		Secret       string `json:"secret"`
		OTPAuthURI   string `json:"otpauth_uri"`
		QRSVGDataURI string `json:"qr_svg_data_uri"`
	}
	if err := json.Unmarshal(rrSetup.Body.Bytes(), &setupResp); err != nil {
		t.Fatalf("解析 TOTP setup 响应失败: %v", err)
	}
	if setupResp.Secret == "" || !strings.HasPrefix(setupResp.OTPAuthURI, "otpauth://totp/") || !strings.HasPrefix(setupResp.QRSVGDataURI, "data:image/svg+xml;base64,") {
		t.Fatalf("TOTP setup 返回字段不完整: %+v", setupResp)
	}

	// 3. 使用当前窗口验证码完成绑定并自动开启 2FA，同时生成 8 个应急恢复码
	baseTime := time.Now().UTC()
	bindCode, _, err := authn.GenerateTOTPCodeAt(setupResp.Secret, baseTime)
	if err != nil {
		t.Fatalf("生成绑定 TOTP 码失败: %v", err)
	}
	rrVerify := e.doJSON(t, http.MethodPost, "/api/auth/totp/verify", map[string]any{
		"code":       bindCode,
		"enable_2fa": true,
	}, memberCookie, true)
	if rrVerify.Code != http.StatusOK {
		t.Fatalf("TOTP verify 失败: status=%d body=%s", rrVerify.Code, rrVerify.Body.String())
	}
	var verifyResp struct {
		OK               bool     `json:"ok"`
		TwoFactorEnabled bool     `json:"two_factor_enabled"`
		RecoveryCodes    []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(rrVerify.Body.Bytes(), &verifyResp); err != nil {
		t.Fatalf("解析 TOTP verify 响应失败: %v", err)
	}
	if !verifyResp.OK || !verifyResp.TwoFactorEnabled || len(verifyResp.RecoveryCodes) != 8 {
		t.Fatalf("期望绑定后开启 2FA 并返回 8 个恢复码，实际: %+v", verifyResp)
	}

	// 已绑定后重复 setup 应返回 409
	rrDupSetup := e.doJSON(t, http.MethodPost, "/api/auth/totp/setup", map[string]string{
		"current_password": "AliceInit!123",
	}, memberCookie, true)
	if rrDupSetup.Code != http.StatusConflict {
		t.Fatalf("期望已绑定后重复 TOTP setup 返回 409，实际: %d", rrDupSetup.Code)
	}

	// 4. 退出登录后再走密码登录：应返回 requires_2fa=true 且绝对不发放 Session Cookie
	rrLogout := e.doJSON(t, http.MethodPost, "/api/auth/logout", nil, memberCookie, true)
	if rrLogout.Code != http.StatusOK {
		t.Fatalf("退出登录失败: %d", rrLogout.Code)
	}

	rrLogin1 := e.doJSON(t, http.MethodPost, "/api/auth/login", map[string]string{
		"username": "alice_pwd",
		"password": "AliceInit!123",
	}, nil, true)
	if rrLogin1.Code != http.StatusOK {
		t.Fatalf("密码第一因素登录失败: status=%d body=%s", rrLogin1.Code, rrLogin1.Body.String())
	}
	if hasSessionCookie(rrLogin1) {
		t.Fatalf("开启 2FA 时密码第一因素响应不得设置 %s Cookie", sessionCookieName)
	}
	var login2FAResp struct {
		Requires2FA    bool     `json:"requires_2fa"`
		TwoFactorToken string   `json:"two_factor_token"`
		Methods        []string `json:"methods"`
		Username       string   `json:"username"`
	}
	if err := json.Unmarshal(rrLogin1.Body.Bytes(), &login2FAResp); err != nil {
		t.Fatalf("解析 2FA 登录拦截响应失败: %v", err)
	}
	if !login2FAResp.Requires2FA || login2FAResp.TwoFactorToken == "" || login2FAResp.Username != "alice_pwd" {
		t.Fatalf("2FA 登录拦截响应异常: %+v", login2FAResp)
	}
	if !slices.Contains(login2FAResp.Methods, "totp") || !slices.Contains(login2FAResp.Methods, "recovery_code") {
		t.Fatalf("期望 methods 包含 totp 与 recovery_code，实际: %v", login2FAResp.Methods)
	}

	// 5. 使用下一时间步（允许 +1 窗口漂移）动态码通过 2FA 拿到登录 Cookie
	nextCode, _, err := authn.GenerateTOTPCodeAt(setupResp.Secret, baseTime.Add(30*time.Second))
	if err != nil {
		t.Fatalf("生成下一窗口 TOTP 码失败: %v", err)
	}
	rr2FAOK := e.doJSON(t, http.MethodPost, "/api/auth/login/2fa", map[string]string{
		"two_factor_token": login2FAResp.TwoFactorToken,
		"method":           "totp",
		"code":             nextCode,
	}, nil, true)
	if rr2FAOK.Code != http.StatusOK {
		t.Fatalf("TOTP 2FA 验证登录失败: status=%d body=%s", rr2FAOK.Code, rr2FAOK.Body.String())
	}
	authedCookie := findSessionCookie(t, rr2FAOK)
	if rrMe := e.doJSON(t, http.MethodGet, "/api/auth/me", nil, authedCookie, false); rrMe.Code != http.StatusOK {
		t.Fatalf("2FA 登录后访问 /api/auth/me 失败: %d", rrMe.Code)
	}

	// 6. 重放同一个已核销的动态码必须被拒绝
	rrLogin2 := e.doJSON(t, http.MethodPost, "/api/auth/login", map[string]string{
		"username": "alice_pwd",
		"password": "AliceInit!123",
	}, nil, true)
	var login2 struct {
		TwoFactorToken string `json:"two_factor_token"`
	}
	_ = json.Unmarshal(rrLogin2.Body.Bytes(), &login2)

	rrReplay := e.doJSON(t, http.MethodPost, "/api/auth/login/2fa", map[string]string{
		"two_factor_token": login2.TwoFactorToken,
		"method":           "totp",
		"code":             nextCode,
	}, nil, true)
	if rrReplay.Code != http.StatusBadRequest {
		t.Fatalf("期望重放同一 TOTP 验证码返回 400，实际: status=%d body=%s", rrReplay.Code, rrReplay.Body.String())
	}

	// 7. 连续 5 次输错验证码触发 429 并销毁票据（前 1 次为上面的重放失败，再错 3 次 400，第 5 次 429）
	for i := 2; i <= 4; i++ {
		rrBad := e.doJSON(t, http.MethodPost, "/api/auth/login/2fa", map[string]string{
			"two_factor_token": login2.TwoFactorToken,
			"method":           "totp",
			"code":             "000000",
		}, nil, true)
		if rrBad.Code != http.StatusBadRequest {
			t.Fatalf("第 %d 次错误期望返回 400，实际: status=%d body=%s", i, rrBad.Code, rrBad.Body.String())
		}
	}
	rrLock := e.doJSON(t, http.MethodPost, "/api/auth/login/2fa", map[string]string{
		"two_factor_token": login2.TwoFactorToken,
		"method":           "totp",
		"code":             "000000",
	}, nil, true)
	if rrLock.Code != http.StatusTooManyRequests {
		t.Fatalf("第 5 次错误期望触发 429 锁定，实际: status=%d body=%s", rrLock.Code, rrLock.Body.String())
	}
	// 被销毁的票据即使改用正确恢复码也必须返回 401
	rrDeadTicket := e.doJSON(t, http.MethodPost, "/api/auth/login/2fa", map[string]string{
		"two_factor_token": login2.TwoFactorToken,
		"method":           "recovery_code",
		"code":             verifyResp.RecoveryCodes[0],
	}, nil, true)
	if rrDeadTicket.Code != http.StatusUnauthorized {
		t.Fatalf("期望已销毁票据返回 401，实际: status=%d body=%s", rrDeadTicket.Code, rrDeadTicket.Body.String())
	}

	// 8. 使用应急恢复码登录成功一次，且同一恢复码二次使用必须被拒绝
	rrLogin3 := e.doJSON(t, http.MethodPost, "/api/auth/login", map[string]string{
		"username": "alice_pwd",
		"password": "AliceInit!123",
	}, nil, true)
	var login3 struct {
		TwoFactorToken string `json:"two_factor_token"`
	}
	_ = json.Unmarshal(rrLogin3.Body.Bytes(), &login3)

	rawRecCode := strings.ToLower(strings.ReplaceAll(verifyResp.RecoveryCodes[0], "-", ""))
	rrRecOK := e.doJSON(t, http.MethodPost, "/api/auth/login/2fa", map[string]string{
		"two_factor_token": login3.TwoFactorToken,
		"method":           "recovery_code",
		"code":             rawRecCode,
	}, nil, true)
	if rrRecOK.Code != http.StatusOK {
		t.Fatalf("使用有效应急恢复码登录失败: status=%d body=%s", rrRecOK.Code, rrRecOK.Body.String())
	}
	_ = findSessionCookie(t, rrRecOK)

	rrLogin4 := e.doJSON(t, http.MethodPost, "/api/auth/login", map[string]string{
		"username": "alice_pwd",
		"password": "AliceInit!123",
	}, nil, true)
	var login4 struct {
		TwoFactorToken string `json:"two_factor_token"`
	}
	_ = json.Unmarshal(rrLogin4.Body.Bytes(), &login4)

	rrRecReuse := e.doJSON(t, http.MethodPost, "/api/auth/login/2fa", map[string]string{
		"two_factor_token": login4.TwoFactorToken,
		"method":           "recovery_code",
		"code":             verifyResp.RecoveryCodes[0],
	}, nil, true)
	if rrRecReuse.Code != http.StatusBadRequest {
		t.Fatalf("期望二次使用同一恢复码返回 400，实际: status=%d body=%s", rrRecReuse.Code, rrRecReuse.Body.String())
	}
}

func TestPasskeyRegisterPasswordlessAnd2FALoginFlow(t *testing.T) {
	e := newMFATestEnv(t)
	_, memberID, memberCookie := registerAdminAndMemberForPwdTest(t, e)

	const origin = "https://gateway.example.com"
	const rpID = "gateway.example.com"

	// 1. 发起 Passkey 注册挑战
	rrBegin := e.doJSONWithOrigin(t, http.MethodPost, "/api/auth/passkeys/register/begin", map[string]string{
		"current_password": "AliceInit!123",
	}, memberCookie, origin)
	if rrBegin.Code != http.StatusOK {
		t.Fatalf("Passkey 注册 begin 失败: status=%d body=%s", rrBegin.Code, rrBegin.Body.String())
	}
	var regBegin struct {
		CeremonyID string `json:"ceremony_id"`
		PublicKey  struct {
			Challenge string `json:"challenge"`
			RP        struct {
				ID string `json:"id"`
			} `json:"rp"`
			User struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(rrBegin.Body.Bytes(), &regBegin); err != nil {
		t.Fatalf("解析注册 begin 响应失败: %v", err)
	}
	if regBegin.CeremonyID == "" || regBegin.PublicKey.RP.ID != rpID {
		t.Fatalf("注册选项异常: %+v", regBegin)
	}

	regChal, err := authn.DecodeBase64URL(regBegin.PublicKey.Challenge)
	if err != nil {
		t.Fatalf("解码注册 challenge 失败: %v", err)
	}

	// 使用真实 P-256 私钥构造 WebAuthn 注册报文
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成 P-256 密钥失败: %v", err)
	}
	credID := []byte("web-mfa-passkey-cred-001")
	regPayload := buildWebTestRegistration(rpID, origin, regChal, credID, ecPriv, 1)

	rrFinish := e.doJSONWithOrigin(t, http.MethodPost, "/api/auth/passkeys/register/finish", map[string]any{
		"ceremony_id": regBegin.CeremonyID,
		"name":        "MacBook Touch ID",
		"enable_2fa":  true,
		"credential":  regPayload,
	}, memberCookie, origin)
	if rrFinish.Code != http.StatusCreated {
		t.Fatalf("Passkey 注册 finish 失败: status=%d body=%s", rrFinish.Code, rrFinish.Body.String())
	}
	var regFinish struct {
		Passkey struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"passkey"`
		TwoFactorEnabled bool     `json:"two_factor_enabled"`
		RecoveryCodes    []string `json:"recovery_codes"`
	}
	if err := json.Unmarshal(rrFinish.Body.Bytes(), &regFinish); err != nil {
		t.Fatalf("解析注册 finish 响应失败: %v", err)
	}
	if regFinish.Passkey.ID <= 0 || !regFinish.TwoFactorEnabled || len(regFinish.RecoveryCodes) != 8 {
		t.Fatalf("Passkey 注册 finish 结果异常: %+v", regFinish)
	}

	// 重命名 Passkey
	rrRename := e.doJSONWithOrigin(t, http.MethodPatch, fmt.Sprintf("/api/auth/passkeys/%d", regFinish.Passkey.ID), map[string]string{
		"name": "办公电脑生物识别",
	}, memberCookie, origin)
	if rrRename.Code != http.StatusOK {
		t.Fatalf("重命名 Passkey 失败: status=%d body=%s", rrRename.Code, rrRename.Body.String())
	}

	// 2. 免密 Passkey 一键直登：UV=0 必须被拒
	rrPLBegin1 := e.doJSONWithOrigin(t, http.MethodPost, "/api/auth/passkey/login/begin", map[string]any{}, nil, origin)
	if rrPLBegin1.Code != http.StatusOK {
		t.Fatalf("免密 Passkey begin 失败: status=%d body=%s", rrPLBegin1.Code, rrPLBegin1.Body.String())
	}
	var plBegin1 struct {
		CeremonyID string `json:"ceremony_id"`
		PublicKey  struct {
			Challenge        string `json:"challenge"`
			UserVerification string `json:"userVerification"`
		} `json:"publicKey"`
	}
	_ = json.Unmarshal(rrPLBegin1.Body.Bytes(), &plBegin1)
	if plBegin1.PublicKey.UserVerification != "required" {
		t.Fatalf("免密模式期望 userVerification=required，实际: %s", plBegin1.PublicKey.UserVerification)
	}
	chalPL1, _ := authn.DecodeBase64URL(plBegin1.PublicKey.Challenge)
	assertNoUV := buildWebTestAssertion(t, rpID, origin, chalPL1, credID, 0x01, 2, ecPriv, userHandleForID(memberID))

	rrPLFail := e.doJSONWithOrigin(t, http.MethodPost, "/api/auth/passkey/login/finish", map[string]any{
		"ceremony_id": plBegin1.CeremonyID,
		"credential":  assertNoUV,
	}, nil, origin)
	if rrPLFail.Code != http.StatusUnauthorized {
		t.Fatalf("期望免密 Passkey 登录 UV=0 返回 401，实际: status=%d body=%s", rrPLFail.Code, rrPLFail.Body.String())
	}

	// 3. 免密 Passkey 一键直登：UV=1 应成功登录并下发 Session Cookie
	rrPLBegin2 := e.doJSONWithOrigin(t, http.MethodPost, "/api/auth/passkey/login/begin", map[string]any{}, nil, origin)
	var plBegin2 struct {
		CeremonyID string `json:"ceremony_id"`
		PublicKey  struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	_ = json.Unmarshal(rrPLBegin2.Body.Bytes(), &plBegin2)
	chalPL2, _ := authn.DecodeBase64URL(plBegin2.PublicKey.Challenge)
	assertWithUV := buildWebTestAssertion(t, rpID, origin, chalPL2, credID, 0x01|0x04, 2, ecPriv, userHandleForID(memberID))

	rrPLOK := e.doJSONWithOrigin(t, http.MethodPost, "/api/auth/passkey/login/finish", map[string]any{
		"ceremony_id": plBegin2.CeremonyID,
		"credential":  assertWithUV,
	}, nil, origin)
	if rrPLOK.Code != http.StatusOK {
		t.Fatalf("期望免密 Passkey UV=1 登录成功返回 200，实际: status=%d body=%s", rrPLOK.Code, rrPLOK.Body.String())
	}
	plCookie := findSessionCookie(t, rrPLOK)
	if rrMe := e.doJSON(t, http.MethodGet, "/api/auth/me", nil, plCookie, false); rrMe.Code != http.StatusOK {
		t.Fatalf("免密 Passkey 登录后的会话无效: %d", rrMe.Code)
	}

	// 4. Passkey 作为密码登录后的 2FA 第二因素（允许仅 UP 的物理安全密钥）
	rrPwdLogin := e.doJSONWithOrigin(t, http.MethodPost, "/api/auth/login", map[string]string{
		"username": "alice_pwd",
		"password": "AliceInit!123",
	}, nil, origin)
	if rrPwdLogin.Code != http.StatusOK || hasSessionCookie(rrPwdLogin) {
		t.Fatalf("密码登录后应拦截进入 2FA 且不下发 Cookie: status=%d", rrPwdLogin.Code)
	}
	var pending struct {
		Requires2FA    bool     `json:"requires_2fa"`
		TwoFactorToken string   `json:"two_factor_token"`
		Methods        []string `json:"methods"`
	}
	_ = json.Unmarshal(rrPwdLogin.Body.Bytes(), &pending)
	if !pending.Requires2FA || !slices.Contains(pending.Methods, "passkey") {
		t.Fatalf("期望 2FA 可用方式包含 passkey，实际: %+v", pending)
	}

	rr2FABegin := e.doJSONWithOrigin(t, http.MethodPost, "/api/auth/passkey/login/begin", map[string]string{
		"two_factor_token": pending.TwoFactorToken,
	}, nil, origin)
	if rr2FABegin.Code != http.StatusOK {
		t.Fatalf("Passkey 2FA begin 失败: status=%d body=%s", rr2FABegin.Code, rr2FABegin.Body.String())
	}
	var pk2FABegin struct {
		CeremonyID string `json:"ceremony_id"`
		PublicKey  struct {
			Challenge        string `json:"challenge"`
			UserVerification string `json:"userVerification"`
			AllowCredentials []any  `json:"allowCredentials"`
		} `json:"publicKey"`
	}
	_ = json.Unmarshal(rr2FABegin.Body.Bytes(), &pk2FABegin)
	if pk2FABegin.PublicKey.UserVerification != "preferred" || len(pk2FABegin.PublicKey.AllowCredentials) != 1 {
		t.Fatalf("Passkey 2FA begin 参数异常: %+v", pk2FABegin)
	}

	chal2FA, _ := authn.DecodeBase64URL(pk2FABegin.PublicKey.Challenge)
	assert2FAUPOnly := buildWebTestAssertion(t, rpID, origin, chal2FA, credID, 0x01, 3, ecPriv, nil)
	rr2FAFinish := e.doJSONWithOrigin(t, http.MethodPost, "/api/auth/passkey/login/finish", map[string]any{
		"ceremony_id":      pk2FABegin.CeremonyID,
		"two_factor_token": pending.TwoFactorToken,
		"credential":       assert2FAUPOnly,
	}, nil, origin)
	if rr2FAFinish.Code != http.StatusOK {
		t.Fatalf("Passkey 2FA finish 失败: status=%d body=%s", rr2FAFinish.Code, rr2FAFinish.Body.String())
	}
	_ = findSessionCookie(t, rr2FAFinish)
}

func TestMFAAntiLockoutAndAdminReset2FA(t *testing.T) {
	e := newMFATestEnv(t)
	adminCookie, memberID, memberCookie := registerAdminAndMemberForPwdTest(t, e)

	// 1. 无任何 MFA 凭证时禁止开启 2FA
	rrEnableNoFactor := e.doJSON(t, http.MethodPost, "/api/auth/2fa", map[string]any{
		"enabled":          true,
		"current_password": "AliceInit!123",
	}, memberCookie, true)
	if rrEnableNoFactor.Code != http.StatusBadRequest {
		t.Fatalf("期望无凭证时开启 2FA 返回 400，实际: status=%d body=%s", rrEnableNoFactor.Code, rrEnableNoFactor.Body.String())
	}

	// 2. 绑定 TOTP 并开启 2FA
	rrSetup := e.doJSON(t, http.MethodPost, "/api/auth/totp/setup", map[string]string{
		"current_password": "AliceInit!123",
	}, memberCookie, true)
	var setupResp struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(rrSetup.Body.Bytes(), &setupResp)
	code, _, _ := authn.GenerateTOTPCodeAt(setupResp.Secret, time.Now().UTC())
	rrVerify := e.doJSON(t, http.MethodPost, "/api/auth/totp/verify", map[string]any{
		"code":       code,
		"enable_2fa": true,
	}, memberCookie, true)
	if rrVerify.Code != http.StatusOK {
		t.Fatalf("绑定 TOTP 失败: status=%d body=%s", rrVerify.Code, rrVerify.Body.String())
	}

	// 3. 唯一 2FA 因子防锁死保护：开启 2FA 且仅有 TOTP 时拒绝直接解绑 TOTP
	rrDelTOTP := e.doJSON(t, http.MethodDelete, "/api/auth/totp", map[string]string{
		"current_password": "AliceInit!123",
	}, memberCookie, true)
	if rrDelTOTP.Code != http.StatusBadRequest {
		t.Fatalf("期望唯一 TOTP 因子被防锁死保护拒绝返回 400，实际: status=%d body=%s", rrDelTOTP.Code, rrDelTOTP.Body.String())
	}

	// 4. 管理员不可通过后台接口重置自身 2FA（返回 400），普通成员无权调用（返回 403），不存在用户返回 404
	if rr := e.doJSON(t, http.MethodPost, "/api/admin/users/1/reset-2fa", nil, adminCookie, true); rr.Code != http.StatusBadRequest {
		t.Fatalf("期望管理员重置自身 2FA 返回 400，实际: status=%d body=%s", rr.Code, rr.Body.String())
	}
	if rr := e.doJSON(t, http.MethodPost, fmt.Sprintf("/api/admin/users/%d/reset-2fa", memberID), nil, memberCookie, true); rr.Code != http.StatusForbidden {
		t.Fatalf("期望普通成员调用重置 2FA 返回 403，实际: %d", rr.Code)
	}
	if rr := e.doJSON(t, http.MethodPost, "/api/admin/users/9999/reset-2fa", nil, adminCookie, true); rr.Code != http.StatusNotFound {
		t.Fatalf("期望重置不存在用户 2FA 返回 404，实际: %d", rr.Code)
	}

	// 5. 管理员成功重置成员 2FA：旧会话立即失效，且成员可仅凭密码直接登录
	rrReset := e.doJSON(t, http.MethodPost, fmt.Sprintf("/api/admin/users/%d/reset-2fa", memberID), nil, adminCookie, true)
	if rrReset.Code != http.StatusOK {
		t.Fatalf("管理员重置成员 2FA 失败: status=%d body=%s", rrReset.Code, rrReset.Body.String())
	}
	if rr := e.doJSON(t, http.MethodGet, "/api/auth/me", nil, memberCookie, false); rr.Code != http.StatusUnauthorized {
		t.Fatalf("期望重置 2FA 后成员旧会话立即失效返回 401，实际: %d", rr.Code)
	}

	rrRelogin := e.doJSON(t, http.MethodPost, "/api/auth/login", map[string]string{
		"username": "alice_pwd",
		"password": "AliceInit!123",
	}, nil, true)
	if rrRelogin.Code != http.StatusOK {
		t.Fatalf("重置 2FA 后成员重新登录失败: status=%d body=%s", rrRelogin.Code, rrRelogin.Body.String())
	}
	newCookie := findSessionCookie(t, rrRelogin)

	rrSecAfter := e.doJSON(t, http.MethodGet, "/api/auth/security", nil, newCookie, false)
	var secAfter struct {
		TwoFactorEnabled       bool  `json:"two_factor_enabled"`
		TOTPBound              bool  `json:"totp_bound"`
		Passkeys               []any `json:"passkeys"`
		RecoveryCodesRemaining int   `json:"recovery_codes_remaining"`
	}
	_ = json.Unmarshal(rrSecAfter.Body.Bytes(), &secAfter)
	if secAfter.TwoFactorEnabled || secAfter.TOTPBound || len(secAfter.Passkeys) != 0 || secAfter.RecoveryCodesRemaining != 0 {
		t.Fatalf("重置 2FA 后安全状态应完全清空，实际: %+v", secAfter)
	}
}

func buildWebTestRegistration(rpID, origin string, challenge, credID []byte, priv *ecdsa.PrivateKey, signCount uint32) authn.RegistrationResponsePayload {
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	priv.PublicKey.X.FillBytes(xBytes)
	priv.PublicKey.Y.FillBytes(yBytes)

	// CBOR map(5): {1: 2, 3: -7, -1: 1, -2: x, -3: y}
	var cose bytes.Buffer
	cose.WriteByte(0xa5)
	cose.Write([]byte{0x01, 0x02})
	cose.Write([]byte{0x03, 0x26})
	cose.Write([]byte{0x20, 0x01})
	cose.Write([]byte{0x21, 0x58, 0x20})
	cose.Write(xBytes)
	cose.Write([]byte{0x22, 0x58, 0x20})
	cose.Write(yBytes)

	rpHash := sha256.Sum256([]byte(rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(0x01 | 0x04 | 0x40) // UP | UV | AT
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], signCount)
	authData.Write(sc[:])
	authData.Write(make([]byte, 16))
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(credID)))
	authData.Write(idLen[:])
	authData.Write(credID)
	authData.Write(cose.Bytes())

	ad := authData.Bytes()
	var att bytes.Buffer
	att.WriteByte(0xa2)
	att.Write([]byte{0x63, 'f', 'm', 't', 0x64, 'n', 'o', 'n', 'e'})
	att.Write([]byte{0x68, 'a', 'u', 't', 'h', 'D', 'a', 't', 'a'})
	if len(ad) < 256 {
		att.Write([]byte{0x58, byte(len(ad))})
	} else {
		att.WriteByte(0x59)
		var l2 [2]byte
		binary.BigEndian.PutUint16(l2[:], uint16(len(ad)))
		att.Write(l2[:])
	}
	att.Write(ad)

	cd, _ := json.Marshal(map[string]string{
		"type":      "webauthn.create",
		"challenge": authn.EncodeBase64URL(challenge),
		"origin":    origin,
	})

	var p authn.RegistrationResponsePayload
	p.ID = authn.EncodeBase64URL(credID)
	p.RawID = authn.EncodeBase64URL(credID)
	p.Type = "public-key"
	p.Response.ClientDataJSON = authn.EncodeBase64URL(cd)
	p.Response.AttestationObject = authn.EncodeBase64URL(att.Bytes())
	p.Response.Transports = []string{"internal"}
	return p
}

func buildWebTestAssertion(t *testing.T, rpID, origin string, challenge, credID []byte, flags byte, signCount uint32, priv *ecdsa.PrivateKey, userHandle []byte) authn.AssertionResponsePayload {
	t.Helper()
	rpHash := sha256.Sum256([]byte(rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(flags)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], signCount)
	authData.Write(sc[:])

	cd, _ := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": authn.EncodeBase64URL(challenge),
		"origin":    origin,
	})
	cdHash := sha256.Sum256(cd)
	signed := append(append([]byte(nil), authData.Bytes()...), cdHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("构造 ECDSA 断言签名失败: %v", err)
	}

	var p authn.AssertionResponsePayload
	p.ID = authn.EncodeBase64URL(credID)
	p.RawID = authn.EncodeBase64URL(credID)
	p.Type = "public-key"
	p.Response.ClientDataJSON = authn.EncodeBase64URL(cd)
	p.Response.AuthenticatorData = authn.EncodeBase64URL(authData.Bytes())
	p.Response.Signature = authn.EncodeBase64URL(sig)
	if len(userHandle) > 0 {
		p.Response.UserHandle = authn.EncodeBase64URL(userHandle)
	}
	return p
}
