package authn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTOTPReplayProtectionAndQRSVG(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil || len(secret) < 24 {
		t.Fatalf("生成 TOTP 密钥失败: secret=%q err=%v", secret, err)
	}

	uri := BuildOTPAuthURI("Sandbox Gateway", "eric", secret)
	if !strings.HasPrefix(uri, "otpauth://totp/") || !strings.Contains(uri, "secret="+secret) {
		t.Fatalf("otpauth URI 格式不符合预期: %s", uri)
	}

	svgURI, err := RenderQRSVGDataURI(uri)
	if err != nil || !strings.HasPrefix(svgURI, "data:image/svg+xml;base64,") {
		t.Fatalf("生成二维码 SVG 失败: err=%v", err)
	}

	baseTime := time.Date(2027, 1, 1, 6, 0, 10, 0, time.UTC)
	code, step, err := GenerateTOTPCodeAt(secret, baseTime)
	if err != nil {
		t.Fatalf("生成动态码失败: %v", err)
	}

	// 首次校验（允许轻微时钟偏移及用户输入空格）应成功
	matchedStep, ok := VerifyTOTP(secret, code[:3]+" "+code[3:], baseTime.Add(25*time.Second), 0)
	if !ok || matchedStep != step {
		t.Fatalf("期望 TOTP 校验成功，实际 ok=%v matched=%d want=%d", ok, matchedStep, step)
	}

	// 同一时间窗口内重放相同验证码必须被拦截
	if _, ok := VerifyTOTP(secret, code, baseTime, matchedStep); ok {
		t.Fatalf("期望同一时间步的 TOTP 重放被拒绝")
	}

	// 下一个 30 秒时间窗口的新验证码应放行
	nextTime := baseTime.Add(30 * time.Second)
	nextCode, nextStep, _ := GenerateTOTPCodeAt(secret, nextTime)
	if gotStep, ok := VerifyTOTP(secret, nextCode, nextTime, matchedStep); !ok || gotStep != nextStep {
		t.Fatalf("期望下一窗口验证码通过，实际 ok=%v gotStep=%d", ok, gotStep)
	}
}

func TestRecoveryCodesAndChallengeStoreLockout(t *testing.T) {
	plain, hashes, err := GenerateRecoveryCodes(8)
	if err != nil || len(plain) != 8 || len(hashes) != 8 {
		t.Fatalf("生成恢复码失败: err=%v", err)
	}
	// 忽略大小写与连字符均应匹配同一哈希
	lowerNoDash := strings.ToLower(strings.ReplaceAll(plain[0], "-", ""))
	if HashRecoveryCode(lowerNoDash) != hashes[0] {
		t.Fatalf("恢复码规范化哈希不一致")
	}

	store := NewChallengeStore(time.Minute)
	tok, err := store.IssuePending2FA(42)
	if err != nil {
		t.Fatalf("签发 2FA 票据失败: %v", err)
	}
	for i := 1; i <= 4; i++ {
		if err := store.Record2FAFailure(tok); err != nil {
			t.Fatalf("第 %d 次失败不应提前销毁票据: %v", i, err)
		}
	}
	if err := store.Record2FAFailure(tok); !errors.Is(err, ErrTooManyVerifyAttempts) {
		t.Fatalf("第 5 次失败应锁定并销毁票据，实际: %v", err)
	}
	if _, err := store.ConsumePending2FA(tok); !errors.Is(err, ErrTicketExpiredOrInvalid) {
		t.Fatalf("被销毁的票据不应再可消费: %v", err)
	}
}

func TestWebAuthnES256AndEdDSARegisterAndAssert(t *testing.T) {
	// 验证 RP 推导：拒绝纯 IP 127.0.0.1，允许 localhost 与正式 HTTPS 域名
	reqIP := httptest.NewRequest("POST", "http://127.0.0.1:8090/api/auth/passkey", nil)
	reqIP.Host = "127.0.0.1:8090"
	if _, _, err := ResolveRPFromRequest(reqIP, ""); err == nil {
		t.Fatalf("期望 127.0.0.1 被 WebAuthn RP 校验拦截")
	}

	reqHTTPS := httptest.NewRequest("POST", "https://gateway.example.com/api/auth/passkey", nil)
	reqHTTPS.Header.Set("Origin", "https://gateway.example.com")
	rpID, origin, err := ResolveRPFromRequest(reqHTTPS, "")
	if err != nil || rpID != "gateway.example.com" || origin != "https://gateway.example.com" {
		t.Fatalf("HTTPS Origin 推导异常: rpID=%s origin=%s err=%v", rpID, origin, err)
	}

	// 1. 构造真实 P-256 (ES256) 硬件验证器模拟注册与断言验签
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成 P-256 密钥失败: %v", err)
	}
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	ecPriv.PublicKey.X.FillBytes(xBytes)
	ecPriv.PublicKey.Y.FillBytes(yBytes)
	coseES256 := encodeTestCOSEES256(xBytes, yBytes)

	credID := []byte("cred-es256-test-001")
	regChal := []byte("register-challenge-32-bytes-0001")
	regPayload := buildTestRegistrationPayload(rpID, origin, regChal, credID, coseES256, 1)

	verified, err := VerifyRegistration(regPayload, regChal, rpID, origin)
	if err != nil {
		t.Fatalf("ES256 Passkey 注册校验失败: %v", err)
	}
	if verified.Algorithm != COSEAlgES256 || verified.SignCount != 1 {
		t.Fatalf("注册提取元数据异常: %+v", verified)
	}

	// 免密直登断言：带 UV=1 应通过，且 signCount 递增到 2
	loginChal := []byte("assert-challenge-32-bytes-000002")
	assertOK := buildTestAssertionPayload(t, rpID, origin, loginChal, credID, authFlagUP|authFlagUV, 2, func(signed []byte) []byte {
		h := sha256.Sum256(signed)
		sig, sErr := ecdsa.SignASN1(rand.Reader, ecPriv, h[:])
		if sErr != nil {
			t.Fatalf("ECDSA 签名失败: %v", sErr)
		}
		return sig
	})
	newCount, err := VerifyAssertion(assertOK, loginChal, rpID, origin, verified.PublicKeyDER, verified.Algorithm, verified.SignCount, true)
	if err != nil || newCount != 2 {
		t.Fatalf("ES256 断言验签失败: newCount=%d err=%v", newCount, err)
	}

	// 克隆计数器回退检测：传入 signCount=2（未大于已存的 2）必须拒绝
	if _, err := VerifyAssertion(assertOK, loginChal, rpID, origin, verified.PublicKeyDER, verified.Algorithm, 2, true); err == nil {
		t.Fatalf("期望签名计数器回退被克隆保护拦截")
	}

	// 免密直登缺少 UV（仅有 UP）必须拒绝，但作为密码后的 2FA 第二因素（requireUV=false）应放行
	assertUPOnly := buildTestAssertionPayload(t, rpID, origin, loginChal, credID, authFlagUP, 3, func(signed []byte) []byte {
		h := sha256.Sum256(signed)
		sig, _ := ecdsa.SignASN1(rand.Reader, ecPriv, h[:])
		return sig
	})
	if _, err := VerifyAssertion(assertUPOnly, loginChal, rpID, origin, verified.PublicKeyDER, verified.Algorithm, 2, true); err == nil {
		t.Fatalf("期望免密登录缺少 UV 被拒绝")
	}
	if cnt, err := VerifyAssertion(assertUPOnly, loginChal, rpID, origin, verified.PublicKeyDER, verified.Algorithm, 2, false); err != nil || cnt != 3 {
		t.Fatalf("期望密码后 2FA 模式允许 UP-only 安全密钥: cnt=%d err=%v", cnt, err)
	}

	// 2. 验证 Ed25519 (EdDSA) 同步型 Passkey（signCount 恒为 0）注册与断言
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	coseEd := encodeTestCOSEEd25519(edPub)
	credEd := []byte("cred-ed25519-icloud-sync")
	regEd := buildTestRegistrationPayload(rpID, origin, regChal, credEd, coseEd, 0)
	vEd, err := VerifyRegistration(regEd, regChal, rpID, origin)
	if err != nil {
		t.Fatalf("Ed25519 注册失败: %v", err)
	}
	assertEd := buildTestAssertionPayload(t, rpID, origin, loginChal, credEd, authFlagUP|authFlagUV, 0, func(signed []byte) []byte {
		return ed25519.Sign(edPriv, signed)
	})
	if cnt, err := VerifyAssertion(assertEd, loginChal, rpID, origin, vEd.PublicKeyDER, vEd.Algorithm, 0, true); err != nil || cnt != 0 {
		t.Fatalf("同步型 Ed25519 Passkey (signCount=0) 验签失败: cnt=%d err=%v", cnt, err)
	}
}

func encodeTestCOSEES256(x, y []byte) []byte {
	// CBOR map(5): {1: 2, 3: -7, -1: 1, -2: h'x', -3: h'y'}
	var b bytes.Buffer
	b.WriteByte(0xa5)
	b.Write([]byte{0x01, 0x02})       // 1: 2 (EC2)
	b.Write([]byte{0x03, 0x26})       // 3: -7 (ES256)
	b.Write([]byte{0x20, 0x01})       // -1: 1 (P-256)
	b.Write([]byte{0x21, 0x58, 0x20}) // -2: bytes(32)
	b.Write(x)
	b.Write([]byte{0x22, 0x58, 0x20}) // -3: bytes(32)
	b.Write(y)
	return b.Bytes()
}

func encodeTestCOSEEd25519(pub []byte) []byte {
	// CBOR map(4): {1: 1, 3: -8, -1: 6, -2: h'pub'}
	var b bytes.Buffer
	b.WriteByte(0xa4)
	b.Write([]byte{0x01, 0x01})       // 1: 1 (OKP)
	b.Write([]byte{0x03, 0x27})       // 3: -8 (EdDSA)
	b.Write([]byte{0x20, 0x06})       // -1: 6 (Ed25519)
	b.Write([]byte{0x21, 0x58, 0x20}) // -2: bytes(32)
	b.Write(pub)
	return b.Bytes()
}

func buildTestRegistrationPayload(rpID, origin string, challenge, credID, coseKey []byte, signCount uint32) RegistrationResponsePayload {
	rpHash := sha256.Sum256([]byte(rpID))
	var authData bytes.Buffer
	authData.Write(rpHash[:])
	authData.WriteByte(authFlagUP | authFlagUV | authFlagAT)
	var sc [4]byte
	binary.BigEndian.PutUint32(sc[:], signCount)
	authData.Write(sc[:])
	authData.Write(make([]byte, 16)) // AAGUID
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(credID)))
	authData.Write(idLen[:])
	authData.Write(credID)
	authData.Write(coseKey)

	// CBOR map(2): {"fmt": "none", "authData": bytes}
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
		"challenge": EncodeBase64URL(challenge),
		"origin":    origin,
	})

	var p RegistrationResponsePayload
	p.ID = EncodeBase64URL(credID)
	p.RawID = EncodeBase64URL(credID)
	p.Type = "public-key"
	p.Response.ClientDataJSON = EncodeBase64URL(cd)
	p.Response.AttestationObject = EncodeBase64URL(att.Bytes())
	p.Response.Transports = []string{"internal", "hybrid"}
	return p
}

func buildTestAssertionPayload(t *testing.T, rpID, origin string, challenge, credID []byte, flags byte, signCount uint32, signFn func([]byte) []byte) AssertionResponsePayload {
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
		"challenge": EncodeBase64URL(challenge),
		"origin":    origin,
	})
	cdHash := sha256.Sum256(cd)
	signed := append(append([]byte(nil), authData.Bytes()...), cdHash[:]...)
	sig := signFn(signed)

	var p AssertionResponsePayload
	p.ID = EncodeBase64URL(credID)
	p.RawID = EncodeBase64URL(credID)
	p.Type = "public-key"
	p.Response.ClientDataJSON = EncodeBase64URL(cd)
	p.Response.AuthenticatorData = EncodeBase64URL(authData.Bytes())
	p.Response.Signature = EncodeBase64URL(sig)
	return p
}
