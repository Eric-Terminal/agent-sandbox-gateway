package authn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
)

const (
	COSEAlgES256 = -7   // ECDSA P-256 + SHA-256
	COSEAlgEdDSA = -8   // Ed25519
	COSEAlgRS256 = -257 // RSASSA-PKCS1-v1_5 + SHA-256

	authFlagUP = 0x01 // User Present（物理触摸或交互确认）
	authFlagUV = 0x04 // User Verified（生物识别指纹/面容或设备 PIN 核验）
	authFlagAT = 0x40 // Attested Credential Data Present
)

// VerifiedPasskey 保存通过注册校验后的标准化 Passkey 凭证材料。
type VerifiedPasskey struct {
	CredentialID string // Base64URL 无填充编码
	PublicKeyDER string // 标准 PKIX DER 的 Base64 编码
	Algorithm    int    // COSE 算法号 (-7 / -8 / -257)
	SignCount    uint32
	AAGUID       string
	Transports   []string
}

// RegistrationResponsePayload 对应浏览器 navigator.credentials.create 返回并经前端序列化为 Base64URL 的结构。
type RegistrationResponsePayload struct {
	ID       string   `json:"id"`
	RawID    string   `json:"rawId"`
	Type     string   `json:"type"`
	Name     string   `json:"name"`
	Response struct {
		ClientDataJSON    string   `json:"clientDataJSON"`
		AttestationObject string   `json:"attestationObject"`
		Transports        []string `json:"transports"`
	} `json:"response"`
}

// AssertionResponsePayload 对应浏览器 navigator.credentials.get 返回并经前端序列化为 Base64URL 的结构。
type AssertionResponsePayload struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientDataJSON    string `json:"clientDataJSON"`
		AuthenticatorData string `json:"authenticatorData"`
		Signature         string `json:"signature"`
		UserHandle        string `json:"userHandle"`
	} `json:"response"`
}

type collectedClientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

// ResolveRPFromRequest 从当前请求与配置的 PublicBaseURL 推导 WebAuthn RP ID（有效域名）与期望 Origin。
func ResolveRPFromRequest(r *http.Request, configuredPublicBaseURL string) (rpID string, expectedOrigin string, err error) {
	// 优先以浏览器发送的同源 Origin 或网关推导站点为准，确保开发 localhost 与线上正式域名均无需写死。
	var scheme, hostPort, hostname string

	if originHdr := strings.TrimSpace(r.Header.Get("Origin")); originHdr != "" {
		u, parseErr := url.Parse(originHdr)
		if parseErr != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
			return "", "", errors.New("无效的请求 Origin")
		}
		scheme = strings.ToLower(u.Scheme)
		hostPort = strings.ToLower(u.Host)
		hostname = strings.ToLower(u.Hostname())
	} else if trimmedCfg := strings.TrimRight(strings.TrimSpace(configuredPublicBaseURL), "/"); trimmedCfg != "" {
		u, parseErr := url.Parse(trimmedCfg)
		if parseErr == nil && u.Hostname() != "" {
			scheme = strings.ToLower(u.Scheme)
			hostPort = strings.ToLower(u.Host)
			hostname = strings.ToLower(u.Hostname())
		}
	}

	if hostname == "" {
		scheme = "http"
		if r.TLS != nil || strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") ||
			strings.Contains(strings.ToLower(r.Header.Get("CF-Visitor")), `"scheme":"https"`) {
			scheme = "https"
		}
		rawHost := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
		if rawHost != "" {
			rawHost = strings.TrimSpace(strings.Split(rawHost, ",")[0])
		} else {
			rawHost = strings.TrimSpace(r.Host)
		}
		if rawHost == "" {
			return "", "", errors.New("无法推导当前站点域名")
		}
		u, parseErr := url.Parse(scheme + "://" + rawHost)
		if parseErr != nil || u.Hostname() == "" {
			return "", "", errors.New("无效的站点 Host")
		}
		hostPort = strings.ToLower(u.Host)
		hostname = strings.ToLower(u.Hostname())
	}

	if net.ParseIP(hostname) != nil {
		return "", "", fmt.Errorf("浏览器 WebAuthn 规范不支持在纯 IP 地址 (%s) 下使用 Passkey，请使用 localhost 或正式 HTTPS 域名访问", hostname)
	}
	if scheme != "https" && hostname != "localhost" && !strings.HasSuffix(hostname, ".localhost") {
		return "", "", errors.New("Passkey 仅支持在 HTTPS 安全连接或本机 localhost 下使用")
	}

	return hostname, scheme + "://" + hostPort, nil
}

// VerifyRegistration 完整校验 W3C WebAuthn Passkey 注册响应（Origin、Challenge、RP ID Hash、Flags 与 COSE 公钥合法性）。
func VerifyRegistration(
	payload RegistrationResponsePayload,
	expectedChallenge []byte,
	expectedRPID string,
	expectedOrigin string,
) (*VerifiedPasskey, error) {
	if payload.Type != "" && payload.Type != "public-key" {
		return nil, errors.New("不支持的 WebAuthn 凭证类型")
	}

	clientDataBytes, err := DecodeBase64URL(payload.Response.ClientDataJSON)
	if err != nil {
		return nil, errors.New("解码 clientDataJSON 失败")
	}
	if err := verifyClientData(clientDataBytes, "webauthn.create", expectedChallenge, expectedOrigin); err != nil {
		return nil, err
	}

	attBytes, err := DecodeBase64URL(payload.Response.AttestationObject)
	if err != nil {
		return nil, errors.New("解码 attestationObject 失败")
	}
	decodedAtt, _, err := DecodeCBOR(attBytes)
	if err != nil {
		return nil, fmt.Errorf("解析 attestationObject CBOR 失败: %w", err)
	}
	attMap, ok := decodedAtt.(map[any]any)
	if !ok {
		return nil, errors.New("attestationObject 结构无效")
	}
	authData, ok := attMap["authData"].([]byte)
	if !ok || len(authData) < 55 {
		return nil, errors.New("authenticatorData 缺失或长度不足")
	}

	// 1. 核验 rpIdHash == SHA-256(expectedRPID)
	wantRPHash := sha256.Sum256([]byte(expectedRPID))
	if subtle.ConstantTimeCompare(authData[:32], wantRPHash[:]) != 1 {
		return nil, errors.New("Passkey 绑定域名 (RP ID) 与当前站点不匹配")
	}

	// 2. 核验标志位：必须存在物理/交互确认 (UP) 且附带凭证公钥数据 (AT)
	flags := authData[32]
	if flags&authFlagUP == 0 {
		return nil, errors.New("未检测到验证器用户在线确认 (UP)")
	}
	if flags&authFlagAT == 0 {
		return nil, errors.New("注册响应缺少公钥凭证数据 (AT)")
	}
	signCount := binary.BigEndian.Uint32(authData[33:37])

	// 3. 解析 attestedCredentialData: AAGUID(16) + credIDLen(2) + credID + credentialPublicKey(COSE_Key)
	aaguidBytes := authData[37:53]
	credIDLen := int(binary.BigEndian.Uint16(authData[53:55]))
	if credIDLen <= 0 || credIDLen > 1023 || 55+credIDLen >= len(authData) {
		return nil, errors.New("Passkey Credential ID 长度异常")
	}
	credIDBytes := authData[55 : 55+credIDLen]
	credIDB64 := EncodeBase64URL(credIDBytes)

	if payload.RawID != "" {
		rawIDBytes, rawErr := DecodeBase64URL(payload.RawID)
		if rawErr != nil || !bytes.Equal(rawIDBytes, credIDBytes) {
			return nil, errors.New("rawId 与签名数据内的 Credential ID 不一致")
		}
	}

	coseRaw := authData[55+credIDLen:]
	coseObj, _, err := DecodeCBOR(coseRaw)
	if err != nil {
		return nil, fmt.Errorf("解析 COSE 公钥失败: %w", err)
	}
	coseMap, ok := coseObj.(map[any]any)
	if !ok {
		return nil, errors.New("COSE 公钥结构无效")
	}

	pubKey, alg, err := parseCOSEPublicKey(coseMap)
	if err != nil {
		return nil, err
	}
	derBytes, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return nil, fmt.Errorf("序列化公钥失败: %w", err)
	}

	return &VerifiedPasskey{
		CredentialID: credIDB64,
		PublicKeyDER: base64.StdEncoding.EncodeToString(derBytes),
		Algorithm:    alg,
		SignCount:    signCount,
		AAGUID:       fmt.Sprintf("%x", aaguidBytes),
		Transports:   sanitizeTransports(payload.Response.Transports),
	}, nil
}

// VerifyAssertion 校验 W3C WebAuthn 登录或 2FA 签名断言；当 requireUV 为 true 时强制要求生物识别/PIN 核验。
func VerifyAssertion(
	payload AssertionResponsePayload,
	expectedChallenge []byte,
	expectedRPID string,
	expectedOrigin string,
	publicKeyDERBase64 string,
	algorithm int,
	storedSignCount uint32,
	requireUV bool,
) (newSignCount uint32, err error) {
	clientDataBytes, err := DecodeBase64URL(payload.Response.ClientDataJSON)
	if err != nil {
		return 0, errors.New("解码 clientDataJSON 失败")
	}
	if err := verifyClientData(clientDataBytes, "webauthn.get", expectedChallenge, expectedOrigin); err != nil {
		return 0, err
	}

	authData, err := DecodeBase64URL(payload.Response.AuthenticatorData)
	if err != nil || len(authData) < 37 {
		return 0, errors.New("authenticatorData 无效")
	}
	sigBytes, err := DecodeBase64URL(payload.Response.Signature)
	if err != nil || len(sigBytes) == 0 {
		return 0, errors.New("签名数据为空或编码无效")
	}

	wantRPHash := sha256.Sum256([]byte(expectedRPID))
	if subtle.ConstantTimeCompare(authData[:32], wantRPHash[:]) != 1 {
		return 0, errors.New("Passkey RP ID 校验未通过")
	}

	flags := authData[32]
	if flags&authFlagUP == 0 {
		return 0, errors.New("未检测到验证器交互确认 (UP)")
	}
	if requireUV && flags&authFlagUV == 0 {
		return 0, errors.New("免密 Passkey 登录需要完成设备生物识别或 PIN 核验 (UV)")
	}

	signCount := binary.BigEndian.Uint32(authData[33:37])
	// 同步型多设备 Passkey（如 iCloud 钥匙串）signCount 恒为 0；仅对启用了硬件递增计数器的密钥拦截回退克隆。
	if storedSignCount > 0 && signCount <= storedSignCount {
		return 0, errors.New("检测到异常的通行密钥签名计数器回退，拒绝本次登录")
	}

	derBytes, err := base64.StdEncoding.DecodeString(publicKeyDERBase64)
	if err != nil {
		return 0, errors.New("读取已保存的公钥失败")
	}
	pubKey, err := x509.ParsePKIXPublicKey(derBytes)
	if err != nil {
		return 0, errors.New("解析已保存的公钥失败")
	}

	clientHash := sha256.Sum256(clientDataBytes)
	signedData := make([]byte, 0, len(authData)+len(clientHash))
	signedData = append(signedData, authData...)
	signedData = append(signedData, clientHash[:]...)

	if err := verifySignature(pubKey, algorithm, signedData, sigBytes); err != nil {
		return 0, err
	}

	if signCount > storedSignCount {
		return signCount, nil
	}
	return storedSignCount, nil
}

func verifyClientData(raw []byte, expectedType string, expectedChallenge []byte, expectedOrigin string) error {
	var cd collectedClientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return errors.New("clientDataJSON 格式无效")
	}
	if cd.Type != expectedType {
		return fmt.Errorf("WebAuthn 操作类型不匹配: %s", cd.Type)
	}
	gotChal, err := DecodeBase64URL(cd.Challenge)
	if err != nil || len(expectedChallenge) == 0 || subtle.ConstantTimeCompare(gotChal, expectedChallenge) != 1 {
		return errors.New("WebAuthn 挑战令牌不匹配或已失效")
	}
	if !strings.EqualFold(strings.TrimRight(cd.Origin, "/"), strings.TrimRight(expectedOrigin, "/")) {
		return fmt.Errorf("WebAuthn 来源站点不匹配 (%s)", cd.Origin)
	}
	return nil
}

func parseCOSEPublicKey(m map[any]any) (any, int, error) {
	kty, ok1 := coseInt(m, 1)
	alg, ok2 := coseInt(m, 3)
	if !ok1 || !ok2 {
		return nil, 0, errors.New("COSE 公钥缺少 kty 或 alg 字段")
	}

	switch alg {
	case COSEAlgES256:
		crv, _ := coseInt(m, -1)
		xBytes, xOK := m[int64(-2)].([]byte)
		yBytes, yOK := m[int64(-3)].([]byte)
		if kty != 2 || crv != 1 || !xOK || !yOK || len(xBytes) != 32 || len(yBytes) != 32 {
			return nil, 0, errors.New("ES256 COSE 公钥坐标无效")
		}
		curve := elliptic.P256()
		x := new(big.Int).SetBytes(xBytes)
		y := new(big.Int).SetBytes(yBytes)
		if !curve.IsOnCurve(x, y) {
			return nil, 0, errors.New("ES256 公钥点不在 P-256 曲线上")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, COSEAlgES256, nil

	case COSEAlgEdDSA:
		crv, _ := coseInt(m, -1)
		xBytes, xOK := m[int64(-2)].([]byte)
		if kty != 1 || crv != 6 || !xOK || len(xBytes) != ed25519.PublicKeySize {
			return nil, 0, errors.New("Ed25519 COSE 公钥参数无效")
		}
		pub := make(ed25519.PublicKey, ed25519.PublicKeySize)
		copy(pub, xBytes)
		return pub, COSEAlgEdDSA, nil

	case COSEAlgRS256:
		nBytes, nOK := m[int64(-1)].([]byte)
		eBytes, eOK := m[int64(-2)].([]byte)
		if kty != 3 || !nOK || !eOK || len(nBytes) < 256 || len(eBytes) == 0 || len(eBytes) > 8 {
			return nil, 0, errors.New("RS256 COSE 公钥模数或指数无效")
		}
		var eInt uint64
		for _, b := range eBytes {
			eInt = (eInt << 8) | uint64(b)
		}
		if eInt < 3 || eInt > 1<<31-1 {
			return nil, 0, errors.New("RS256 公钥指数超出有效范围")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: int(eInt)}, COSEAlgRS256, nil

	default:
		return nil, 0, fmt.Errorf("不支持的 Passkey 公钥算法 (%d)，请使用支持 ES256/EdDSA/RS256 的验证器", alg)
	}
}

func verifySignature(pubKey any, alg int, signedData, sig []byte) error {
	switch alg {
	case COSEAlgES256:
		ecPub, ok := pubKey.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("公钥类型与 ES256 不匹配")
		}
		digest := sha256.Sum256(signedData)
		if !ecdsa.VerifyASN1(ecPub, digest[:], sig) {
			return errors.New("Passkey ES256 签名校验失败")
		}
		return nil

	case COSEAlgEdDSA:
		edPub, ok := pubKey.(ed25519.PublicKey)
		if !ok {
			return errors.New("公钥类型与 Ed25519 不匹配")
		}
		if !ed25519.Verify(edPub, signedData, sig) {
			return errors.New("Passkey Ed25519 签名校验失败")
		}
		return nil

	case COSEAlgRS256:
		rsaPub, ok := pubKey.(*rsa.PublicKey)
		if !ok {
			return errors.New("公钥类型与 RS256 不匹配")
		}
		digest := sha256.Sum256(signedData)
		if err := rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, digest[:], sig); err != nil {
			return errors.New("Passkey RS256 签名校验失败")
		}
		return nil

	default:
		return fmt.Errorf("未知的签名算法 (%d)", alg)
	}
}

func coseInt(m map[any]any, key int64) (int, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	iv, ok := v.(int64)
	if !ok {
		return 0, false
	}
	return int(iv), true
}

func sanitizeTransports(in []string) []string {
	allowed := map[string]bool{
		"internal": true, "hybrid": true, "usb": true, "nfc": true, "ble": true, "smart-card": true,
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]bool)
	for _, item := range in {
		t := strings.ToLower(strings.TrimSpace(item))
		if allowed[t] && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// EncodeBase64URL 将字节编码为无填充 Base64URL 字符串。
func EncodeBase64URL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// DecodeBase64URL 兼容带填充或无填充的 Base64URL / 标准 Base64 字符串解码。
func DecodeBase64URL(s string) ([]byte, error) {
	trimmed := strings.TrimSpace(s)
	trimmed = strings.TrimRight(trimmed, "=")
	trimmed = strings.ReplaceAll(trimmed, "+", "-")
	trimmed = strings.ReplaceAll(trimmed, "/", "_")
	return base64.RawURLEncoding.DecodeString(trimmed)
}
