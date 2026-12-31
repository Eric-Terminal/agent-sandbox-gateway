// Package authn 实现零 CGO 依赖的 RFC 6238 TOTP 动态口令、离线矢量二维码、W3C WebAuthn Passkey 协议校验与一次性挑战票据管理。
package authn

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"rsc.io/qr"
)

const (
	totpPeriodSeconds = 30
	totpDigits        = 6
	totpSkewSteps     = 1 // 允许前后各 1 个 30 秒窗口，容忍客户端轻微时钟漂移
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateTOTPSecret 生成 160-bit 随机 TOTP 种子并返回大写无填充 Base32 密钥。
func GenerateTOTPSecret() (string, error) {
	buf := make([]byte, 20)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("生成 TOTP 随机密钥失败: %w", err)
	}
	return base32NoPad.EncodeToString(buf), nil
}

// BuildOTPAuthURI 生成兼容 Google Authenticator / 1Password / Apple 密码等客户端的标准 otpauth URI。
func BuildOTPAuthURI(issuer, accountName, secretBase32 string) string {
	iss := strings.TrimSpace(issuer)
	if iss == "" {
		iss = "Sandbox Gateway"
	}
	acc := strings.TrimSpace(accountName)
	label := url.PathEscape(iss + ":" + acc)

	q := url.Values{}
	q.Set("secret", strings.ToUpper(strings.TrimSpace(secretBase32)))
	q.Set("issuer", iss)
	q.Set("algorithm", "SHA1")
	q.Set("digits", strconv.Itoa(totpDigits))
	q.Set("period", strconv.Itoa(totpPeriodSeconds))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// RenderQRSVGDataURI 在本地离线将文本编码为白底黑码的紧凑矢量 SVG Data URI，杜绝向外部二维码服务泄露密钥。
func RenderQRSVGDataURI(content string) (string, error) {
	if strings.TrimSpace(content) == "" {
		return "", errors.New("二维码内容不能为空")
	}
	code, err := qr.Encode(content, qr.M)
	if err != nil {
		return "", fmt.Errorf("编码二维码失败: %w", err)
	}

	const margin = 2
	viewSize := code.Size + margin*2
	var sb strings.Builder
	sb.Grow(2048)
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges">`, viewSize, viewSize)
	fmt.Fprintf(&sb, `<rect width="%d" height="%d" fill="#ffffff"/>`, viewSize, viewSize)
	sb.WriteString(`<path fill="#0f172a" d="`)
	for y := 0; y < code.Size; y++ {
		for x := 0; x < code.Size; x++ {
			if code.Black(x, y) {
				fmt.Fprintf(&sb, "M%d,%dh1v1h-1z", x+margin, y+margin)
			}
		}
	}
	sb.WriteString(`"/></svg>`)
	return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(sb.String())), nil
}

// GenerateTOTPCodeAt 计算给定时刻的 6 位 RFC 6238 TOTP 动态口令（供校验与测试使用）。
func GenerateTOTPCodeAt(secretBase32 string, at time.Time) (string, int64, error) {
	key, err := decodeBase32Secret(secretBase32)
	if err != nil {
		return "", 0, err
	}
	step := at.UTC().Unix() / totpPeriodSeconds
	return hotpCode(key, step), step, nil
}

// VerifyTOTP 校验用户输入的 6 位动态口令，并通过 lastUsedStep 拒绝同一或更早时间窗口的重放请求。
func VerifyTOTP(secretBase32, rawCode string, now time.Time, lastUsedStep int64) (matchedStep int64, ok bool) {
	code := normalizeDigits(rawCode)
	if len(code) != totpDigits {
		return 0, false
	}
	key, err := decodeBase32Secret(secretBase32)
	if err != nil {
		return 0, false
	}

	curStep := now.UTC().Unix() / totpPeriodSeconds
	for offset := int64(-totpSkewSteps); offset <= int64(totpSkewSteps); offset++ {
		step := curStep + offset
		if step <= 0 || step <= lastUsedStep {
			continue
		}
		candidate := hotpCode(key, step)
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}

func decodeBase32Secret(secret string) ([]byte, error) {
	cleaned := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	cleaned = strings.TrimRight(cleaned, "=")
	if cleaned == "" {
		return nil, errors.New("空的 TOTP 密钥")
	}
	return base32NoPad.DecodeString(cleaned)
}

func hotpCode(key []byte, counter int64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(counter))
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	otp := binCode % 1_000_000
	return fmt.Sprintf("%06d", otp)
}

func normalizeDigits(s string) string {
	var out bytes.Buffer
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '-' {
			continue
		}
		if c < '0' || c > '9' {
			return ""
		}
		out.WriteByte(c)
	}
	return out.String()
}

const recoveryAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

// GenerateRecoveryCodes 生成指定数量的一次性应急恢复码（形如 XXXX-XXXX），同时返回明文与仅用于落库的 SHA-256 哈希。
func GenerateRecoveryCodes(count int) (plainCodes []string, codeHashes []string, err error) {
	if count <= 0 {
		count = 8
	}
	plainCodes = make([]string, 0, count)
	codeHashes = make([]string, 0, count)
	seen := make(map[string]struct{}, count)

	var rnd [8]byte
	for len(plainCodes) < count {
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, nil, fmt.Errorf("生成恢复码随机数失败: %w", err)
		}
		var b [9]byte
		for i := 0; i < 4; i++ {
			b[i] = recoveryAlphabet[int(rnd[i])%len(recoveryAlphabet)]
		}
		b[4] = '-'
		for i := 0; i < 4; i++ {
			b[5+i] = recoveryAlphabet[int(rnd[4+i])%len(recoveryAlphabet)]
		}
		code := string(b[:])
		if _, dup := seen[code]; dup {
			continue
		}
		seen[code] = struct{}{}
		plainCodes = append(plainCodes, code)
		codeHashes = append(codeHashes, HashRecoveryCode(code))
	}
	return plainCodes, codeHashes, nil
}

// HashRecoveryCode 规范化用户输入的一次性恢复码（忽略大小写、连字符与空格）并计算其 SHA-256 十六进制摘要。
func HashRecoveryCode(raw string) string {
	cleaned := strings.ToUpper(strings.TrimSpace(raw))
	cleaned = strings.ReplaceAll(cleaned, "-", "")
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	sum := sha256.Sum256([]byte("asg-recovery-v1:" + cleaned))
	return hex.EncodeToString(sum[:])
}
