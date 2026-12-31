// Package crypto 提供上游凭证 AES-256-GCM 加解密、密码哈希、网关 Key 派生及产物短效 HMAC 签名能力。
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var (
	ErrInvalidCiphertext = errors.New("密文格式损坏或认证标签校验失败")
	ErrInvalidSignature  = errors.New("产物下载签名无效或已过期")
)

// Vault 封装基于服务端主密钥派生的对称加密与消息认证能力（领域分离派生两个独立子密钥）。
type Vault struct {
	aead    cipher.AEAD
	hmacKey []byte
}

// NewVault 从服务端主密钥初始化独立子密钥，防止加密与签名共用同一裸密钥。
func NewVault(masterSecret string) (*Vault, error) {
	if len(strings.TrimSpace(masterSecret)) < 16 {
		return nil, errors.New("服务端主密钥长度不足，至少需要 16 字节")
	}
	encKey := sha256.Sum256([]byte("asg-aes-256-gcm-v1:" + masterSecret))
	macKey := sha256.Sum256([]byte("asg-artifact-hmac-v1:" + masterSecret))

	block, err := aes.NewCipher(encKey[:])
	if err != nil {
		return nil, fmt.Errorf("初始化 AES 密码块失败: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("初始化 GCM 模式失败: %w", err)
	}
	return &Vault{
		aead:    aead,
		hmacKey: macKey[:],
	}, nil
}

// EncryptString 使用随机 96-bit Nonce 和 AES-256-GCM 加密上游 API Key。
func (v *Vault) EncryptString(plaintext string) (string, error) {
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("生成加密随机数失败: %w", err)
	}
	sealed := v.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

// DecryptString 解密并校验 AES-256-GCM 密文（启用 Strict 解码阻断 Base64 末尾非零填充位延展性）。
func (v *Vault) DecryptString(encoded string) (string, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) < v.aead.NonceSize()+v.aead.Overhead() {
		return "", ErrInvalidCiphertext
	}
	nonce := raw[:v.aead.NonceSize()]
	ciphertext := raw[v.aead.NonceSize():]
	plain, err := v.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", ErrInvalidCiphertext
	}
	return string(plain), nil
}

// SignArtifact 生成绑定沙箱 ID、相对文件路径与过期时间戳的 URL 安全短效令牌。
func (v *Vault) SignArtifact(sandboxID, cleanRelPath string, expiresAt time.Time) string {
	expStr := strconv.FormatInt(expiresAt.Unix(), 10)
	payload := sandboxID + "\n" + expStr
	payloadB64 := base64.RawURLEncoding.EncodeToString([]byte(payload))

	mac := hmac.New(sha256.New, v.hmacKey)
	mac.Write([]byte(payloadB64 + "\n" + cleanRelPath))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payloadB64 + "." + sig
}

// VerifyArtifact 校验下载令牌与请求路径是否匹配且未过期，返回绑定的沙箱 ID。
func (v *Vault) VerifyArtifact(token, cleanRelPath string, now time.Time) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return "", ErrInvalidSignature
	}
	payloadB64, gotSigB64 := parts[0], parts[1]

	mac := hmac.New(sha256.New, v.hmacKey)
	mac.Write([]byte(payloadB64 + "\n" + cleanRelPath))
	expectedSig := mac.Sum(nil)

	gotSig, err := base64.RawURLEncoding.Strict().DecodeString(gotSigB64)
	if err != nil || !hmac.Equal(gotSig, expectedSig) {
		return "", ErrInvalidSignature
	}

	payloadBytes, err := base64.RawURLEncoding.Strict().DecodeString(payloadB64)
	if err != nil {
		return "", ErrInvalidSignature
	}
	lines := strings.SplitN(string(payloadBytes), "\n", 2)
	if len(lines) != 2 || lines[0] == "" {
		return "", ErrInvalidSignature
	}
	expUnix, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil || now.Unix() > expUnix {
		return "", ErrInvalidSignature
	}
	return lines[0], nil
}

// HashPassword 使用 bcrypt 哈希用户登录密码。
func HashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// CheckPassword 恒定时间验证用户密码与 bcrypt 哈希。
func CheckPassword(password, hash string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}

// HashToken 计算网关 Key 或 Web 会话令牌的 SHA-256 十六进制摘要（避免明文落库）。
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// GenerateGatewayKey 签发形如 ek_<48位十六进制随机串> 的网关专属 API Key，同时返回明文、展示前缀与哈希。
func GenerateGatewayKey() (plainKey, prefix, hash string, err error) {
	buf := make([]byte, 24)
	if _, err = rand.Read(buf); err != nil {
		return "", "", "", err
	}
	plainKey = "ek_" + hex.EncodeToString(buf)
	prefix = plainKey[:11] + "..." + plainKey[len(plainKey)-4:]
	hash = HashToken(plainKey)
	return plainKey, prefix, hash, nil
}

// GenerateSessionToken 生成高熵随机 Web 登录会话 Cookie 令牌及其落库哈希。
func GenerateSessionToken() (plain, hash string, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", "", err
	}
	plain = base64.RawURLEncoding.EncodeToString(buf)
	hash = HashToken(plain)
	return plain, hash, nil
}

// MaskAPIKey 对上游 API Key 生成仅保留首尾少量字符的安全展示掩码。
func MaskAPIKey(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) <= 8 {
		return "****"
	}
	return raw[:4] + "****" + raw[len(raw)-4:]
}

// GenerateInviteCode 生成易读无歧义字符集（剔除 0/O/1/I）的高熵分组注册激活码，形如 ASG-XXXX-XXXX-XXXX。
func GenerateInviteCode() (string, error) {
	const alphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	buf := make([]byte, 12)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	var sb strings.Builder
	sb.Grow(18)
	sb.WriteString("ASG-")
	for i, b := range buf {
		if i > 0 && i%4 == 0 {
			sb.WriteByte('-')
		}
		sb.WriteByte(alphabet[int(b)%len(alphabet)])
	}
	return sb.String(), nil
}
