package crypto

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestNewVaultValidation(t *testing.T) {
	cases := []string{
		"",
		"   ",
		"short-secret",
		"123456789012345", // 15 字节，不足 16 字节
	}
	for _, secret := range cases {
		if _, err := NewVault(secret); err == nil {
			t.Fatalf("期望主密钥 %q 初始化失败，但返回 nil", secret)
		}
	}

	if _, err := NewVault("1234567890123456"); err != nil {
		t.Fatalf("期望 16 字节主密钥初始化成功，实际报错: %v", err)
	}
}

func TestVaultEncryptDecryptAndTamper(t *testing.T) {
	v, err := NewVault("super-secret-master-key-for-testing-32bytes")
	if err != nil {
		t.Fatalf("初始化 Vault 失败: %v", err)
	}

	plaintexts := []string{
		"",
		"sk-live-1234567890abcdef",
		"包含中文与特殊符号!@#$%^&*()_+-=[]{}|;':,.<>/?",
		strings.Repeat("a", 4096),
	}

	for _, pt := range plaintexts {
		c1, err := v.EncryptString(pt)
		if err != nil {
			t.Fatalf("加密失败: %v", err)
		}
		c2, err := v.EncryptString(pt)
		if err != nil {
			t.Fatalf("第二次加密失败: %v", err)
		}
		if c1 == c2 {
			t.Fatalf("相同明文两次加密应使用不同随机 Nonce，不应得到相同密文")
		}

		got, err := v.DecryptString(c1)
		if err != nil {
			t.Fatalf("解密失败: %v", err)
		}
		if got != pt {
			t.Fatalf("解密结果不匹配: got %q, want %q", got, pt)
		}
	}

	// 篡改密文认证标签或负载字节必须报错
	cipherText, err := v.EncryptString("sk-secret-key")
	if err != nil {
		t.Fatalf("加密失败: %v", err)
	}
	tampered := []byte(cipherText)
	if tampered[len(tampered)-1] == 'A' {
		tampered[len(tampered)-1] = 'B'
	} else {
		tampered[len(tampered)-1] = 'A'
	}
	if _, err := v.DecryptString(string(tampered)); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("期望篡改密文返回 ErrInvalidCiphertext，实际: %v", err)
	}

	// 截断或非法 Base64 密文必须报错
	badInputs := []string{
		"",
		"!!!not-base64!!!",
		cipherText[:8],
	}
	for _, bad := range badInputs {
		if _, err := v.DecryptString(bad); !errors.Is(err, ErrInvalidCiphertext) {
			t.Fatalf("期望非法密文 %q 返回 ErrInvalidCiphertext，实际: %v", bad, err)
		}
	}

	// 不同主密钥派生出的 Vault 不得互相解密
	otherVault, err := NewVault("another-different-master-key-for-testing")
	if err != nil {
		t.Fatalf("初始化第二个 Vault 失败: %v", err)
	}
	if _, err := otherVault.DecryptString(cipherText); !errors.Is(err, ErrInvalidCiphertext) {
		t.Fatalf("期望不同主密钥解密返回 ErrInvalidCiphertext，实际: %v", err)
	}
}

func TestVaultArtifactSignAndVerify(t *testing.T) {
	v, err := NewVault("artifact-signing-master-key-1234567890")
	if err != nil {
		t.Fatalf("初始化 Vault 失败: %v", err)
	}

	now := time.Unix(1700000000, 0)
	expiresAt := now.Add(10 * time.Minute)
	token := v.SignArtifact("sbx-001", "reports/chart.png", expiresAt)

	// 正常有效期内校验通过
	gotSandboxID, err := v.VerifyArtifact(token, "reports/chart.png", now.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("有效期内校验失败: %v", err)
	}
	if gotSandboxID != "sbx-001" {
		t.Fatalf("沙箱 ID 不匹配: got %q, want %q", gotSandboxID, "sbx-001")
	}

	// 边界时刻（正好等于过期秒）仍允许通过
	if _, err := v.VerifyArtifact(token, "reports/chart.png", expiresAt); err != nil {
		t.Fatalf("期望过期边界时刻仍通过校验，实际报错: %v", err)
	}

	// 超过过期时间必须拒绝
	if _, err := v.VerifyArtifact(token, "reports/chart.png", expiresAt.Add(time.Second)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("期望过期令牌返回 ErrInvalidSignature，实际: %v", err)
	}

	// 路径篡改（含路径穿越尝试）必须拒绝
	for _, badPath := range []string{"reports/other.png", "../reports/chart.png", "chart.png", ""} {
		if _, err := v.VerifyArtifact(token, badPath, now); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("期望篡改路径 %q 返回 ErrInvalidSignature，实际: %v", badPath, err)
		}
	}

	// 畸形令牌或被修改签名必须拒绝
	for _, badToken := range []string{"", "no-dot-token", "a.b.c", token + "x", "invalid." + strings.Split(token, ".")[1]} {
		if _, err := v.VerifyArtifact(badToken, "reports/chart.png", now); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("期望畸形令牌 %q 返回 ErrInvalidSignature，实际: %v", badToken, err)
		}
	}

	// 另一主密钥无法伪造或校验通过
	otherVault, err := NewVault("other-artifact-master-key-1234567890")
	if err != nil {
		t.Fatalf("初始化第二个 Vault 失败: %v", err)
	}
	if _, err := otherVault.VerifyArtifact(token, "reports/chart.png", now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("期望跨密钥校验返回 ErrInvalidSignature，实际: %v", err)
	}
}

func TestPasswordHashAndCheck(t *testing.T) {
	hash, err := HashPassword("P@ssw0rd!2026")
	if err != nil {
		t.Fatalf("密码哈希失败: %v", err)
	}
	if hash == "P@ssw0rd!2026" {
		t.Fatalf("密码哈希不应为明文")
	}
	if !CheckPassword("P@ssw0rd!2026", hash) {
		t.Fatalf("期望正确密码校验通过")
	}
	if CheckPassword("wrong-password", hash) {
		t.Fatalf("期望错误密码校验失败")
	}
	if CheckPassword("P@ssw0rd!2026", "not-a-valid-bcrypt-hash") {
		t.Fatalf("期望损坏的哈希校验失败")
	}
}

func TestGenerateGatewayKeyAndSessionToken(t *testing.T) {
	k1, p1, h1, err := GenerateGatewayKey()
	if err != nil {
		t.Fatalf("生成网关 Key 失败: %v", err)
	}
	k2, _, h2, err := GenerateGatewayKey()
	if err != nil {
		t.Fatalf("第二次生成网关 Key 失败: %v", err)
	}

	if !strings.HasPrefix(k1, "ek_") || len(k1) != 3+48 {
		t.Fatalf("网关 Key 格式不符: %q (len=%d)", k1, len(k1))
	}
	if !strings.HasPrefix(p1, "ek_") || !strings.Contains(p1, "...") {
		t.Fatalf("网关 Key 掩码前缀格式不符: %q", p1)
	}
	if h1 != HashToken(k1) || len(h1) != 64 {
		t.Fatalf("网关 Key 哈希不匹配或长度非 64: %q", h1)
	}
	if k1 == k2 || h1 == h2 {
		t.Fatalf("两次生成的网关 Key 不应重复")
	}

	s1, sh1, err := GenerateSessionToken()
	if err != nil {
		t.Fatalf("生成会话令牌失败: %v", err)
	}
	s2, sh2, err := GenerateSessionToken()
	if err != nil {
		t.Fatalf("第二次生成会话令牌失败: %v", err)
	}
	if len(s1) < 32 || sh1 != HashToken(s1) {
		t.Fatalf("会话令牌或其哈希不符合预期")
	}
	if s1 == s2 || sh1 == sh2 {
		t.Fatalf("两次生成的会话令牌不应重复")
	}
}

func TestMaskAPIKey(t *testing.T) {
	if got := MaskAPIKey("short"); got != "****" {
		t.Fatalf("短密钥掩码错误: got %q, want %q", got, "****")
	}
	if got := MaskAPIKey("  12345678  "); got != "****" {
		t.Fatalf("8 位密钥掩码错误: got %q, want %q", got, "****")
	}
	if got := MaskAPIKey("sk-proj-1234567890abcd"); got != "sk-p****abcd" {
		t.Fatalf("长密钥掩码错误: got %q, want %q", got, "sk-p****abcd")
	}
}

func TestGenerateInviteCode(t *testing.T) {
	const (
		allowedChars = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
		ambiguous    = "0O1I"
		sampleCount  = 200
	)

	seen := make(map[string]struct{}, sampleCount)
	for i := 0; i < sampleCount; i++ {
		code, err := GenerateInviteCode()
		if err != nil {
			t.Fatalf("第 %d 次生成激活码失败: %v", i+1, err)
		}

		// 格式必须为 ASG-XXXX-XXXX-XXXX（总长 18）
		if len(code) != 18 {
			t.Fatalf("激活码长度不符: got %d (%q), want 18", len(code), code)
		}
		parts := strings.Split(code, "-")
		if len(parts) != 4 || parts[0] != "ASG" {
			t.Fatalf("激活码分组格式不符: %q", code)
		}
		for idx := 1; idx < 4; idx++ {
			if len(parts[idx]) != 4 {
				t.Fatalf("激活码第 %d 组长度不为 4: %q", idx, code)
			}
			for _, ch := range parts[idx] {
				if strings.ContainsRune(ambiguous, ch) {
					t.Fatalf("激活码包含易混字符 %q: %q", ch, code)
				}
				if !strings.ContainsRune(allowedChars, ch) {
					t.Fatalf("激活码包含非预期字符 %q: %q", ch, code)
				}
			}
		}

		if _, exists := seen[code]; exists {
			t.Fatalf("生成了重复激活码: %q", code)
		}
		seen[code] = struct{}{}
	}
}
