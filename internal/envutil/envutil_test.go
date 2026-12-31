package envutil

import (
	"errors"
	"strings"
	"testing"
)

func TestValidateKeyAndReservedBlacklist(t *testing.T) {
	validKeys := []string{"GITHUB_TOKEN", "API_URL_2", "_PRIVATE_FLAG", "my_var_1"}
	for _, k := range validKeys {
		if err := ValidateKey(k); err != nil {
			t.Fatalf("期望合法变量名 %q 通过校验，实际报错: %v", k, err)
		}
	}

	reservedKeys := []string{
		"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "ALL_PROXY",
		"PATH", "HOME", "LD_PRELOAD", "ld_library_path", "LD_CUSTOM_HOOK",
		"DYLD_INSERT_LIBRARIES", "BASH_ENV", "PROMPT_COMMAND", "BASH_FUNC_foo",
	}
	for _, k := range reservedKeys {
		err := ValidateKey(k)
		if !errors.Is(err, ErrReservedEnvKey) {
			t.Fatalf("期望保留变量名 %q 被 ErrReservedEnvKey 拦截，实际返回: %v", k, err)
		}
	}

	invalidSyntax := []string{"", "123_VAR", "FOO-BAR", "FOO=BAR", "FOO BAR", strings.Repeat("A", MaxEnvKeyLen+1)}
	for _, k := range invalidSyntax {
		err := ValidateKey(k)
		if !errors.Is(err, ErrInvalidEnvKey) {
			t.Fatalf("期望非法语法变量名 %q 被 ErrInvalidEnvKey 拦截，实际返回: %v", k, err)
		}
	}
}

func TestValidateValueAndMergePrecedence(t *testing.T) {
	if err := ValidateValue("bad\x00value"); !errors.Is(err, ErrInvalidEnvValue) {
		t.Fatalf("期望含 NUL 字节的值被拒绝，实际返回: %v", err)
	}

	webEnvs := map[string]string{
		"SHARED_KEY": "from_web",
		"WEB_ONLY":   "web_val",
	}
	reqEnvs := map[string]string{
		"SHARED_KEY": "from_request",
		"REQ_ONLY":   "req_val",
	}

	pairs, keys, err := Merge(webEnvs, reqEnvs)
	if err != nil {
		t.Fatalf("Merge 失败: %v", err)
	}
	expectedKeys := []string{"REQ_ONLY", "SHARED_KEY", "WEB_ONLY"}
	if strings.Join(keys, ",") != strings.Join(expectedKeys, ",") {
		t.Fatalf("排序键列表不符: got=%v want=%v", keys, expectedKeys)
	}
	expectedPairs := []string{"REQ_ONLY=req_val", "SHARED_KEY=from_request", "WEB_ONLY=web_val"}
	if strings.Join(pairs, "|") != strings.Join(expectedPairs, "|") {
		t.Fatalf("合并优先级不符: got=%v want=%v", pairs, expectedPairs)
	}
}
