// Package envutil 提供沙箱自定义环境变量的名称合法性校验、高危系统变量黑名单拦截与优先级合并逻辑。
package envutil

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	MaxEnvVarsPerSandbox = 64
	MaxEnvKeyLen         = 128
	MaxEnvValueBytes     = 16 * 1024
)

var (
	ErrInvalidEnvKey   = errors.New("环境变量名不合法")
	ErrReservedEnvKey  = errors.New("禁止覆盖受保护的系统或网络代理环境变量")
	ErrInvalidEnvValue = errors.New("环境变量值不合法")
	ErrTooManyEnvVars  = errors.New("环境变量数量超过上限")
)

// reservedUpperKeys 列出严禁用户或外部请求篡改的系统级环境变量（统一按大写比对，阻断大小写绕过）。
// 包含：七层出站代理锁、动态链接器预加载劫持变量、Shell 启动钩子与容器核心身份路径。
var reservedUpperKeys = map[string]struct{}{
	"HTTP_PROXY":        {},
	"HTTPS_PROXY":       {},
	"ALL_PROXY":         {},
	"NO_PROXY":          {},
	"FTP_PROXY":         {},
	"PATH":              {},
	"HOME":              {},
	"USER":              {},
	"LOGNAME":           {},
	"UID":               {},
	"EUID":              {},
	"GID":               {},
	"PWD":               {},
	"SHELL":             {},
	"IFS":               {},
	"ENV":               {},
	"BASH_ENV":          {},
	"PROMPT_COMMAND":    {},
	"SHELLOPTS":         {},
	"BASHOPTS":          {},
	"PS4":               {},
	"CDPATH":            {},
	"GLOBIGNORE":        {},
	"LD_PRELOAD":        {},
	"LD_LIBRARY_PATH":   {},
	"LD_AUDIT":          {},
	"LD_DEBUG":          {},
	"LD_DEBUG_OUTPUT":   {},
	"LD_PROFILE":        {},
	"LD_ORIGIN_PATH":    {},
	"LD_USE_LOAD_BIAS":  {},
	"LD_DYNAMIC_WEAK":   {},
	"GCONV_PATH":        {},
	"GETCONF_DIR":       {},
	"HOSTALIASES":       {},
	"LOCALDOMAIN":       {},
	"LOCPATH":           {},
	"MALLOC_TRACE":      {},
	"NIS_PATH":          {},
	"NLSPATH":           {},
	"RESOLV_HOST_CONF":  {},
	"RES_OPTIONS":       {},
	"TMPDIR":            {},
	"TZDIR":             {},
	"DYLD_INSERT_LIBRARIES": {},
	"DYLD_LIBRARY_PATH":     {},
}

// ValidateKey 校验 POSIX 环境变量名语法并阻断高危保留名及 LD_*/DYLD_* 前缀。
func ValidateKey(key string) error {
	if key == "" {
		return fmt.Errorf("%w: 变量名不能为空", ErrInvalidEnvKey)
	}
	if len(key) > MaxEnvKeyLen {
		return fmt.Errorf("%w: 变量名 %q 长度超过 %d 字符上限", ErrInvalidEnvKey, key, MaxEnvKeyLen)
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 {
			if !isAlpha && c != '_' {
				return fmt.Errorf("%w: 变量名 %q 必须以字母或下划线开头", ErrInvalidEnvKey, key)
			}
		} else if !isAlpha && !isDigit && c != '_' {
			return fmt.Errorf("%w: 变量名 %q 仅允许包含字母、数字与下划线", ErrInvalidEnvKey, key)
		}
	}

	upper := strings.ToUpper(key)
	if _, blocked := reservedUpperKeys[upper]; blocked {
		return fmt.Errorf("%w: %s", ErrReservedEnvKey, key)
	}
	if strings.HasPrefix(upper, "LD_") || strings.HasPrefix(upper, "DYLD_") || strings.HasPrefix(upper, "BASH_FUNC_") {
		return fmt.Errorf("%w: %s", ErrReservedEnvKey, key)
	}
	return nil
}

// ValidateValue 校验环境变量值不包含 NUL 字节且不超过体积上限。
func ValidateValue(val string) error {
	if strings.IndexByte(val, 0) >= 0 {
		return fmt.Errorf("%w: 变量值不能包含空字节 (NUL)", ErrInvalidEnvValue)
	}
	if len(val) > MaxEnvValueBytes {
		return fmt.Errorf("%w: 单个变量值长度超过 %d 字节上限", ErrInvalidEnvValue, MaxEnvValueBytes)
	}
	return nil
}

// ValidateMap 对整组环境变量执行键值合法性与总数量校验，返回去首尾空白键名后的干净拷贝。
func ValidateMap(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > MaxEnvVarsPerSandbox {
		return nil, fmt.Errorf("%w: 当前 %d 个，最多允许 %d 个", ErrTooManyEnvVars, len(in), MaxEnvVarsPerSandbox)
	}
	out := make(map[string]string, len(in))
	for rawK, v := range in {
		k := strings.TrimSpace(rawK)
		if err := ValidateKey(k); err != nil {
			return nil, err
		}
		if err := ValidateValue(v); err != nil {
			return nil, fmt.Errorf("变量 %s: %w", k, err)
		}
		if _, dup := out[k]; dup && rawK != k {
			return nil, fmt.Errorf("%w: 变量名 %q 重复", ErrInvalidEnvKey, k)
		}
		out[k] = v
	}
	return out, nil
}

// Merge 按「请求参数优先覆盖 Web 控制台预设」合并环境变量，返回排序后的 KEY=VALUE 列表与仅变量名列表。
func Merge(webDefaults, reqOverrides map[string]string) (envPairs []string, sortedKeys []string, err error) {
	merged := make(map[string]string, len(webDefaults)+len(reqOverrides))
	for k, v := range webDefaults {
		if err := ValidateKey(k); err != nil {
			continue
		}
		if err := ValidateValue(v); err != nil {
			continue
		}
		merged[k] = v
	}
	if len(reqOverrides) > 0 {
		cleanReq, err := ValidateMap(reqOverrides)
		if err != nil {
			return nil, nil, err
		}
		for k, v := range cleanReq {
			merged[k] = v
		}
	}
	if len(merged) > MaxEnvVarsPerSandbox {
		return nil, nil, fmt.Errorf("%w: 合并后共 %d 个，最多允许 %d 个", ErrTooManyEnvVars, len(merged), MaxEnvVarsPerSandbox)
	}
	if len(merged) == 0 {
		return nil, nil, nil
	}

	sortedKeys = make([]string, 0, len(merged))
	for k := range merged {
		sortedKeys = append(sortedKeys, k)
	}
	sort.Strings(sortedKeys)

	envPairs = make([]string, 0, len(sortedKeys))
	for _, k := range sortedKeys {
		envPairs = append(envPairs, k+"="+merged[k])
	}
	return envPairs, sortedKeys, nil
}

// MaskValue 为任意长度的环境变量值生成安全的脱敏掩码（不暴露短值明文）。
func MaskValue(val string) string {
	if val == "" {
		return "(空)"
	}
	if len(val) <= 6 {
		return "••••••"
	}
	return val[:2] + "••••" + val[len(val)-2:]
}
