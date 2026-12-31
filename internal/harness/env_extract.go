package harness

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/envutil"
)

// resolvedSandboxEnv 封装本次请求解析并合并后的沙箱环境变量视图。
type resolvedSandboxEnv struct {
	// EnvPairs 为排序后的 "KEY=VALUE" 列表，仅用于沙箱命令执行注入，严禁进入发给大模型的 Prompt。
	EnvPairs []string
	// SortedKeys 为排序后的变量名列表，仅用于向大模型提示可用变量名。
	SortedKeys []string
}

// envResolveError 表示环境变量提取、校验或加载持久化配置失败时返回给客户端的结构化错误。
type envResolveError struct {
	Status  int
	Type    string
	Code    string
	Message string
}

// resolveRequestSandboxEnv 提取请求级多来源环境变量，与用户在 Web 控制台预设的加密持久化变量按优先级合并，
// 同时从 rawMap 中彻底剥离网关私有扩展字段（sandbox_env、environment），防止泄露给上游大模型接口。
func (s *Server) resolveRequestSandboxEnv(
	ctx context.Context,
	userID int64,
	r *http.Request,
	rawMap map[string]json.RawMessage,
) (resolvedSandboxEnv, *envResolveError) {
	return s.resolveRequestSandboxEnvWithAgent(ctx, userID, r, rawMap, nil)
}

// resolveRequestSandboxEnvWithAgent 按优先级「请求级 env > Agent 预设 env > Web 全局 env」合并沙箱环境变量，
// 并从 rawMap 中剥离网关私有扩展字段，严禁明文值泄露给上游大模型接口。
func (s *Server) resolveRequestSandboxEnvWithAgent(
	ctx context.Context,
	userID int64,
	r *http.Request,
	rawMap map[string]json.RawMessage,
	agentEnv map[string]string,
) (resolvedSandboxEnv, *envResolveError) {
	reqOverrides, err := extractRequestSandboxEnv(r, rawMap)
	if err != nil {
		return resolvedSandboxEnv{}, &envResolveError{
			Status:  http.StatusBadRequest,
			Type:    "invalid_request_error",
			Code:    "invalid_sandbox_env",
			Message: err.Error(),
		}
	}

	storedEnvs, err := s.repo.ListUserSandboxEnvs(ctx, userID)
	if err != nil {
		return resolvedSandboxEnv{}, &envResolveError{
			Status:  http.StatusInternalServerError,
			Type:    "server_error",
			Code:    "load_sandbox_env_failed",
			Message: "读取用户预设沙箱环境变量失败: " + err.Error(),
		}
	}

	var baseDefaults map[string]string
	if len(storedEnvs) > 0 || len(agentEnv) > 0 {
		baseDefaults = make(map[string]string, len(storedEnvs)+len(agentEnv))
		for _, item := range storedEnvs {
			plainVal, decErr := s.vault.DecryptString(item.EncryptedValue)
			if decErr != nil {
				return resolvedSandboxEnv{}, &envResolveError{
					Status:  http.StatusInternalServerError,
					Type:    "server_error",
					Code:    "decrypt_sandbox_env_failed",
					Message: fmt.Sprintf("解密预设沙箱环境变量 %q 失败: %v", item.Key, decErr),
				}
			}
			baseDefaults[item.Key] = plainVal
		}
		// Agent 级环境变量覆盖 Web 全局预设，低于请求级显式参数
		for k, v := range agentEnv {
			baseDefaults[k] = v
		}
	}

	envPairs, sortedKeys, err := envutil.Merge(baseDefaults, reqOverrides)
	if err != nil {
		return resolvedSandboxEnv{}, &envResolveError{
			Status:  http.StatusBadRequest,
			Type:    "invalid_request_error",
			Code:    "invalid_sandbox_env",
			Message: err.Error(),
		}
	}

	return resolvedSandboxEnv{
		EnvPairs:   envPairs,
		SortedKeys: sortedKeys,
	}, nil
}

// extractRequestSandboxEnv 按优先级从低到高提取当次请求的沙箱环境变量，并从 rawMap 中剥离网关私有扩展字段：
//  1. HTTP 请求头 X-Sandbox-Env（支持原始 JSON 或 Base64/RawURLEncoding 编码的 JSON 对象）
//  2. tools[] 中 OpenAI 风格 {"type": "shell", "environment": {"env"|"variables": {...}}}
//  3. 请求体顶层 "environment": {"env"|"variables": {...}}
//  4. 请求体顶层 "sandbox_env": {"KEY": "VAL"}（最高优先级）
func extractRequestSandboxEnv(r *http.Request, rawMap map[string]json.RawMessage) (map[string]string, error) {
	if rawMap != nil {
		// 无论后续校验是否失败，先确保退出前已剥离网关私有字段，杜绝发往上游模型接口
		defer func() {
			delete(rawMap, "sandbox_env")
			delete(rawMap, "environment")
		}()
	}

	merged := make(map[string]string)
	applyLayer := func(layer map[string]string) error {
		if len(layer) == 0 {
			return nil
		}
		// 逐层先校验键名、黑名单与值合法性，防止低优先级中夹带非法键或控制字符被静默覆盖绕过
		clean, err := envutil.ValidateMap(layer)
		if err != nil {
			return err
		}
		for k, v := range clean {
			merged[k] = v
		}
		return nil
	}

	// 1. 请求头 X-Sandbox-Env
	if r != nil {
		headerEnv, err := parseHeaderSandboxEnv(r.Header.Get("X-Sandbox-Env"))
		if err != nil {
			return nil, err
		}
		if err := applyLayer(headerEnv); err != nil {
			return nil, err
		}
	}

	if rawMap != nil {
		// 2. tools[] 中的 shell 工具环境声明
		if rawTools, ok := rawMap["tools"]; ok {
			shellEnv, err := parseShellToolsEnv(rawTools)
			if err != nil {
				return nil, err
			}
			if err := applyLayer(shellEnv); err != nil {
				return nil, err
			}
		}

		// 3. 顶层 environment 字段（兼容 OpenAI Responses / Agents API 风格）
		if rawEnv, ok := rawMap["environment"]; ok {
			envObj, err := parseEnvironmentObjectEnv(rawEnv, "environment")
			if err != nil {
				return nil, err
			}
			if err := applyLayer(envObj); err != nil {
				return nil, err
			}
		}

		// 4. 顶层 sandbox_env 字段（最高优先级）
		if rawSandboxEnv, ok := rawMap["sandbox_env"]; ok {
			directEnv, err := parseStrictStringMap(rawSandboxEnv, "sandbox_env")
			if err != nil {
				return nil, err
			}
			if err := applyLayer(directEnv); err != nil {
				return nil, err
			}
		}
	}

	if len(merged) == 0 {
		return nil, nil
	}
	return envutil.ValidateMap(merged)
}

// parseHeaderSandboxEnv 解析 X-Sandbox-Env 请求头，兼容原始 JSON 对象字符串及标准/URL Base64 编码。
func parseHeaderSandboxEnv(headerVal string) (map[string]string, error) {
	trimmed := strings.TrimSpace(headerVal)
	if trimmed == "" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "{") {
		return parseStrictStringMap(json.RawMessage(trimmed), "请求头 X-Sandbox-Env")
	}

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		decoded, err := enc.DecodeString(trimmed)
		if err != nil {
			continue
		}
		decTrimmed := bytes.TrimSpace(decoded)
		if bytes.HasPrefix(decTrimmed, []byte("{")) {
			return parseStrictStringMap(json.RawMessage(decTrimmed), "请求头 X-Sandbox-Env")
		}
		return nil, fmt.Errorf("请求头 X-Sandbox-Env 解码后必须为 JSON 对象（键值对均为字符串）")
	}
	return nil, fmt.Errorf("请求头 X-Sandbox-Env 格式错误，请提供 JSON 对象或 Base64 编码的 JSON 对象")
}

// parseShellToolsEnv 提取 tools[] 中 type=="shell" 的 OpenAI 风格环境声明中的环境变量。
func parseShellToolsEnv(rawTools json.RawMessage) (map[string]string, error) {
	trimmed := bytes.TrimSpace(rawTools)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(trimmed, &items); err != nil {
		// 非数组格式交由外层请求结构体解析处理
		return nil, nil
	}
	var out map[string]string
	for _, item := range items {
		var probe struct {
			Type        string          `json:"type"`
			Environment json.RawMessage `json:"environment"`
		}
		if err := json.Unmarshal(item, &probe); err != nil {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(probe.Type), "shell") {
			continue
		}
		if len(bytes.TrimSpace(probe.Environment)) == 0 {
			continue
		}
		envMap, err := parseEnvironmentObjectEnv(probe.Environment, "tools[].environment")
		if err != nil {
			return nil, err
		}
		if len(envMap) > 0 {
			if out == nil {
				out = make(map[string]string, len(envMap))
			}
			for k, v := range envMap {
				out[k] = v
			}
		}
	}
	return out, nil
}

// parseEnvironmentObjectEnv 从 environment 对象中提取 env 与 variables 子对象（variables 优先于 env）。
func parseEnvironmentObjectEnv(raw json.RawMessage, fieldName string) (map[string]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] != '{' {
		return nil, fmt.Errorf("%s 必须为 JSON 对象", fieldName)
	}

	var obj struct {
		Env       json.RawMessage `json:"env"`
		Variables json.RawMessage `json:"variables"`
	}
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, fmt.Errorf("解析 %s 失败: %v", fieldName, err)
	}

	envMap, err := parseStrictStringMap(obj.Env, fieldName+".env")
	if err != nil {
		return nil, err
	}
	varsMap, err := parseStrictStringMap(obj.Variables, fieldName+".variables")
	if err != nil {
		return nil, err
	}

	if len(envMap) == 0 && len(varsMap) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(envMap)+len(varsMap))
	for k, v := range envMap {
		out[k] = v
	}
	for k, v := range varsMap {
		out[k] = v
	}
	return out, nil
}

// parseStrictStringMap 严格解析 JSON 对象为 map[string]string，拒绝任何非字符串值（包含 null、数字、布尔与嵌套对象）。
func parseStrictStringMap(raw json.RawMessage, fieldName string) (map[string]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] != '{' {
		return nil, fmt.Errorf("%s 必须为 JSON 对象（键值均须为字符串）", fieldName)
	}

	var rawObj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &rawObj); err != nil {
		return nil, fmt.Errorf("解析 %s JSON 对象失败: %v", fieldName, err)
	}
	if len(rawObj) == 0 {
		return nil, nil
	}

	out := make(map[string]string, len(rawObj))
	for k, vRaw := range rawObj {
		vTrim := bytes.TrimSpace(vRaw)
		// 显式校验首字符为 '"'，防止 Go json.Unmarshal 将 JSON null 静默反序列化为空字符串
		if len(vTrim) == 0 || vTrim[0] != '"' {
			return nil, fmt.Errorf("%s 中的环境变量 %q 值必须为字符串类型", fieldName, k)
		}
		var s string
		if err := json.Unmarshal(vTrim, &s); err != nil {
			return nil, fmt.Errorf("%s 中的环境变量 %q 值必须为字符串类型", fieldName, k)
		}
		out[k] = s
	}
	return out, nil
}
