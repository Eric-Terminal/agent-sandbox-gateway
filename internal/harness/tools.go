package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
)

const (
	ToolSandboxBash       = "sandbox_bash"
	ToolSandboxPython     = "sandbox_python"
	ToolSandboxApplyPatch = "sandbox_apply_patch"
	ToolSandboxReadFile   = "sandbox_read_file"
	ToolSandboxWriteFile  = "sandbox_write_file"
	ToolSandboxExportFile = "sandbox_export_file"
	ToolSandboxAutomation = "sandbox_automation"
)

const (
	sandboxPromptMarker    = "[沙箱运行环境]"
	sandboxEnvPromptMarker = "当前沙箱已注入以下可用环境变量"
)

const sandboxSystemPrompt = `[沙箱运行环境]
你拥有一个持久化的独立 Linux 工作区 (/workspace) 及 7 个内置工具（sandbox_bash、sandbox_python、sandbox_apply_patch、sandbox_read_file、sandbox_write_file、sandbox_export_file、sandbox_automation）。
仅在确实需要运行命令、执行有状态 Python 分析、读写代码、修改文件或导出交付产物时调用沙箱工具；普通问答与闲聊无需调用。
当用户要求定时、周期或在未来某个时间自动执行任务，或查看、暂停、恢复、删除已有定时任务时，请调用 sandbox_automation。
若需向用户提供工作区中生成的网页、图表、图片、Markdown 报告或文件，可使用 sandbox_python 返回的 exported_files 或调用 sandbox_export_file 获取链接，优先将 preview_url 发给用户直接在线隔离预览，并附带 download_url 供下载保存。`

var builtinToolSet = map[string]struct{}{
	ToolSandboxBash:       {},
	ToolSandboxPython:     {},
	ToolSandboxApplyPatch: {},
	ToolSandboxReadFile:   {},
	ToolSandboxWriteFile:  {},
	ToolSandboxExportFile: {},
	ToolSandboxAutomation: {},
}

// IsBuiltinTool 判断工具名是否属于网关内置的 7 个沙箱与自调度工具。
func IsBuiltinTool(name string) bool {
	_, ok := builtinToolSet[name]
	return ok
}

// BuiltinToolDefinitions 返回 7 个标准 OpenAI Function Calling 格式的内置工具定义。
func BuiltinToolDefinitions() []model.ToolDefinition {
	return []model.ToolDefinition{
		{
			Type: "function",
			Function: json.RawMessage(`{
				"name": "sandbox_bash",
				"description": "在隔离 Linux 沙箱的 /workspace 工作区执行 Shell 命令，适用于运行代码、测试、构建或安装依赖。",
				"parameters": {
					"type": "object",
					"properties": {
						"command": {"type": "string", "description": "要执行的 Shell 命令"},
						"workdir": {"type": "string", "description": "可选工作目录，默认为 /workspace 或其子路径"},
						"timeout_ms": {"type": "integer", "description": "命令超时毫秒数，默认 30000，最大 300000"}
					},
					"required": ["command"]
				}
			}`),
		},
		{
			Type: "function",
			Function: json.RawMessage(`{
				"name": "sandbox_python",
				"description": "在沙箱常驻有状态 Python 3 REPL 内核中执行代码，跨步骤与跨轮对话持久保留内存变量、已导入库与 DataFrame；末尾表达式自动求值返回。",
				"parameters": {
					"type": "object",
					"properties": {
						"code": {"type": "string", "description": "要执行的 Python 3 代码"},
						"timeout_ms": {"type": "integer", "description": "执行超时毫秒数，默认 30000，最大 300000"},
						"reset": {"type": "boolean", "description": "是否重置常驻 Python 内核并清空历史变量"}
					},
					"required": ["code"]
				}
			}`),
		},
		{
			Type: "function",
			Function: json.RawMessage(`{
				"name": "sandbox_apply_patch",
				"description": "在沙箱 /workspace 内应用结构化补丁修改文件，兼容 V4A Patch (*** Begin Patch) 与 Unified Diff 格式。",
				"parameters": {
					"type": "object",
					"properties": {
						"patch": {"type": "string", "description": "结构化补丁文本"}
					},
					"required": ["patch"]
				}
			}`),
		},
		{
			Type: "function",
			Function: json.RawMessage(`{
				"name": "sandbox_read_file",
				"description": "按行范围读取沙箱 /workspace 内文本文件内容并附带行号。",
				"parameters": {
					"type": "object",
					"properties": {
						"path": {"type": "string", "description": "相对于 /workspace 的文件路径"},
						"start_line": {"type": "integer", "description": "起始行号（从 1 开始，可选）"},
						"end_line": {"type": "integer", "description": "结束行号（包含该行，可选）"}
					},
					"required": ["path"]
				}
			}`),
		},
		{
			Type: "function",
			Function: json.RawMessage(`{
				"name": "sandbox_write_file",
				"description": "在沙箱 /workspace 内创建或覆盖写入文件，自动创建缺失的父目录。",
				"parameters": {
					"type": "object",
					"properties": {
						"path": {"type": "string", "description": "相对于 /workspace 的文件路径"},
						"content": {"type": "string", "description": "完整的文件文本内容"}
					},
					"required": ["path", "content"]
				}
			}`),
		},
		{
			Type: "function",
			Function: json.RawMessage(`{
				"name": "sandbox_export_file",
				"description": "为沙箱 /workspace 内已生成的产物文件签发短效下载链接，便于以 Markdown 链接或图片语法发给用户。",
				"parameters": {
					"type": "object",
					"properties": {
						"path": {"type": "string", "description": "相对于 /workspace 的导出文件路径"}
					},
					"required": ["path"]
				}
			}`),
		},
		{
			Type: "function",
			Function: json.RawMessage(`{
				"name": "sandbox_automation",
				"description": "创建、查看、暂停、恢复或删除后台定时/预约自启动 Agent 任务，用于在指定时间或 Cron 周期无人值守自动执行任务。",
				"parameters": {
					"type": "object",
					"properties": {
						"action": {"type": "string", "enum": ["create", "list", "pause", "resume", "delete"], "description": "操作类型"},
						"automation_id": {"type": "string", "description": "定时任务 ID（pause、resume、delete 时必填）"},
						"name": {"type": "string", "description": "任务名称（create 时可选，未填时自动截取 prompt 摘要）"},
						"schedule_type": {"type": "string", "enum": ["periodic", "one_time"], "description": "计划类型（create 时必填）"},
						"cron_expression": {"type": "string", "description": "标准 5 段 Cron 表达式（如 0 9 * * *），periodic 时必填，最短触发间隔 5 分钟"},
						"timezone": {"type": "string", "description": "IANA 时区，默认 Asia/Shanghai"},
						"run_at": {"type": "string", "description": "单次预约执行的 RFC3339 时间戳（如 2027-01-01T09:00:00+08:00），one_time 时必填"},
						"prompt": {"type": "string", "description": "到点后交由 AI 自动执行的完整任务描述（create 时必填）"},
						"target_type": {"type": "string", "enum": ["new_session", "existing_session"], "description": "每次执行时新建会话或续接固定会话，默认 new_session"},
						"reuse_current_sandbox": {"type": "boolean", "description": "若当前对话已绑定沙箱，是否让定时任务复用同一 /workspace 工作区，默认 true"},
						"notify_policy": {"type": "string", "enum": ["always", "on_failure", "never"], "description": "执行完成后是否主动消息推送：always（始终推送，默认）、on_failure（仅失败推送）、never（不推送）"}
					},
					"required": ["action"]
				}
			}`),
		},
	}
}

// MergeToolDefinitions 无损合并客户端外部工具与网关内置的 7 个工具并按工具名去重。
func MergeToolDefinitions(clientTools []model.ToolDefinition) []model.ToolDefinition {
	seen := make(map[string]struct{}, len(clientTools)+7)
	merged := make([]model.ToolDefinition, 0, len(clientTools)+7)

	for _, t := range clientTools {
		// 跳过客户端声明的 OpenAI 风格内置 shell / code_interpreter 伪工具（其配置已由网关提取消费，避免原样发给不支持该类型的上游模型）
		tt := strings.TrimSpace(t.Type)
		if strings.EqualFold(tt, "shell") || strings.EqualFold(tt, "code_interpreter") {
			continue
		}
		name := extractToolName(t)
		if name != "" {
			if IsBuiltinTool(name) {
				// 避免客户端同名定义覆盖内置沙箱工具 Schema，统一使用内置权威定义
				continue
			}
			if _, exists := seen[name]; exists {
				continue
			}
			seen[name] = struct{}{}
		}
		merged = append(merged, t)
	}

	for _, bt := range BuiltinToolDefinitions() {
		name := extractToolName(bt)
		if _, exists := seen[name]; exists {
			continue
		}
		seen[name] = struct{}{}
		merged = append(merged, bt)
	}
	return merged
}

func extractToolName(t model.ToolDefinition) string {
	var fn struct {
		Name string `json:"name"`
	}
	if len(t.Function) > 0 && json.Unmarshal(t.Function, &fn) == nil {
		return strings.TrimSpace(fn.Name)
	}
	return ""
}

// buildSandboxEnvHint 构造仅包含变量名的安全提示句（严禁拼入任何明文值）。
func buildSandboxEnvHint(envKeys []string) string {
	return sandboxEnvPromptMarker + "（仅列出变量名，可在命令或脚本中直接通过环境变量读取）：" + strings.Join(envKeys, ", ")
}

// buildSandboxSystemPrompt 组装沙箱运行环境说明，并在存在可用环境变量时仅追加变量名列表。
func buildSandboxSystemPrompt(envKeys []string) string {
	if len(envKeys) == 0 {
		return sandboxSystemPrompt
	}
	return sandboxSystemPrompt + "\n" + buildSandboxEnvHint(envKeys)
}

// InjectSandboxSystemPrompt 在不破坏客户端原有 system/developer 提示的前提下，安全附加极简沙箱环境说明；
// 若提供了已注入的环境变量名列表，仅向大模型提示变量名，绝不暴露任何明文值。
func InjectSandboxSystemPrompt(msgs []model.ChatMessage, envKeys ...string) []model.ChatMessage {
	out := make([]model.ChatMessage, len(msgs))
	copy(out, msgs)

	prompt := buildSandboxSystemPrompt(envKeys)
	for i := range out {
		if out[i].Role == "system" || out[i].Role == "developer" {
			existing := extractCanonicalText(out[i].Content)
			if strings.Contains(existing, sandboxPromptMarker) {
				if len(envKeys) > 0 && !strings.Contains(existing, sandboxEnvPromptMarker) {
					out[i].Content = appendTextToRawContent(out[i].Content, "\n"+buildSandboxEnvHint(envKeys))
				}
				return out
			}
			out[i].Content = appendTextToRawContent(out[i].Content, "\n\n"+prompt)
			return out
		}
	}

	sysMsg := model.ChatMessage{
		Role:    "system",
		Content: mustJSONString(prompt),
	}
	return append([]model.ChatMessage{sysMsg}, out...)
}

func appendTextToRawContent(raw json.RawMessage, suffix string) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return mustJSONString(strings.TrimSpace(suffix))
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return mustJSONString(s + suffix)
	}
	var parts []json.RawMessage
	if err := json.Unmarshal(raw, &parts); err == nil {
		item, _ := json.Marshal(map[string]string{
			"type": "text",
			"text": strings.TrimSpace(suffix),
		})
		parts = append(parts, item)
		if b, err := json.Marshal(parts); err == nil {
			return b
		}
	}
	return raw
}

func mustJSONString(s string) json.RawMessage {
	b, _ := json.Marshal(s)
	return b
}

// executeBuiltinTool 在指定沙箱内分发执行单个内置工具，返回喂给模型的工具输出以及给用户直播的简短摘要。
func (s *Server) executeBuiltinTool(ctx context.Context, sandboxID string, publicBaseURL string, sandboxEnv []string, tc model.ToolCall) (output string, summary string) {
	rawArgs := strings.TrimSpace(tc.Function.Arguments)
	if rawArgs == "" {
		rawArgs = "{}"
	}

	switch tc.Function.Name {
	case ToolSandboxBash:
		var args struct {
			Command   string `json:"command"`
			WorkDir   string `json:"workdir"`
			TimeoutMS int    `json:"timeout_ms"`
		}
		if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
			return toolErrorJSON("解析 sandbox_bash 参数失败: " + err.Error()), "参数解析失败"
		}
		if strings.TrimSpace(args.Command) == "" {
			return toolErrorJSON("参数 command 不能为空"), "缺少 command 参数"
		}
		timeoutMS := args.TimeoutMS
		if timeoutMS <= 0 {
			timeoutMS = s.cfg.Harness.DefaultCmdTimeoutMS
		}
		if timeoutMS > s.cfg.Harness.MaxCmdTimeoutMS {
			timeoutMS = s.cfg.Harness.MaxCmdTimeoutMS
		}
		res, err := s.sbx.Exec(ctx, sandboxID, sandbox.ExecRequest{
			Command:   args.Command,
			WorkDir:   args.WorkDir,
			TimeoutMS: timeoutMS,
			Env:       sandboxEnv,
		})
		if err != nil {
			return toolErrorJSON("执行命令失败: " + err.Error()), "执行出错"
		}
		// 防止极端输出挤爆上下文窗口，对 stdout/stderr 做头尾截断保护
		maxPerStream := s.cfg.Harness.MaxToolOutputBytes / 2
		if maxPerStream < 2048 {
			maxPerStream = 2048
		}
		stdout, t1 := truncateHeadTail(res.Stdout, maxPerStream)
		stderr, t2 := truncateHeadTail(res.Stderr, maxPerStream)
		resCopy := *res
		resCopy.Stdout = stdout
		resCopy.Stderr = stderr
		resCopy.Truncated = res.Truncated || t1 || t2

		encoded, _ := json.Marshal(resCopy)
		if resCopy.TimedOut {
			return string(encoded), fmt.Sprintf("命令超时（%dms）", resCopy.DurationMS)
		}
		return string(encoded), fmt.Sprintf("退出码 %d（%dms）", resCopy.ExitCode, resCopy.DurationMS)

	case ToolSandboxPython:
		var args struct {
			Code      string `json:"code"`
			TimeoutMS int    `json:"timeout_ms"`
			Reset     bool   `json:"reset"`
		}
		if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
			return toolErrorJSON("解析 sandbox_python 参数失败: " + err.Error()), "参数解析失败"
		}
		if strings.TrimSpace(args.Code) == "" {
			return toolErrorJSON("参数 code 不能为空"), "缺少 code 参数"
		}
		timeoutMS := args.TimeoutMS
		if timeoutMS <= 0 {
			timeoutMS = s.cfg.Harness.DefaultCmdTimeoutMS
		}
		if timeoutMS > s.cfg.Harness.MaxCmdTimeoutMS {
			timeoutMS = s.cfg.Harness.MaxCmdTimeoutMS
		}
		res, err := s.sbx.ExecPython(ctx, sandboxID, sandbox.PythonExecRequest{
			Code:      args.Code,
			TimeoutMS: timeoutMS,
			Env:       sandboxEnv,
			ResetREPL: args.Reset,
		})
		if err != nil {
			return toolErrorJSON("执行 Python 代码失败: " + err.Error()), "执行出错"
		}

		maxPerStream := s.cfg.Harness.MaxToolOutputBytes / 2
		if maxPerStream < 2048 {
			maxPerStream = 2048
		}
		stdout, t1 := truncateHeadTail(res.Stdout, maxPerStream)
		stderr, t2 := truncateHeadTail(res.Stderr, maxPerStream)
		resultRepr, t3 := truncateHeadTail(res.ResultRepr, maxPerStream)
		errorText, t4 := truncateHeadTail(res.ErrorText, maxPerStream)

		type exportedFileItem struct {
			Path        string `json:"path"`
			URL         string `json:"url"`
			PreviewURL  string `json:"preview_url"`
			DownloadURL string `json:"download_url"`
		}
		var exportedFiles []exportedFileItem
		if len(res.CreatedFiles) > 0 {
			ttl := time.Duration(s.cfg.Harness.ArtifactTTLSeconds) * time.Second
			expiresAt := time.Now().Add(ttl)
			exportedFiles = make([]exportedFileItem, 0, len(res.CreatedFiles))
			for _, rawPath := range res.CreatedFiles {
				cleanRel, pathErr := normalizeArtifactRelPath(rawPath)
				if pathErr != nil {
					continue
				}
				token := s.vault.SignArtifact(sandboxID, cleanRel, expiresAt)
				rawURL := buildArtifactDownloadURL(publicBaseURL, token, cleanRel)
				exportedFiles = append(exportedFiles, exportedFileItem{
					Path:        cleanRel,
					URL:         rawURL,
					PreviewURL:  buildArtifactPreviewURL(publicBaseURL, token, cleanRel),
					DownloadURL: rawURL + "?download=1",
				})
			}
		}

		outPayload := struct {
			Stdout        string             `json:"stdout"`
			Stderr        string             `json:"stderr"`
			ResultRepr    string             `json:"result_repr,omitempty"`
			ErrorText     string             `json:"error_text,omitempty"`
			CreatedFiles  []string           `json:"created_files,omitempty"`
			ExportedFiles []exportedFileItem `json:"exported_files,omitempty"`
			TimedOut      bool               `json:"timed_out"`
			Truncated     bool               `json:"truncated"`
			DurationMS    int64              `json:"duration_ms"`
		}{
			Stdout:        stdout,
			Stderr:        stderr,
			ResultRepr:    resultRepr,
			ErrorText:     errorText,
			CreatedFiles:  res.CreatedFiles,
			ExportedFiles: exportedFiles,
			TimedOut:      res.TimedOut,
			Truncated:     res.Truncated || t1 || t2 || t3 || t4,
			DurationMS:    res.DurationMS,
		}
		encoded, _ := json.Marshal(outPayload)
		if outPayload.TimedOut {
			return string(encoded), fmt.Sprintf("Python 执行超时（%dms）", outPayload.DurationMS)
		}
		if outPayload.ErrorText != "" {
			return string(encoded), fmt.Sprintf("Python 抛出异常（%dms）", outPayload.DurationMS)
		}
		if len(exportedFiles) > 0 {
			return string(encoded), fmt.Sprintf("执行成功，生成 %d 个产物文件（%dms）", len(exportedFiles), outPayload.DurationMS)
		}
		return string(encoded), fmt.Sprintf("执行成功（%dms）", outPayload.DurationMS)

	case ToolSandboxApplyPatch:
		var args struct {
			Patch string `json:"patch"`
		}
		if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
			return toolErrorJSON("解析 sandbox_apply_patch 参数失败: " + err.Error()), "参数解析失败"
		}
		if strings.TrimSpace(args.Patch) == "" {
			return toolErrorJSON("参数 patch 不能为空"), "缺少 patch 参数"
		}
		msg, err := s.sbx.ApplyPatch(ctx, sandboxID, args.Patch)
		if err != nil {
			return toolErrorJSON("应用补丁失败: " + err.Error()), "补丁应用失败"
		}
		out, _ := truncateHeadTail(msg, s.cfg.Harness.MaxToolOutputBytes)
		return out, "补丁已应用"

	case ToolSandboxReadFile:
		var args struct {
			Path      string `json:"path"`
			StartLine int    `json:"start_line"`
			EndLine   int    `json:"end_line"`
		}
		if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
			return toolErrorJSON("解析 sandbox_read_file 参数失败: " + err.Error()), "参数解析失败"
		}
		if strings.TrimSpace(args.Path) == "" {
			return toolErrorJSON("参数 path 不能为空"), "缺少 path 参数"
		}
		content, err := s.sbx.ReadFile(ctx, sandboxID, args.Path, args.StartLine, args.EndLine)
		if err != nil {
			return toolErrorJSON("读取文件失败: " + err.Error()), "读取失败"
		}
		content, _ = truncateHeadTail(content, s.cfg.Harness.MaxToolOutputBytes)
		return content, fmt.Sprintf("已读取 %s", args.Path)

	case ToolSandboxWriteFile:
		var args struct {
			Path    string `json:"path"`
			Content string `json:"content"`
		}
		if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
			return toolErrorJSON("解析 sandbox_write_file 参数失败: " + err.Error()), "参数解析失败"
		}
		if strings.TrimSpace(args.Path) == "" {
			return toolErrorJSON("参数 path 不能为空"), "缺少 path 参数"
		}
		if err := s.sbx.WriteFile(ctx, sandboxID, args.Path, args.Content); err != nil {
			return toolErrorJSON("写入文件失败: " + err.Error()), "写入失败"
		}
		resp, _ := json.Marshal(map[string]any{
			"status":        "ok",
			"path":          args.Path,
			"bytes_written": len(args.Content),
		})
		return string(resp), fmt.Sprintf("已写入 %s（%d 字节）", args.Path, len(args.Content))

	case ToolSandboxExportFile:
		var args struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
			return toolErrorJSON("解析 sandbox_export_file 参数失败: " + err.Error()), "参数解析失败"
		}
		cleanRel, err := normalizeArtifactRelPath(args.Path)
		if err != nil {
			return toolErrorJSON(err.Error()), "导出路径非法"
		}
		_, size, err := s.sbx.ResolveSafeArtifactPath(ctx, sandboxID, cleanRel)
		if err != nil {
			return toolErrorJSON("导出文件校验失败: " + err.Error()), "文件不存在或越界"
		}

		ttl := time.Duration(s.cfg.Harness.ArtifactTTLSeconds) * time.Second
		token := s.vault.SignArtifact(sandboxID, cleanRel, time.Now().Add(ttl))
		rawURL := buildArtifactDownloadURL(publicBaseURL, token, cleanRel)
		previewURL := buildArtifactPreviewURL(publicBaseURL, token, cleanRel)
		downloadURL := rawURL + "?download=1"

		resp, _ := json.Marshal(map[string]any{
			"status":             "ok",
			"path":               cleanRel,
			"size_bytes":         size,
			"url":                rawURL,
			"preview_url":        previewURL,
			"download_url":       downloadURL,
			"expires_in_seconds": s.cfg.Harness.ArtifactTTLSeconds,
			"hint":               "网页、交互式图表、图片、Markdown 报告或代码文件可优先将 preview_url 发给用户直接点开在线预览，并提供 download_url 供下载保存。",
		})
		return string(resp), fmt.Sprintf("已生成导出链接 %s", cleanRel)

	default:
		return toolErrorJSON("未知的内置工具: " + tc.Function.Name), "未知工具"
	}
}

func toolErrorJSON(msg string) string {
	b, _ := json.Marshal(map[string]string{"error": msg})
	return string(b)
}

// normalizeArtifactRelPath 将模型传入的文件路径规范为相对于 /workspace 的安全 POSIX 路径。
func normalizeArtifactRelPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", fmt.Errorf("导出文件路径不能为空")
	}
	if strings.Contains(p, "\\") || strings.ContainsRune(p, 0) {
		return "", sandbox.ErrPathEscape
	}
	// 兼容模型习惯书写 /workspace/foo.png 或 ./foo.png
	if p == "/workspace" {
		return "", fmt.Errorf("导出路径必须指向具体文件而非根目录")
	}
	if strings.HasPrefix(p, "/workspace/") {
		p = strings.TrimPrefix(p, "/workspace/")
	}
	p = strings.TrimPrefix(p, "/")
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == "" || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", sandbox.ErrPathEscape
	}
	return cleaned, nil
}

// buildArtifactDownloadURL 逐段转义相对路径并拼接完整短效签名下载 URL，保留路径分隔符 '/'。
func buildArtifactDownloadURL(publicBaseURL, token, cleanRelPath string) string {
	return buildSignedArtifactRouteURL(publicBaseURL, "/artifacts/", token, cleanRelPath)
}

// buildArtifactPreviewURL 逐段转义相对路径并拼接完整短效签名在线隔离预览 URL。
func buildArtifactPreviewURL(publicBaseURL, token, cleanRelPath string) string {
	return buildSignedArtifactRouteURL(publicBaseURL, "/preview/", token, cleanRelPath)
}

func buildSignedArtifactRouteURL(publicBaseURL, routePrefix, token, cleanRelPath string) string {
	segs := strings.Split(cleanRelPath, "/")
	for i, seg := range segs {
		segs[i] = url.PathEscape(seg)
	}
	base := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
	return base + routePrefix + url.PathEscape(token) + "/" + strings.Join(segs, "/")
}

// truncateHeadTail 对超出上限的大文本按 UTF-8 字符边界做头尾保留截断。
func truncateHeadTail(s string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s, false
	}
	const notice = "\n...[输出过长已自动截断，中间部分省略]...\n"
	if maxBytes <= len(notice)+32 {
		return trimRightUTF8(s, maxBytes), true
	}
	half := (maxBytes - len(notice)) / 2
	head := trimRightUTF8(s, half)
	tail := trimLeftUTF8(s, half)
	return head + notice + tail, true
}

func trimRightUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func trimLeftUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}
