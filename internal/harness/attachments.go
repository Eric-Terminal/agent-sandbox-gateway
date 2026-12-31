package harness

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

// requestMetaExtensions 保存从请求体顶层剥离出的网关/Agents 扩展控制字段。
type requestMetaExtensions struct {
	AgentID    string
	FileIDs    []string
	Background bool
}

// extractRequestMetaExtensions 提取并从 rawMap 中彻底剥离 agent_id、file_ids、background，防止透传给上游报错。
func extractRequestMetaExtensions(rawMap map[string]json.RawMessage) (requestMetaExtensions, error) {
	var ext requestMetaExtensions
	if rawMap == nil {
		return ext, nil
	}
	defer func() {
		delete(rawMap, "agent_id")
		delete(rawMap, "file_ids")
		delete(rawMap, "background")
	}()

	if raw, ok := rawMap["agent_id"]; ok {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			if err := json.Unmarshal(trimmed, &ext.AgentID); err != nil {
				return ext, fmt.Errorf("agent_id 必须为字符串: %w", err)
			}
			ext.AgentID = strings.TrimSpace(ext.AgentID)
		}
	}

	if raw, ok := rawMap["file_ids"]; ok {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			var ids []string
			if err := json.Unmarshal(trimmed, &ids); err != nil {
				return ext, fmt.Errorf("file_ids 必须为字符串数组: %w", err)
			}
			ext.FileIDs = dedupeNonEmptyStrings(ids)
		}
	}

	if raw, ok := rawMap["background"]; ok {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
			if err := json.Unmarshal(trimmed, &ext.Background); err != nil {
				return ext, fmt.Errorf("background 必须为布尔值: %w", err)
			}
		}
	}

	return ext, nil
}

// extractCodeInterpreterMeta 解析 /v1/responses tools[] 中 type=="code_interpreter" 携带的容器 ID 与 file_ids。
func extractCodeInterpreterMeta(rawTools []json.RawMessage) (containerID string, fileIDs []string) {
	var collected []string
	for _, rt := range rawTools {
		var probe struct {
			Type        string          `json:"type"`
			ContainerID string          `json:"container_id"`
			Container   json.RawMessage `json:"container"`
			FileIDs     []string        `json:"file_ids"`
		}
		if err := json.Unmarshal(rt, &probe); err != nil {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(probe.Type), "code_interpreter") {
			continue
		}
		if containerID == "" && strings.TrimSpace(probe.ContainerID) != "" {
			containerID = strings.TrimSpace(probe.ContainerID)
		}
		collected = append(collected, probe.FileIDs...)

		trimmed := bytes.TrimSpace(probe.Container)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			continue
		}
		if trimmed[0] == '"' {
			var cid string
			if json.Unmarshal(trimmed, &cid) == nil && containerID == "" && strings.TrimSpace(cid) != "" {
				containerID = strings.TrimSpace(cid)
			}
			continue
		}
		var cObj struct {
			ID          string   `json:"id"`
			ContainerID string   `json:"container_id"`
			FileIDs     []string `json:"file_ids"`
		}
		if json.Unmarshal(trimmed, &cObj) == nil {
			if containerID == "" {
				if strings.TrimSpace(cObj.ID) != "" {
					containerID = strings.TrimSpace(cObj.ID)
				} else if strings.TrimSpace(cObj.ContainerID) != "" {
					containerID = strings.TrimSpace(cObj.ContainerID)
				}
			}
			collected = append(collected, cObj.FileIDs...)
		}
	}
	return containerID, dedupeNonEmptyStrings(collected)
}

func dedupeNonEmptyStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// parsedFileBlock 描述从多模态消息数组中识别到的单个 file 或 input_file 附件块。
type parsedFileBlock struct {
	Filename string
	FileData string
	FileID   string
}

func tryParseFileBlock(rawPart json.RawMessage) (parsedFileBlock, bool) {
	var probe struct {
		Type     string `json:"type"`
		Filename string `json:"filename"`
		FileData string `json:"file_data"`
		FileID   string `json:"file_id"`
		File     *struct {
			Filename string `json:"filename"`
			FileData string `json:"file_data"`
			FileID   string `json:"file_id"`
		} `json:"file"`
	}
	if err := json.Unmarshal(rawPart, &probe); err != nil {
		return parsedFileBlock{}, false
	}
	pt := strings.ToLower(strings.TrimSpace(probe.Type))
	if pt != "file" && pt != "input_file" {
		return parsedFileBlock{}, false
	}
	fb := parsedFileBlock{
		Filename: strings.TrimSpace(probe.Filename),
		FileData: strings.TrimSpace(probe.FileData),
		FileID:   strings.TrimSpace(probe.FileID),
	}
	if probe.File != nil {
		if fb.Filename == "" {
			fb.Filename = strings.TrimSpace(probe.File.Filename)
		}
		if fb.FileData == "" {
			fb.FileData = strings.TrimSpace(probe.File.FileData)
		}
		if fb.FileID == "" {
			fb.FileID = strings.TrimSpace(probe.File.FileID)
		}
	}
	return fb, true
}

// hasAnyMessageFileBlocks 快速检测消息列表中是否存在需要落盘的 file / input_file 内容块。
func hasAnyMessageFileBlocks(msgs []model.ChatMessage) bool {
	for _, m := range msgs {
		if m.Role != "user" {
			continue
		}
		trimmed := bytes.TrimSpace(m.Content)
		if len(trimmed) == 0 || trimmed[0] != '[' {
			continue
		}
		var parts []json.RawMessage
		if json.Unmarshal(trimmed, &parts) != nil {
			continue
		}
		for _, p := range parts {
			if _, ok := tryParseFileBlock(p); ok {
				return true
			}
		}
	}
	return false
}

// decodeFileDataBase64 解码纯 Base64 或 data:<mime>;base64,<payload> 格式的附件二进制内容。
func decodeFileDataBase64(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("附件 file_data 不能为空")
	}
	if strings.HasPrefix(strings.ToLower(s), "data:") {
		idx := strings.IndexByte(s, ',')
		if idx < 0 {
			return nil, errors.New("附件 data URI 格式无效")
		}
		s = strings.TrimSpace(s[idx+1:])
	}
	// 去除 Base64 字符串中可能夹杂的空白换行
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if decoded, err := enc.DecodeString(s); err == nil {
			if len(decoded) > maxUploadFileBytes {
				return nil, fmt.Errorf("附件体积超过 50MB 上限")
			}
			return decoded, nil
		}
	}
	return nil, errors.New("无法解码附件 Base64 数据")
}

func formatSandboxUploadNotice(cleanRelPath string, written int64) string {
	return fmt.Sprintf("[用户已上传文件至沙箱: /workspace/%s (%d 字节)，可直接使用沙箱工具或 Python 读取处理]", cleanRelPath, written)
}

// normalizeMultimodalPartForUpstream 将 Responses 风格的 input_text/input_image 归一化为标准 ChatCompletions 多模态块，
// 保持 image_url / text 原封不动。
func normalizeMultimodalPartForUpstream(rawPart json.RawMessage) json.RawMessage {
	var probe struct {
		Type     string          `json:"type"`
		Text     string          `json:"text"`
		ImageURL json.RawMessage `json:"image_url"`
	}
	if err := json.Unmarshal(rawPart, &probe); err != nil {
		return rawPart
	}
	switch strings.ToLower(strings.TrimSpace(probe.Type)) {
	case "input_text":
		b, err := json.Marshal(map[string]string{
			"type": "text",
			"text": probe.Text,
		})
		if err == nil {
			return b
		}
	case "input_image":
		var urlStr string
		if json.Unmarshal(probe.ImageURL, &urlStr) == nil && strings.TrimSpace(urlStr) != "" {
			b, err := json.Marshal(map[string]any{
				"type":      "image_url",
				"image_url": map[string]string{"url": strings.TrimSpace(urlStr)},
			})
			if err == nil {
				return b
			}
		}
	}
	return rawPart
}

// ingestMessagesAttachments 扫描用户消息中的 file/input_file 块与顶层 file_ids：
// 若存在附件则立即触发沙箱 Ensure 并安全写入 /workspace/uploads/<filename>，
// 同时将附件块原地改写为带沙箱路径的文本提示，保留 image_url/input_image 视觉块不变。
func (s *Server) ingestMessagesAttachments(
	ctx context.Context,
	userID int64,
	sbxSess *sandboxSession,
	msgs []model.ChatMessage,
	extraFileIDs []string,
) ([]model.ChatMessage, error) {
	extraFileIDs = dedupeNonEmptyStrings(extraFileIDs)
	hasInlineFiles := hasAnyMessageFileBlocks(msgs)
	if !hasInlineFiles && len(extraFileIDs) == 0 {
		return msgs, nil
	}

	sandboxID, err := sbxSess.Ensure(ctx)
	if err != nil {
		return nil, fmt.Errorf("准备沙箱以接收上传附件失败: %w", err)
	}

	out := make([]model.ChatMessage, len(msgs))
	copy(out, msgs)

	for i := range out {
		if out[i].Role != "user" {
			continue
		}
		trimmed := bytes.TrimSpace(out[i].Content)
		if len(trimmed) == 0 || trimmed[0] != '[' {
			continue
		}
		var parts []json.RawMessage
		if err := json.Unmarshal(trimmed, &parts); err != nil {
			continue
		}

		changed := false
		rewritten := make([]json.RawMessage, 0, len(parts))
		for _, part := range parts {
			fb, isFile := tryParseFileBlock(part)
			if !isFile {
				norm := normalizeMultimodalPartForUpstream(part)
				if !bytes.Equal(norm, part) {
					changed = true
				}
				rewritten = append(rewritten, norm)
				continue
			}

			var cleanPath string
			var written int64
			if fb.FileID != "" {
				customPath := ""
				if fb.Filename != "" {
					customPath = "uploads/" + sanitizeUploadFilename(fb.Filename)
				}
				cleanPath, written, err = s.copyUserFileToSandbox(ctx, userID, sandboxID, fb.FileID, customPath)
				if err != nil {
					return nil, fmt.Errorf("导入附件 file_id=%s 至沙箱失败: %w", fb.FileID, err)
				}
			} else if fb.FileData != "" {
				rawBytes, decErr := decodeFileDataBase64(fb.FileData)
				if decErr != nil {
					return nil, fmt.Errorf("解码内嵌附件 %q 失败: %w", fb.Filename, decErr)
				}
				relPath := "uploads/" + sanitizeUploadFilename(fb.Filename)
				written, cleanPath, err = s.sbx.WriteStreamFile(ctx, sandboxID, relPath, bytes.NewReader(rawBytes), maxUploadFileBytes)
				if err != nil {
					return nil, fmt.Errorf("写入内嵌附件至沙箱失败: %w", err)
				}
			} else {
				return nil, errors.New("消息附件块缺少 file_id 或 file_data")
			}

			textPart, _ := json.Marshal(map[string]string{
				"type": "text",
				"text": formatSandboxUploadNotice(cleanPath, written),
			})
			rewritten = append(rewritten, textPart)
			changed = true
		}

		if changed {
			if encoded, err := json.Marshal(rewritten); err == nil {
				out[i].Content = encoded
			}
		}
	}

	if len(extraFileIDs) > 0 {
		notices := make([]string, 0, len(extraFileIDs))
		for _, fid := range extraFileIDs {
			cleanPath, written, err := s.copyUserFileToSandbox(ctx, userID, sandboxID, fid, "")
			if err != nil {
				return nil, fmt.Errorf("导入文件 %s 至沙箱失败: %w", fid, err)
			}
			notices = append(notices, formatSandboxUploadNotice(cleanPath, written))
		}
		joined := strings.Join(notices, "\n")
		attached := false
		for i := len(out) - 1; i >= 0; i-- {
			if out[i].Role == "user" {
				out[i].Content = appendTextToRawContent(out[i].Content, "\n"+joined)
				attached = true
				break
			}
		}
		if !attached {
			out = append(out, model.ChatMessage{
				Role:    "user",
				Content: mustJSONString(joined),
			})
		}
	}

	return out, nil
}
