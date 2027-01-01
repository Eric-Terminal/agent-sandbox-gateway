package harness

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

// parseAnthropicSystemPrompt 兼容 string 与 block 数组格式的 Anthropic system 提示词。
func parseAnthropicSystemPrompt(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(trimmed, &blocks); err == nil {
		var parts []string
		for _, b := range blocks {
			if txt := strings.TrimSpace(b.Text); txt != "" {
				parts = append(parts, txt)
			}
		}
		return strings.Join(parts, "\n\n")
	}
	return ""
}

// convertAnthropicClientTools 将客户端声明的 Anthropic 外部工具转换为网关统一的 ToolDefinition 列表。
func convertAnthropicClientTools(tools []anthropicInTool) []model.ToolDefinition {
	if len(tools) == 0 {
		return nil
	}
	out := make([]model.ToolDefinition, 0, len(tools))
	for _, t := range tools {
		name := strings.TrimSpace(t.Name)
		if name == "" {
			continue
		}
		fnObj := map[string]any{"name": name}
		if t.Description != "" {
			fnObj["description"] = t.Description
		}
		if len(bytes.TrimSpace(t.InputSchema)) > 0 && !bytes.Equal(bytes.TrimSpace(t.InputSchema), []byte("null")) {
			fnObj["parameters"] = t.InputSchema
		} else {
			fnObj["parameters"] = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		if b, err := json.Marshal(fnObj); err == nil {
			out = append(out, model.ToolDefinition{Type: "function", Function: b})
		}
	}
	return out
}

// parseAnthropicInputMessages 将原生 Anthropic messages（兼容 string 与多模态/工具块数组）转为网关统一的 ChatMessage 序列。
func parseAnthropicInputMessages(in []anthropicInMessage) ([]model.ChatMessage, error) {
	out := make([]model.ChatMessage, 0, len(in))
	for _, m := range in {
		role := strings.ToLower(strings.TrimSpace(m.Role))
		if role != "user" && role != "assistant" {
			return nil, fmt.Errorf("不支持的消息角色 %q，仅支持 user 或 assistant", m.Role)
		}
		trimmed := bytes.TrimSpace(m.Content)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			out = append(out, model.ChatMessage{Role: role, Content: mustJSONString("")})
			continue
		}
		var plain string
		if err := json.Unmarshal(trimmed, &plain); err == nil {
			out = append(out, model.ChatMessage{Role: role, Content: mustJSONString(plain)})
			continue
		}

		var blocks []struct {
			Type      string          `json:"type"`
			Text      string          `json:"text"`
			Thinking  string          `json:"thinking"`
			ID        string          `json:"id"`
			Name      string          `json:"name"`
			Input     json.RawMessage `json:"input"`
			ToolUseID string          `json:"tool_use_id"`
			Content   json.RawMessage `json:"content"`
			Source    *struct {
				Type      string `json:"type"`
				MediaType string `json:"media_type"`
				Data      string `json:"data"`
				URL       string `json:"url"`
			} `json:"source"`
			Title string `json:"title"`
		}
		if err := json.Unmarshal(trimmed, &blocks); err != nil {
			return nil, fmt.Errorf("解析 messages.content 失败: %w", err)
		}

		if role == "assistant" {
			var textParts []string
			var thinkParts []string
			var toolCalls []model.ToolCall
			for _, b := range blocks {
				switch b.Type {
				case "text":
					if b.Text != "" {
						textParts = append(textParts, b.Text)
					}
				case "thinking":
					if b.Thinking != "" {
						thinkParts = append(thinkParts, b.Thinking)
					}
				case "tool_use":
					args := strings.TrimSpace(string(b.Input))
					if args == "" || args == "null" {
						args = "{}"
					}
					toolCalls = append(toolCalls, model.ToolCall{
						ID:   b.ID,
						Type: "function",
						Function: model.ToolFunctionCall{
							Name:      b.Name,
							Arguments: args,
						},
					})
				}
			}
			out = append(out, model.ChatMessage{
				Role:             "assistant",
				Content:          optionalJSONString(strings.Join(textParts, "")),
				ReasoningContent: strings.Join(thinkParts, ""),
				ToolCalls:        normalizeToolCalls(toolCalls),
			})
			continue
		}

		// user 消息中可能同时包含 tool_result 与普通 text/image/document 内容块
		var openAIParts []map[string]any
		hasNonText := false
		var textOnly []string
		for _, b := range blocks {
			switch b.Type {
			case "tool_result":
				out = append(out, model.ChatMessage{
					Role:       "tool",
					ToolCallID: b.ToolUseID,
					Content:    mustJSONString(extractAnthropicToolResultText(b.Content)),
				})
			case "text":
				if b.Text != "" {
					textOnly = append(textOnly, b.Text)
					openAIParts = append(openAIParts, map[string]any{"type": "text", "text": b.Text})
				}
			case "image":
				if b.Source != nil {
					hasNonText = true
					imgURL := b.Source.URL
					if b.Source.Type == "base64" && b.Source.Data != "" {
						mt := b.Source.MediaType
						if mt == "" {
							mt = "image/png"
						}
						imgURL = fmt.Sprintf("data:%s;base64,%s", mt, b.Source.Data)
					}
					if imgURL != "" {
						openAIParts = append(openAIParts, map[string]any{
							"type":      "image_url",
							"image_url": map[string]any{"url": imgURL},
						})
					}
				}
			case "document":
				if b.Source != nil && b.Source.Type == "base64" && b.Source.Data != "" {
					hasNonText = true
					mt := b.Source.MediaType
					if mt == "" {
						mt = "application/octet-stream"
					}
					fname := strings.TrimSpace(b.Title)
					if fname == "" {
						fname = "document.bin"
					}
					openAIParts = append(openAIParts, map[string]any{
						"type": "file",
						"file": map[string]any{
							"filename":  fname,
							"file_data": fmt.Sprintf("data:%s;base64,%s", mt, b.Source.Data),
						},
					})
				} else if b.Source != nil && b.Source.Data != "" {
					textOnly = append(textOnly, b.Source.Data)
					openAIParts = append(openAIParts, map[string]any{"type": "text", "text": b.Source.Data})
				}
			}
		}
		if len(openAIParts) > 0 {
			if !hasNonText {
				out = append(out, model.ChatMessage{
					Role:    "user",
					Content: mustJSONString(strings.Join(textOnly, "\n")),
				})
			} else {
				rawParts, _ := json.Marshal(openAIParts)
				out = append(out, model.ChatMessage{
					Role:    "user",
					Content: rawParts,
				})
			}
		}
	}
	return out, nil
}

func extractAnthropicToolResultText(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err == nil {
		return s
	}
	return extractCanonicalText(trimmed)
}
