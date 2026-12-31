package harness

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

const (
	// 距当前最新一轮超过 2 轮以前的历史工具输出若超过 2048 字节，则头尾各保留 700 字节折叠。
	staleToolFoldAgeTurns  = 2
	staleToolFoldThreshold = 2048
	staleToolFoldKeepBytes = 700
	staleToolFoldNotice    = "\n...[历史工具输出已自动折叠以节省上下文，原文件仍在沙箱 /workspace 中]...\n"
)

// RehydrateResult 承载无状态多轮对话水合展开后的完整消息链与找回的沙箱标识。
type RehydrateResult struct {
	Messages           []model.ChatMessage
	PreferredSandboxID string
	MatchedTurns       int
}

// ComputeAnchorHash 提取 user 与 assistant 纯文本对话骨架并计算 SHA-256 锚点哈希。
// 忽略客户端不会回传的 reasoning_content、纯工具调用中间态以及 system/developer 提示，确保无状态客户端发回的历史前缀可稳定命中。
func ComputeAnchorHash(userID, channelID int64, msgs []model.ChatMessage) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "asg-anchor-v1|u:%d|c:%d", userID, channelID)

	for _, msg := range msgs {
		switch msg.Role {
		case "user":
			text := extractCanonicalText(msg.Content)
			h.Write([]byte{'\x1e'})
			h.Write([]byte("user"))
			h.Write([]byte{'\x1f'})
			h.Write([]byte(text))
		case "assistant":
			// 跳过不面向客户端的纯 tool_calls 中间步，仅纳入客户端可见的最终文本回复
			if len(msg.ToolCalls) > 0 && extractCanonicalText(msg.Content) == "" {
				continue
			}
			text := extractCanonicalText(msg.Content)
			h.Write([]byte{'\x1e'})
			h.Write([]byte("assistant"))
			h.Write([]byte{'\x1f'})
			h.Write([]byte(text))
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// extractCanonicalText 将 OpenAI 消息的 json.RawMessage Content 归一化为稳定的纯文本（兼容字符串与多模态数组）。
func extractCanonicalText(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return normalizeLineEndings(s)
	}

	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(raw, &parts); err == nil {
		var buf strings.Builder
		for _, p := range parts {
			if p.Text == "" {
				continue
			}
			if buf.Len() > 0 {
				buf.WriteByte('\n')
			}
			buf.WriteString(p.Text)
		}
		return normalizeLineEndings(buf.String())
	}

	return normalizeLineEndings(string(raw))
}

func normalizeLineEndings(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.TrimSpace(s)
}

// RehydrateConversation 扫描客户端历史消息中的所有 assistant 结束节点，批量查询前缀锚点轨迹：
//  1. 找回最近一轮命中轨迹的 SandboxID 作为本次会话的 preferredSandboxID（允许请求头 X-Sandbox-ID 显式优先覆盖）；
//  2. 将命中的干瘪历史 assistant 消息原地展开为完整的 assistant(tool_calls) -> tool(stdout) -> ... -> assistant(final_text)；
//  3. 对距当前超过 2 轮以前的历史大体积 tool 输出自动头尾折叠，显著降低上游上下文 Token 消耗。
func (s *Server) RehydrateConversation(
	ctx context.Context,
	userID, channelID int64,
	incomingMsgs []model.ChatMessage,
	explicitSandboxID string,
) (*RehydrateResult, error) {
	explicitSandboxID = strings.TrimSpace(explicitSandboxID)
	res := &RehydrateResult{
		Messages:           make([]model.ChatMessage, 0, len(incomingMsgs)),
		PreferredSandboxID: explicitSandboxID,
	}

	type candidate struct {
		msgIdx      int
		turnOrdinal int
		hash        string
	}

	var candidates []candidate
	hashSet := make(map[string]struct{})
	var uniqueHashes []string
	totalAssistantTurns := 0

	for i, msg := range incomingMsgs {
		if msg.Role != "assistant" {
			continue
		}
		totalAssistantTurns++
		if len(msg.ToolCalls) > 0 {
			// 客户端自身已经携带了结构化工具调用记录，无需服务端覆盖展开
			continue
		}
		h := ComputeAnchorHash(userID, channelID, incomingMsgs[:i+1])
		candidates = append(candidates, candidate{
			msgIdx:      i,
			turnOrdinal: totalAssistantTurns,
			hash:        h,
		})
		if _, ok := hashSet[h]; !ok {
			hashSet[h] = struct{}{}
			uniqueHashes = append(uniqueHashes, h)
		}
	}

	if len(uniqueHashes) == 0 {
		res.Messages = append(res.Messages, incomingMsgs...)
		return res, nil
	}

	trajectories, err := s.repo.GetTurnTrajectoriesByHashes(ctx, userID, uniqueHashes)
	if err != nil {
		return nil, fmt.Errorf("查询历史对话轨迹失败: %w", err)
	}

	candByIdx := make(map[int]candidate, len(candidates))
	lastMatchedSandbox := ""
	for _, c := range candidates {
		candByIdx[c.msgIdx] = c
		if traj, ok := trajectories[c.hash]; ok {
			res.MatchedTurns++
			if strings.TrimSpace(traj.SandboxID) != "" {
				lastMatchedSandbox = traj.SandboxID
			}
		}
	}

	if res.PreferredSandboxID == "" {
		res.PreferredSandboxID = lastMatchedSandbox
	}

	for i, msg := range incomingMsgs {
		c, isCand := candByIdx[i]
		if !isCand {
			res.Messages = append(res.Messages, msg)
			continue
		}
		traj, hit := trajectories[c.hash]
		if !hit || len(traj.ExpandedMessages) == 0 {
			res.Messages = append(res.Messages, msg)
			continue
		}

		// 距当前待生成轮次的轮数差：例如已有 3 轮历史 assistant，则第 1 轮 age=3（>2 需折叠），第 2 轮 age=2，第 3 轮 age=1
		age := totalAssistantTurns - c.turnOrdinal + 1
		shouldFold := age > staleToolFoldAgeTurns

		for _, exp := range traj.ExpandedMessages {
			cloned := exp
			if shouldFold && cloned.Role == "tool" {
				cloned.Content = foldStaleToolContent(cloned.Content)
			}
			res.Messages = append(res.Messages, cloned)
		}
	}

	return res, nil
}

// foldStaleToolContent 对超过 2048 字节的历史工具输出头尾各保留 700 字节并在中间插入折叠提示。
func foldStaleToolContent(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return raw
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		// 非纯字符串内容仅在原始字节超限时才退回原始文本折叠
		if len(raw) <= staleToolFoldThreshold {
			return raw
		}
		text = string(raw)
	}
	if len(text) <= staleToolFoldThreshold {
		return raw
	}
	head := trimRightUTF8(text, staleToolFoldKeepBytes)
	tail := trimLeftUTF8(text, staleToolFoldKeepBytes)
	return mustJSONString(head + staleToolFoldNotice + tail)
}
