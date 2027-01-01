package harness

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

type usageAccCtxKey struct{}

// usageAccumulator 在单次请求生命周期内线程安全地累计多步上游调用的 Token 消耗。
type usageAccumulator struct {
	promptTokens     atomic.Int64
	completionTokens atomic.Int64
	upstreamCalls    atomic.Int64
}

func (a *usageAccumulator) Add(promptTokens, completionTokens int64) {
	if a == nil {
		return
	}
	if promptTokens > 0 {
		a.promptTokens.Add(promptTokens)
	}
	if completionTokens > 0 {
		a.completionTokens.Add(completionTokens)
	}
	a.upstreamCalls.Add(1)
}

func (a *usageAccumulator) Snapshot() (promptTokens, completionTokens, calls int64) {
	if a == nil {
		return 0, 0, 0
	}
	return a.promptTokens.Load(), a.completionTokens.Load(), a.upstreamCalls.Load()
}

// withUsageAccumulator 将请求级 Token 累加器注入 context，供底层上游调用自动累加。
func withUsageAccumulator(ctx context.Context, acc *usageAccumulator) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if acc == nil {
		return ctx
	}
	return context.WithValue(ctx, usageAccCtxKey{}, acc)
}

func usageAccumulatorFromContext(ctx context.Context) *usageAccumulator {
	if ctx == nil {
		return nil
	}
	acc, _ := ctx.Value(usageAccCtxKey{}).(*usageAccumulator)
	return acc
}

// recordContextStepUsage 在单步上游调用成功后，从响应提取或估算本步 Token 并累计至请求级累加器。
func recordContextStepUsage(ctx context.Context, payloadBytes []byte, step *upstreamStepResult) {
	acc := usageAccumulatorFromContext(ctx)
	if acc == nil || step == nil {
		return
	}
	pTok, cTok := extractOrEstimateStepTokens(payloadBytes, step)
	acc.Add(pTok, cTok)
}

// checkUsageQuotas 校验单 ek_ Key 每日调用次数/Token 熔断限额，以及使用他人共享公共渠道的每日免费 Token 额度。
func (s *Server) checkUsageQuotas(
	ctx context.Context,
	user *model.User,
	channel *model.UpstreamChannel,
	gwKey *model.GatewayKey,
) *authError {
	today := time.Now().UTC().Format("2006-01-02")

	if gwKey != nil && (gwKey.DailyTokenLimit > 0 || gwKey.DailyRequestLimit > 0) {
		usedTokens, usedReqs, err := s.repo.GetKeyDailyUsage(ctx, today, gwKey.ID)
		if err != nil {
			return &authError{
				Status:  http.StatusInternalServerError,
				Type:    "server_error",
				Code:    "usage_quota_check_failed",
				Message: "查询 API Key 今日用量失败: " + err.Error(),
			}
		}
		if gwKey.DailyRequestLimit > 0 && usedReqs >= gwKey.DailyRequestLimit {
			return &authError{
				Status:  http.StatusTooManyRequests,
				Type:    "rate_limit_error",
				Code:    "daily_request_limit_exceeded",
				Message: "当前 API Key 今日调用次数已达上限，请明日再试或在控制台调高限额",
			}
		}
		if gwKey.DailyTokenLimit > 0 && usedTokens >= gwKey.DailyTokenLimit {
			return &authError{
				Status:  http.StatusTooManyRequests,
				Type:    "rate_limit_error",
				Code:    "daily_token_limit_exceeded",
				Message: "当前 API Key 今日 Token 用量已达设定的熔断上限",
			}
		}
	}

	if channel != nil && user != nil && channel.IsShared && channel.UserID != user.ID && channel.SharedDailyTokenLimit > 0 {
		sharedUsed, _, err := s.repo.GetUserSharedChannelDailyUsage(ctx, today, user.ID, channel.ID)
		if err != nil {
			return &authError{
				Status:  http.StatusInternalServerError,
				Type:    "server_error",
				Code:    "shared_quota_check_failed",
				Message: "查询公共共享渠道今日用量失败: " + err.Error(),
			}
		}
		if sharedUsed >= channel.SharedDailyTokenLimit {
			return &authError{
				Status:  http.StatusTooManyRequests,
				Type:    "rate_limit_error",
				Code:    "shared_channel_quota_exceeded",
				Message: "今日公共共享渠道免费 Token 额度已用完，请明日再试或在控制台托管你自己的原 API",
			}
		}
	}

	return nil
}

// extractOrEstimateStepTokens 优先解析上游返回的 usage JSON（同时兼容 OpenAI 与 Responses/Anthropic 字段）；
// 若流式上游未返回 usage，则按字节长度做轻量保底估算（每侧最小为 1）。
func extractOrEstimateStepTokens(payloadBytes []byte, step *upstreamStepResult) (promptTokens, completionTokens int64) {
	if step != nil && len(step.Usage) > 0 && string(step.Usage) != "null" {
		p, c := parseUsageTokensJSON(step.Usage)
		if p > 0 || c > 0 {
			return p, c
		}
	}

	pEst := int64(len(payloadBytes) / 4)
	if pEst < 1 {
		pEst = 1
	}

	var outBytes int
	if step != nil {
		outBytes = len(step.Content) + len(step.ReasoningContent)
		for _, tc := range step.ToolCalls {
			outBytes += len(tc.Function.Name) + len(tc.Function.Arguments)
		}
	}
	cEst := int64(outBytes / 4)
	if cEst < 1 {
		cEst = 1
	}
	return pEst, cEst
}

func parseUsageTokensJSON(raw json.RawMessage) (promptTokens, completionTokens int64) {
	var u struct {
		PromptTokens     int64 `json:"prompt_tokens"`
		CompletionTokens int64 `json:"completion_tokens"`
		InputTokens      int64 `json:"input_tokens"`
		OutputTokens     int64 `json:"output_tokens"`
		TotalTokens      int64 `json:"total_tokens"`
	}
	if err := json.Unmarshal(raw, &u); err != nil {
		return 0, 0
	}
	promptTokens = u.PromptTokens
	if promptTokens <= 0 {
		promptTokens = u.InputTokens
	}
	completionTokens = u.CompletionTokens
	if completionTokens <= 0 {
		completionTokens = u.OutputTokens
	}
	if promptTokens == 0 && completionTokens == 0 && u.TotalTokens > 0 {
		promptTokens = u.TotalTokens
	}
	return promptTokens, completionTokens
}
