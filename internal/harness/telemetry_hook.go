package harness

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/telemetry"
)

// SetTelemetry 注入运行态遥测采集器，用于统计脱敏后的并发请求数、工具步数与最近调用动态。
func (s *Server) SetTelemetry(col *telemetry.Collector) {
	s.telemetry.Store(col)
}

// toolUsageCounter 线程安全地累计单次会话内内置沙箱工具调用步数与最后一个工具名称（绝不保存参数或输出）。
type toolUsageCounter struct {
	mu       sync.Mutex
	steps    int
	lastTool string
}

// RecordToolUse 记录一次内置工具执行步数与工具名称，严禁写入任何参数、路径或输出内容。
func (ss *sandboxSession) RecordToolUse(name string) {
	if ss == nil {
		return
	}
	cleanName := strings.TrimSpace(name)
	ss.tools.mu.Lock()
	ss.tools.steps++
	if cleanName != "" {
		ss.tools.lastTool = cleanName
	}
	ss.tools.mu.Unlock()
}

// ToolStats 返回当前会话累计的内置工具执行次数与最后一个工具名称。
func (ss *sandboxSession) ToolStats() (steps int, lastTool string) {
	if ss == nil {
		return 0, ""
	}
	ss.tools.mu.Lock()
	defer ss.tools.mu.Unlock()
	return ss.tools.steps, ss.tools.lastTool
}

// bindAutomationContext 记录当前会话所属的上游渠道与 Agent 角色，供内置 sandbox_automation 工具默认继承。
func (ss *sandboxSession) bindAutomationContext(channelID int64, agentID string) {
	if ss == nil {
		return
	}
	ss.channelID = channelID
	ss.agentID = strings.TrimSpace(agentID)
}

func agentProfileID(ag *model.AgentProfile) string {
	if ag == nil {
		return ""
	}
	return ag.ID
}

// ensureSandboxForBuiltinCalls 仅在本步包含需要隔离容器的沙箱工具时才懒加载容器；
// 若本步全部为 sandbox_automation 调用，则直接复用已有绑定沙箱（若无则免开容器）。
func (s *Server) ensureSandboxForBuiltinCalls(ctx context.Context, sbxSess *sandboxSession, calls []model.ToolCall) (string, error) {
	for _, tc := range calls {
		if tc.Function.Name != ToolSandboxAutomation {
			return sbxSess.Ensure(ctx)
		}
	}
	return sbxSess.BoundSandboxID(), nil
}

// execBuiltinToolTracked 执行内置沙箱或自调度工具并同步累计脱敏的工具步数与工具名统计。
func (s *Server) execBuiltinToolTracked(
	ctx context.Context,
	sbxSess *sandboxSession,
	sandboxID string,
	publicBaseURL string,
	sandboxEnv []string,
	tc model.ToolCall,
) (string, string) {
	if sbxSess != nil {
		sbxSess.RecordToolUse(tc.Function.Name)
	}
	if tc.Function.Name == ToolSandboxAutomation {
		return s.executeAutomationTool(ctx, sbxSess, sandboxID, tc)
	}
	return s.executeBuiltinTool(ctx, sandboxID, publicBaseURL, sandboxEnv, tc)
}

// callTracker 封装单次数据面调用的并发在途追踪、Token 用量聚合落库与终态脱敏上报，确保所有退出路径只回调一次。
type callTracker struct {
	repo         store.Repository
	finish       func(telemetry.APICallEvent)
	userID       int64
	gatewayKeyID int64
	channelID    int64
	protocol     string
	stream       bool
	sbxSess      *sandboxSession
	usage        *usageAccumulator
	usageOnce    sync.Once

	mu     sync.Mutex
	model  string
	status string
}

// beginTrackedCall 创建带 Token 累加器的请求级追踪上下文，自动挂载至返回的 ctx 供上游调用步骤累计用量。
func (s *Server) beginTrackedCall(
	ctx context.Context,
	auth *model.ResolvedAuth,
	protocol, modelName string,
	stream bool,
	sbxSess *sandboxSession,
) (context.Context, *callTracker) {
	var userID, keyID, chanID int64
	if auth != nil {
		userID = auth.User.ID
		keyID = auth.GatewayKeyID
		chanID = auth.Channel.ID
	}
	acc := &usageAccumulator{}
	trk := s.beginCallTrack(userID, protocol, modelName, stream, sbxSess)
	trk.repo = s.repo
	trk.gatewayKeyID = keyID
	trk.channelID = chanID
	trk.usage = acc
	return withUsageAccumulator(ctx, acc), trk
}

func (s *Server) beginCallTrack(userID int64, protocol, modelName string, stream bool, sbxSess *sandboxSession) *callTracker {
	var finish func(telemetry.APICallEvent)
	if col := s.telemetry.Load(); col != nil {
		finish = col.TrackCall()
	}
	return &callTracker{
		finish:   finish,
		userID:   userID,
		protocol: protocol,
		stream:   stream,
		sbxSess:  sbxSess,
		model:    modelName,
		status:   "ok",
	}
}

func (t *callTracker) SetModel(modelName string) {
	if t == nil || strings.TrimSpace(modelName) == "" {
		return
	}
	t.mu.Lock()
	t.model = strings.TrimSpace(modelName)
	t.mu.Unlock()
}

func (t *callTracker) MarkError() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.status = "error"
	t.mu.Unlock()
}

func (t *callTracker) MarkCanceled() {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.status = "canceled"
	t.mu.Unlock()
}

func (t *callTracker) Finish(ctx context.Context) {
	if t == nil {
		return
	}
	// 将本请求累计的上游 Token 消耗一次性记入日账本（不受遥测采集器是否开启影响）
	if t.repo != nil && t.usage != nil && t.userID > 0 && t.channelID > 0 {
		t.usageOnce.Do(func() {
			pTok, cTok, _ := t.usage.Snapshot()
			if pTok+cTok <= 0 {
				return
			}
			dbCtx, dbCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer dbCancel()
			today := time.Now().UTC().Format("2006-01-02")
			_ = t.repo.RecordTokenUsage(dbCtx, today, t.userID, t.gatewayKeyID, t.channelID, pTok, cTok, 1)
		})
	}
	if t.finish == nil {
		return
	}
	t.mu.Lock()
	modelName := t.model
	status := t.status
	t.mu.Unlock()

	if ctx != nil && ctx.Err() != nil {
		status = "canceled"
	}

	var sandboxID, lastTool string
	var steps int
	if t.sbxSess != nil {
		sandboxID = t.sbxSess.BoundSandboxID()
		steps, lastTool = t.sbxSess.ToolStats()
	}

	t.finish(telemetry.APICallEvent{
		UserID:    t.userID,
		Protocol:  t.protocol,
		Model:     modelName,
		SandboxID: sandboxID,
		ToolSteps: steps,
		LastTool:  lastTool,
		Stream:    t.stream,
		Status:    status,
	})
}
