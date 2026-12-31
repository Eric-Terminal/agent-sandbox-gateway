package harness

import (
	"context"
	"strings"
	"sync"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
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

// execBuiltinToolTracked 执行内置沙箱工具并同步累计脱敏的工具步数与工具名统计。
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
	return s.executeBuiltinTool(ctx, sandboxID, publicBaseURL, sandboxEnv, tc)
}

// callTracker 封装单次数据面调用的并发在途追踪与终态脱敏上报，确保所有退出路径只回调一次。
type callTracker struct {
	finish   func(telemetry.APICallEvent)
	userID   int64
	protocol string
	stream   bool
	sbxSess  *sandboxSession

	mu     sync.Mutex
	model  string
	status string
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
	if t == nil || t.finish == nil {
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
