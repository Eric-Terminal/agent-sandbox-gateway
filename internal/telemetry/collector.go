// Package telemetry 提供零磁盘写放大、严格隐私脱敏的内存运行态环形审计队列与宿主机资源探测能力。
package telemetry

import (
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultBufferSize 为各类内存动态环形缓冲区的默认保留条数。
const DefaultBufferSize = 200

// EgressEvent 记录单次沙箱七层出站代理的脱敏访问或安全拦截事件（仅保留目标主机与端口，绝不记录路径、查询参数或报文内容）。
type EgressEvent struct {
	ID         int64     `json:"id"`
	Time       time.Time `json:"time"`
	UserID     int64     `json:"user_id"`
	Username   string    `json:"username,omitempty"`
	SandboxID  string    `json:"sandbox_id,omitempty"`
	ClientIP   string    `json:"client_ip,omitempty"`
	Method     string    `json:"method"`
	TargetHost string    `json:"target_host"`
	Decision   string    `json:"decision"` // allowed | blocked | error
	Reason     string    `json:"reason"`
}

// APICallEvent 记录单次数据面 API 对话/会话调用的脱敏统计动态（不含任何提示词、回复正文或工具命令参数）。
type APICallEvent struct {
	ID         int64     `json:"id"`
	Time       time.Time `json:"time"`
	UserID     int64     `json:"user_id"`
	Username   string    `json:"username,omitempty"`
	Protocol   string    `json:"protocol"` // chat_completions | responses | agent_session
	Model      string    `json:"model"`
	SandboxID  string    `json:"sandbox_id,omitempty"`
	ToolSteps  int       `json:"tool_steps"`
	LastTool   string    `json:"last_tool,omitempty"`
	Stream     bool      `json:"stream"`
	DurationMS int64     `json:"duration_ms"`
	Status     string    `json:"status"` // ok | error | canceled
}

// CountersSnapshot 汇总自网关进程启动以来的全局运行计数。
type CountersSnapshot struct {
	StartedAt          time.Time `json:"started_at"`
	UptimeSeconds      int64     `json:"uptime_seconds"`
	ActiveInFlight     int64     `json:"active_in_flight"`
	TotalAPICalls      int64     `json:"total_api_calls"`
	TotalToolSteps     int64     `json:"total_tool_steps"`
	TotalAPIErrors     int64     `json:"total_api_errors"`
	TotalEgressAllowed int64     `json:"total_egress_allowed"`
	TotalEgressBlocked int64     `json:"total_egress_blocked"`
}

// Collector 维护线程安全的固定容量内存环形缓冲区与实时原子计数器。
type Collector struct {
	startedAt time.Time
	cap       int

	inFlight      atomic.Int64
	totalCalls    atomic.Int64
	totalTools    atomic.Int64
	totalErrors   atomic.Int64
	egressAllowed atomic.Int64
	egressBlocked atomic.Int64

	egressMu   sync.Mutex
	nextEgrID  int64
	egressRing []EgressEvent
	egressHead int
	egressSize int

	callMu    sync.Mutex
	nextCalID int64
	callRing  []APICallEvent
	callHead  int
	callSize  int
}

// NewCollector 创建指定环形容量的运行态采集器。
func NewCollector(capacity int) *Collector {
	if capacity <= 0 {
		capacity = DefaultBufferSize
	}
	return &Collector{
		startedAt:  time.Now().UTC(),
		cap:        capacity,
		egressRing: make([]EgressEvent, capacity),
		callRing:   make([]APICallEvent, capacity),
	}
}

// RecordEgress 脱敏并记录一条沙箱七层出站访问或拦截动态。
func (c *Collector) RecordEgress(ev EgressEvent) {
	if c == nil {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	} else {
		ev.Time = ev.Time.UTC()
	}
	ev.TargetHost = SanitizeTargetHost(ev.TargetHost)
	ev.Username = "" // 用户名统一在管理员查询时动态映射，避免改名或缓存陈旧

	switch ev.Decision {
	case "allowed":
		c.egressAllowed.Add(1)
	default:
		c.egressBlocked.Add(1)
	}

	c.egressMu.Lock()
	c.nextEgrID++
	ev.ID = c.nextEgrID
	c.egressRing[c.egressHead] = ev
	c.egressHead = (c.egressHead + 1) % c.cap
	if c.egressSize < c.cap {
		c.egressSize++
	}
	c.egressMu.Unlock()
}

// TrackCall 标记一次数据面 API 调用进入执行态，返回幂等的结束回调函数以扣减并发计数并写入调用动态。
func (c *Collector) TrackCall() func(ev APICallEvent) {
	if c == nil {
		return func(APICallEvent) {}
	}
	start := time.Now()
	c.inFlight.Add(1)

	var once sync.Once
	return func(ev APICallEvent) {
		once.Do(func() {
			c.inFlight.Add(-1)
			now := time.Now().UTC()
			if ev.Time.IsZero() {
				ev.Time = now
			} else {
				ev.Time = ev.Time.UTC()
			}
			if ev.DurationMS <= 0 {
				ev.DurationMS = time.Since(start).Milliseconds()
			}
			if ev.Status == "" {
				ev.Status = "ok"
			}
			ev.Username = ""

			c.totalCalls.Add(1)
			if ev.ToolSteps > 0 {
				c.totalTools.Add(int64(ev.ToolSteps))
			}
			if ev.Status == "error" {
				c.totalErrors.Add(1)
			}

			c.callMu.Lock()
			c.nextCalID++
			ev.ID = c.nextCalID
			c.callRing[c.callHead] = ev
			c.callHead = (c.callHead + 1) % c.cap
			if c.callSize < c.cap {
				c.callSize++
			}
			c.callMu.Unlock()
		})
	}
}

// RecentEgress 按时间倒序（最新在前）返回最近 limit 条沙箱出站记录副本。
func (c *Collector) RecentEgress(limit int) []EgressEvent {
	if c == nil {
		return []EgressEvent{}
	}
	c.egressMu.Lock()
	defer c.egressMu.Unlock()

	n := c.egressSize
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]EgressEvent, 0, n)
	for i := 0; i < n; i++ {
		idx := (c.egressHead - 1 - i + c.cap) % c.cap
		out = append(out, c.egressRing[idx])
	}
	return out
}

// RecentAPICalls 按时间倒序（最新在前）返回最近 limit 条 API 调用动态副本。
func (c *Collector) RecentAPICalls(limit int) []APICallEvent {
	if c == nil {
		return []APICallEvent{}
	}
	c.callMu.Lock()
	defer c.callMu.Unlock()

	n := c.callSize
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]APICallEvent, 0, n)
	for i := 0; i < n; i++ {
		idx := (c.callHead - 1 - i + c.cap) % c.cap
		out = append(out, c.callRing[idx])
	}
	return out
}

// SnapshotCounters 返回当前时刻的累计运行计数快照。
func (c *Collector) SnapshotCounters() CountersSnapshot {
	if c == nil {
		return CountersSnapshot{}
	}
	uptime := int64(time.Since(c.startedAt).Seconds())
	if uptime < 0 {
		uptime = 0
	}
	return CountersSnapshot{
		StartedAt:          c.startedAt,
		UptimeSeconds:      uptime,
		ActiveInFlight:     c.inFlight.Load(),
		TotalAPICalls:      c.totalCalls.Load(),
		TotalToolSteps:     c.totalTools.Load(),
		TotalAPIErrors:     c.totalErrors.Load(),
		TotalEgressAllowed: c.egressAllowed.Load(),
		TotalEgressBlocked: c.egressBlocked.Load(),
	}
}

// SanitizeTargetHost 从任意代理目标字符串中剥离协议头、账号密码、URL 路径与查询参数，仅保留 host[:port]。
func SanitizeTargetHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "-"
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			return strings.ToLower(u.Host)
		}
	}
	// 剥离异常报文可能混入的 userinfo@、/path、?query 或 #fragment
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if at := strings.LastIndex(s, "@"); at >= 0 {
		s = s[at+1:]
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "-"
	}
	// 校验合法 host:port 或纯 host
	if h, p, err := net.SplitHostPort(s); err == nil && h != "" {
		if strings.Contains(h, ":") {
			return "[" + strings.ToLower(h) + "]:" + p
		}
		return strings.ToLower(h) + ":" + p
	}
	return strings.ToLower(s)
}
