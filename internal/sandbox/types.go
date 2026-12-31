// Package sandbox 定义受控代码执行沙箱的统一调度接口与请求模型。
package sandbox

import (
	"context"
	"errors"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

var (
	ErrQuotaExceeded   = errors.New("已达到当前账号允许的最大并发活跃沙箱数")
	ErrSandboxNotFound = errors.New("沙箱不存在或无权访问")
	ErrPathEscape      = errors.New("禁止访问工作区 (/workspace) 以外的路径")
)

// ExecRequest 描述在沙箱 /workspace 内执行单条命令的参数及当次动态注入的环境变量。
type ExecRequest struct {
	Command   string
	WorkDir   string
	TimeoutMS int
	// Env 为形如 "KEY=VALUE" 的自定义环境变量切片，通过 Docker Exec 动态注入当次命令进程，不影响容器静态元数据且实时响应覆盖。
	Env []string
}

// ExecResult 包含命令退出码、截断保护后的标准输出/错误及耗时。
type ExecResult struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	TimedOut   bool   `json:"timed_out"`
	Truncated  bool   `json:"truncated"`
	DurationMS int64  `json:"duration_ms"`
}

// Manager 抽象沙箱容器分配、唤醒、命令执行、文件操作、补丁应用与三级冷却回收。
type Manager interface {
	// Acquire 获取或创建属于该用户的活跃沙箱；若 preferredID 有效则自动解冻/重启复用同一工作区。
	Acquire(ctx context.Context, userID int64, maxConcurrent int, preferredID string) (*model.SandboxInfo, error)

	// Exec 在指定沙箱内执行 Shell 命令，实施超时强杀与输出字节上限头尾截断。
	Exec(ctx context.Context, sandboxID string, req ExecRequest) (*ExecResult, error)

	// ReadFile 按 1-indexed 行号范围读取沙箱 /workspace 内文本文件并附带行号。
	ReadFile(ctx context.Context, sandboxID string, relPath string, startLine, endLine int) (string, error)

	// WriteFile 在沙箱 /workspace 内创建或覆盖写入文本文件（自动创建父目录，严格防路径穿越）。
	WriteFile(ctx context.Context, sandboxID string, relPath string, content string) error

	// ApplyPatch 在沙箱 /workspace 内应用结构化补丁（兼容 V4A Patch 与 Unified Diff）。
	ApplyPatch(ctx context.Context, sandboxID string, patchText string) (string, error)

	// ResolveSafeArtifactPath 校验并解析沙箱 /workspace 内导出文件的真实宿主机路径（严防软链接逃逸）。
	ResolveSafeArtifactPath(ctx context.Context, sandboxID string, relPath string) (hostPath string, size int64, err error)

	// ListByUser 返回指定用户名下的所有沙箱状态。
	ListByUser(ctx context.Context, userID int64) ([]model.SandboxInfo, error)

	// Reset 强制销毁沙箱运行态；若 wipeWorkspace 为 true 则同时清空其工作区磁盘镜像。
	Reset(ctx context.Context, userID int64, sandboxID string, wipeWorkspace bool) error

	// Destroy 彻底物理销毁沙箱（移除容器、删除宿主机工作区/稀疏镜像/压缩归档文件，并清除数据库沙箱与关联轨迹记录）。
	Destroy(ctx context.Context, userID int64, sandboxID string) error

	// FindUserBySandboxIP 根据沙箱内网源 IP 反查当前活跃沙箱标识（供七层出站代理审计与限流关联）。
	FindSandboxByIP(ip string) (sandboxID string, userID int64, ok bool)

	// StartLifecycleWorker 启动后台冷却巡检协程（Hot -> Frozen -> Stopped -> Archived）。
	StartLifecycleWorker(ctx context.Context)

	Close() error
}
