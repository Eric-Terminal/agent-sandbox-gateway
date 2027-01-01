// Package model 定义跨模块共享的核心领域实体与 OpenAI 协议数据结构。
package model

import (
	"encoding/json"
	"time"
)

type UserRole string

const (
	RoleAdmin UserRole = "admin"
	RoleUser  UserRole = "user"
)

type UserStatus string

const (
	StatusPending  UserStatus = "pending"
	StatusActive   UserStatus = "active"
	StatusDisabled UserStatus = "disabled"
)

// User 表示注册账号及其状态、来源激活码、双因素认证开关与并发沙箱配额。
type User struct {
	ID                     int64      `json:"id"`
	Username               string     `json:"username"`
	PasswordHash           string     `json:"-"`
	Role                   UserRole   `json:"role"`
	Status                 UserStatus `json:"status"`
	InviteCode             string     `json:"invite_code,omitempty"`
	TwoFactorEnabled       bool       `json:"two_factor_enabled"`
	MaxConcurrentSandboxes int        `json:"max_concurrent_sandboxes"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

// UserTOTP 保存用户绑定的 TOTP 验证器加密种子（AES-256-GCM 密文存储）与已核销时间步（防重放）。
type UserTOTP struct {
	UserID          int64     `json:"user_id"`
	EncryptedSecret string    `json:"-"`
	Verified        bool      `json:"verified"`
	LastUsedStep    int64     `json:"-"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// UserPasskey 表示用户绑定的单把 WebAuthn Passkey / FIDO2 安全密钥公立凭证。
type UserPasskey struct {
	ID           int64      `json:"id"`
	UserID       int64      `json:"user_id"`
	Name         string     `json:"name"`
	CredentialID string     `json:"credential_id"`
	PublicKeyDER string     `json:"-"`
	Algorithm    int        `json:"algorithm"`
	SignCount    uint32     `json:"sign_count"`
	AAGUID       string     `json:"aaguid,omitempty"`
	Transports   []string   `json:"transports,omitempty"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
}

// InviteCode 表示管理员签发的注册激活码（支持限次核销、过期时间与预设并发沙箱配额）。
type InviteCode struct {
	ID                     int64      `json:"id"`
	Code                   string     `json:"code"`
	Note                   string     `json:"note"`
	MaxUses                int        `json:"max_uses"`
	UsedCount              int        `json:"used_count"`
	MaxConcurrentSandboxes int        `json:"max_concurrent_sandboxes"`
	CreatedBy              int64      `json:"created_by"`
	ExpiresAt              *time.Time `json:"expires_at,omitempty"`
	CreatedAt              time.Time  `json:"created_at"`
}

// UpstreamChannel 表示用户自行配置或管理员全局共享的大模型上游渠道（API Key 经 AES-256-GCM 加密存储）。
type UpstreamChannel struct {
	ID                    int64     `json:"id"`
	UserID                int64     `json:"user_id"`
	Name                  string    `json:"name"`
	Protocol              string    `json:"protocol"` // openai (默认) | anthropic
	BaseURL               string    `json:"base_url"`
	EncryptedAPIKey       string    `json:"-"`
	MaskedAPIKey          string    `json:"masked_api_key"`
	DefaultModel          string    `json:"default_model"`
	IsShared              bool      `json:"is_shared"`
	SharedDailyTokenLimit int64     `json:"shared_daily_token_limit"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// GatewayKey 表示网关签发给客户端填写的 ek_ 凭证（仅存 SHA-256 哈希，不存明文，支持绑定默认 Agent 与每日用量熔断上限）。
type GatewayKey struct {
	ID                    int64      `json:"id"`
	UserID                int64      `json:"user_id"`
	ChannelID             int64      `json:"channel_id"`
	ChannelName           string     `json:"channel_name,omitempty"`
	ChannelIsShared       bool       `json:"channel_is_shared,omitempty"`
	AgentID               string     `json:"agent_id,omitempty"`
	AgentName             string     `json:"agent_name,omitempty"`
	Name                  string     `json:"name"`
	KeyPrefix             string     `json:"key_prefix"`
	KeyHash               string     `json:"-"`
	DailyTokenLimit       int64      `json:"daily_token_limit"`
	DailyRequestLimit     int        `json:"daily_request_limit"`
	TodayTokens           int64      `json:"today_tokens"`
	TodayRequests         int        `json:"today_requests"`
	TotalPromptTokens     int64      `json:"total_prompt_tokens"`
	TotalCompletionTokens int64      `json:"total_completion_tokens"`
	TotalRequests         int64      `json:"total_requests"`
	LastUsedAt            *time.Time `json:"last_used_at,omitempty"`
	CreatedAt             time.Time  `json:"created_at"`
}

// SandboxEnvVar 表示用户在 Web 控制台预设的持久化沙箱环境变量（值经 AES-256-GCM 加密落盘，仅在沙箱命令执行时动态注入）。
type SandboxEnvVar struct {
	ID             int64     `json:"id"`
	UserID         int64     `json:"user_id"`
	Key            string    `json:"key"`
	EncryptedValue string    `json:"-"`
	MaskedValue    string    `json:"masked_value"`
	Description    string    `json:"description"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// ResolvedAuth 表示请求通过网关 Bearer Key 鉴权并完成用户激活态校验后的上下文。
type ResolvedAuth struct {
	User                User
	Channel             UpstreamChannel
	GatewayKeyID        int64
	DefaultAgentID      string
	DailyTokenLimit     int64
	DailyRequestLimit   int
	PlainUpstreamAPIKey string
}

type SandboxState string

const (
	SandboxHot      SandboxState = "hot"
	SandboxFrozen   SandboxState = "frozen"
	SandboxStopped  SandboxState = "stopped"
	SandboxArchived SandboxState = "archived"
)

// SandboxInfo 记录单会话隔离沙箱的生命周期与工作区存储状态。
type SandboxInfo struct {
	ID            string       `json:"id"`
	UserID        int64        `json:"user_id"`
	ContainerID   string       `json:"container_id,omitempty"`
	ContainerName string       `json:"container_name"`
	ContainerIP   string       `json:"container_ip,omitempty"`
	State         SandboxState `json:"state"`
	WorkspaceDir  string       `json:"workspace_dir"`
	LoopImagePath string       `json:"loop_image_path,omitempty"`
	ArchivePath   string       `json:"archive_path,omitempty"`
	DiskQuotaMB   int64        `json:"disk_quota_mb"`
	LastActiveAt  time.Time    `json:"last_active_at"`
	CreatedAt     time.Time    `json:"created_at"`
}

// ToolFunctionCall 表示模型发起的单个工具函数调用名称与 JSON 参数。
type ToolFunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// ToolCall 表示 OpenAI 兼容的 tool_calls 元素。
type ToolCall struct {
	Index    *int             `json:"index,omitempty"`
	ID       string           `json:"id"`
	Type     string           `json:"type"`
	Function ToolFunctionCall `json:"function"`
}

// ChatMessage 兼容 OpenAI /v1/chat/completions 消息格式（Content 保留 json.RawMessage 以无损兼容字符串与多模态数组）。
type ChatMessage struct {
	Role             string          `json:"role"`
	Content          json.RawMessage `json:"content,omitempty"`
	ReasoningContent string          `json:"reasoning_content,omitempty"`
	Name             string          `json:"name,omitempty"`
	ToolCalls        []ToolCall      `json:"tool_calls,omitempty"`
	ToolCallID       string          `json:"tool_call_id,omitempty"`
}

// ToolDefinition 表示注入或客户端自带的 OpenAI 函数工具定义。
type ToolDefinition struct {
	Type     string          `json:"type"`
	Function json.RawMessage `json:"function"`
}

// TurnTrajectory 保存单轮对话结束时的消息前缀锚点哈希、绑定沙箱及服务端隐藏执行的完整工具调用链。
type TurnTrajectory struct {
	AnchorHash       string        `json:"anchor_hash"`
	UserID           int64         `json:"user_id"`
	ChannelID        int64         `json:"channel_id"`
	SandboxID        string        `json:"sandbox_id"`
	ExpandedMessages []ChatMessage `json:"expanded_messages"`
	CreatedAt        time.Time     `json:"created_at"`
}

// ResponseRecord 保存 /v1/responses 协议的有状态响应链，支持 previous_response_id 跨轮续接与 background 异步执行。
type ResponseRecord struct {
	ResponseID         string        `json:"response_id"`
	PreviousResponseID string        `json:"previous_response_id,omitempty"`
	UserID             int64         `json:"user_id"`
	ChannelID          int64         `json:"channel_id"`
	SandboxID          string        `json:"sandbox_id"`
	Model              string        `json:"model"`
	Status             string        `json:"status,omitempty"`
	ErrorText          string        `json:"error_text,omitempty"`
	HistoryMessages    []ChatMessage `json:"history_messages"`
	ResponseJSON       []byte        `json:"response_json"`
	CreatedAt          time.Time     `json:"created_at"`
}

// UserFile 表示通过 /v1/files 上传暂存的用户文件元数据，可挂载或拷贝至任意沙箱工作区。
type UserFile struct {
	ID          string    `json:"id"`
	UserID      int64     `json:"user_id"`
	Filename    string    `json:"filename"`
	Purpose     string    `json:"purpose"`
	Bytes       int64     `json:"bytes"`
	StoragePath string    `json:"-"`
	CreatedAt   time.Time `json:"created_at"`
}

// ContainerFileEntry 表示沙箱 /workspace 内的文件或子目录元数据。
type ContainerFileEntry struct {
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
	IsDir      bool      `json:"is_dir"`
	ModifiedAt time.Time `json:"modified_at"`
}

// Skill 表示可挂载进沙箱供模型按需读取的模块化 SKILL.md 技能包。
type Skill struct {
	ID          string    `json:"id"`
	UserID      int64     `json:"user_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Content     string    `json:"content"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// AgentProfile 表示可复用的 Agent 预设蓝图（指令、模型、关联技能包与加密环境变量）。
type AgentProfile struct {
	ID               string    `json:"id"`
	UserID           int64     `json:"user_id"`
	Name             string    `json:"name"`
	Description      string    `json:"description"`
	Model            string    `json:"model"`
	Instructions     string    `json:"instructions"`
	SkillIDs         []string  `json:"skill_ids"`
	EncryptedEnvJSON string    `json:"-"`
	EnvKeys          []string  `json:"env_keys"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

type AgentSessionStatus string

const (
	SessionIdle      AgentSessionStatus = "idle"
	SessionRunning   AgentSessionStatus = "running"
	SessionCompleted AgentSessionStatus = "completed"
	SessionFailed    AgentSessionStatus = "failed"
	SessionCancelled AgentSessionStatus = "cancelled"
)

// AgentSession 表示 /v1/agents/sessions 的持久化有状态异步会话。
type AgentSession struct {
	ID           string             `json:"id"`
	UserID       int64              `json:"user_id"`
	ChannelID    int64              `json:"channel_id"`
	AgentID      string             `json:"agent_id,omitempty"`
	SandboxID    string             `json:"sandbox_id,omitempty"`
	Model        string             `json:"model"`
	Instructions string             `json:"instructions,omitempty"`
	Title        string             `json:"title,omitempty"`
	Status       AgentSessionStatus `json:"status"`
	Messages     []ChatMessage      `json:"messages,omitempty"`
	LastSeq      int64              `json:"last_seq"`
	CreatedAt    time.Time          `json:"created_at"`
	UpdatedAt    time.Time          `json:"updated_at"`
}

// AgentSessionEvent 表示会话后台执行期间产生的带单调递增序号 seq 的持久化事件（支持断线游标续传）。
type AgentSessionEvent struct {
	SessionID string          `json:"session_id"`
	Seq       int64           `json:"seq"`
	TurnID    string          `json:"turn_id,omitempty"`
	Type      string          `json:"type"`
	Payload   json.RawMessage `json:"payload"`
	CreatedAt time.Time       `json:"created_at"`
}

type AutomationScheduleType string

const (
	AutomationPeriodic AutomationScheduleType = "periodic"
	AutomationOneTime  AutomationScheduleType = "one_time"
)

type AutomationStatus string

const (
	AutomationActive    AutomationStatus = "active"
	AutomationPaused    AutomationStatus = "paused"
	AutomationCompleted AutomationStatus = "completed"
)

type AutomationTargetType string

const (
	AutomationTargetNewSession      AutomationTargetType = "new_session"
	AutomationTargetExistingSession AutomationTargetType = "existing_session"
)

// AgentAutomation 表示兼容 OpenAI /v1/agents/automations 的定时或预约自启动 Agent 任务。
type AgentAutomation struct {
	ID              string                 `json:"id"`
	UserID          int64                  `json:"user_id"`
	ChannelID       int64                  `json:"channel_id"`
	ChannelName     string                 `json:"channel_name,omitempty"`
	AgentID         string                 `json:"agent_id,omitempty"`
	AgentName       string                 `json:"agent_name,omitempty"`
	Model           string                 `json:"model,omitempty"`
	Name            string                 `json:"name"`
	ScheduleType    AutomationScheduleType `json:"type"`
	CronExpression  string                 `json:"expression,omitempty"`
	Timezone        string                 `json:"timezone"`
	RunAt           *time.Time             `json:"run_at,omitempty"`
	TargetType      AutomationTargetType   `json:"target_type"`
	TargetSessionID string                 `json:"target_session_id,omitempty"`
	SandboxID       string                 `json:"sandbox_id,omitempty"`
	Prompt          string                 `json:"prompt"`
	Status          AutomationStatus       `json:"status"`
	NextRunAt       *time.Time             `json:"next_run_at,omitempty"`
	LastRunAt       *time.Time             `json:"last_run_at,omitempty"`
	LastStatus      string                 `json:"last_status,omitempty"`
	LastError       string                 `json:"last_error,omitempty"`
	NotifyPolicy    string                 `json:"notify_policy"` // always | on_failure | never
	CreatedByTool   bool                   `json:"created_by_tool"`
	CreatedAt       time.Time              `json:"created_at"`
	UpdatedAt       time.Time              `json:"updated_at"`
}

// AutomationInvocation 记录定时任务单次自动或手动触发的执行历史、关联会话沙箱与结果摘要。
type AutomationInvocation struct {
	ID            string     `json:"id"`
	AutomationID  string     `json:"automation_id"`
	UserID        int64      `json:"user_id"`
	TriggerSource string     `json:"trigger_source"` // scheduled | manual
	SessionID     string     `json:"session_id,omitempty"`
	TurnID        string     `json:"turn_id,omitempty"`
	SandboxID     string     `json:"sandbox_id,omitempty"`
	Status        string     `json:"status"` // running | completed | failed | skipped
	OutputPreview string     `json:"output_preview,omitempty"`
	ErrorText     string     `json:"error_text,omitempty"`
	StartedAt     time.Time  `json:"started_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
}

// DailyUsageSummary 汇总单日（UTC YYYY-MM-DD）的 Token 消耗与调用次数。
type DailyUsageSummary struct {
	Date             string `json:"date"`
	PromptTokens     int64  `json:"prompt_tokens"`
	CompletionTokens int64  `json:"completion_tokens"`
	TotalTokens      int64  `json:"total_tokens"`
	RequestCount     int    `json:"request_count"`
}

type NotificationProvider string

const (
	NotifyBark     NotificationProvider = "bark"
	NotifyTelegram NotificationProvider = "telegram"
	NotifyFeishu   NotificationProvider = "feishu"
	NotifyWeCom    NotificationProvider = "wecom"
	NotifyDiscord  NotificationProvider = "discord"
	NotifyWebhook  NotificationProvider = "webhook"
)

// NotificationChannel 保存用户的主动推送渠道（EncryptedConfigJSON 经 AES-256-GCM 加密，用于定时任务完成或告警推送）。
type NotificationChannel struct {
	ID                  int64                `json:"id"`
	UserID              int64                `json:"user_id"`
	Name                string               `json:"name"`
	Provider            NotificationProvider `json:"provider"`
	EncryptedConfigJSON string               `json:"-"`
	MaskedTarget        string               `json:"masked_target"`
	Enabled             bool                 `json:"enabled"`
	OnSuccess           bool                 `json:"on_success"`
	OnFailure           bool                 `json:"on_failure"`
	CreatedAt           time.Time            `json:"created_at"`
	UpdatedAt           time.Time            `json:"updated_at"`
}
