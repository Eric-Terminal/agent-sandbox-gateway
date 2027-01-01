// Package store 定义网关持久化存储层契约，隔离 SQLite 实现细节以便上层模块单元测试。
package store

import (
	"context"
	"errors"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

var (
	ErrNotFound          = errors.New("记录不存在")
	ErrAlreadyExists     = errors.New("记录已存在")
	ErrUnauthorized      = errors.New("凭证无效或已过期")
	ErrUserNotActive     = errors.New("账号尚未激活或已被禁用")
	ErrBootstrapClosed   = errors.New("系统已完成初始化，请使用激活码注册")
	ErrInvalidInviteCode = errors.New("激活码无效、已过期或已达使用次数上限")
)

// Repository 定义账号、激活码、Web 会话、上游渠道、网关 Key、沙箱账本与多轮轨迹的数据访问接口。
type Repository interface {
	// 用户、首管理员初始化与激活码核销注册
	CreateUser(ctx context.Context, username, passwordHash string, role model.UserRole, status model.UserStatus, maxSandboxes int) (*model.User, error)
	// BootstrapFirstAdmin 在单事务内仅当 users 表为空时创建首个管理员账号；若已存在任何用户则返回 ErrBootstrapClosed。
	BootstrapFirstAdmin(ctx context.Context, username, passwordHash string, maxSandboxes int) (*model.User, error)
	// RegisterUserWithInviteCode 在单事务内原子校验并扣减激活码可用次数，直接创建 active 状态的普通用户（若用户名冲突则回滚不扣次数）。
	RegisterUserWithInviteCode(ctx context.Context, username, passwordHash, inviteCode string, now time.Time) (*model.User, error)
	GetUserByUsername(ctx context.Context, username string) (*model.User, error)
	GetUserByID(ctx context.Context, id int64) (*model.User, error)
	CountUsers(ctx context.Context) (int, error)
	ListUsers(ctx context.Context) ([]model.User, error)
	UpdateUserStatusAndQuota(ctx context.Context, userID int64, status model.UserStatus, maxSandboxes int) error
	UpdateUserPassword(ctx context.Context, userID int64, passwordHash string) error

	// 双因素认证 (2FA)、TOTP 验证器、WebAuthn Passkey 与一次性应急恢复码管理
	SetUserTwoFactorEnabled(ctx context.Context, userID int64, enabled bool) error
	UpsertUserTOTP(ctx context.Context, totp *model.UserTOTP) error
	GetUserTOTP(ctx context.Context, userID int64) (*model.UserTOTP, error)
	// AdvanceUserTOTPStep 仅在 verified=1 且 last_used_step < newStep 时原子推进时间步，防止同一 30s 窗口内验证码并发重放。
	AdvanceUserTOTPStep(ctx context.Context, userID int64, newStep int64) (bool, error)
	DeleteUserTOTP(ctx context.Context, userID int64) error
	CreateUserPasskey(ctx context.Context, pk *model.UserPasskey) (*model.UserPasskey, error)
	GetUserPasskeyByCredentialID(ctx context.Context, credentialID string) (*model.UserPasskey, error)
	ListUserPasskeys(ctx context.Context, userID int64) ([]model.UserPasskey, error)
	UpdateUserPasskeyUsage(ctx context.Context, passkeyID int64, signCount uint32, usedAt time.Time) error
	RenameUserPasskey(ctx context.Context, userID, passkeyID int64, name string) error
	DeleteUserPasskey(ctx context.Context, userID, passkeyID int64) error
	ReplaceUserRecoveryCodes(ctx context.Context, userID int64, codeHashes []string) error
	ConsumeUserRecoveryCode(ctx context.Context, userID int64, codeHash string, usedAt time.Time) (bool, error)
	CountUnusedRecoveryCodes(ctx context.Context, userID int64) (int, error)
	// ResetUserMFA 在单事务内关闭指定用户的 2FA 开关并清空其 TOTP、Passkey 与恢复码（供管理员应急解锁丢失设备的成员）。
	ResetUserMFA(ctx context.Context, userID int64) error

	// 注册激活码管理
	CreateInviteCode(ctx context.Context, invite *model.InviteCode) (*model.InviteCode, error)
	ListInviteCodes(ctx context.Context) ([]model.InviteCode, error)
	DeleteInviteCode(ctx context.Context, inviteID int64) error

	// Web 登录会话管理 (存储随机 Session Token 的 SHA-256 哈希)
	CreateWebSession(ctx context.Context, tokenHash string, userID int64, expiresAt time.Time) error
	GetUserByWebSession(ctx context.Context, tokenHash string, now time.Time) (*model.User, error)
	DeleteWebSession(ctx context.Context, tokenHash string) error
	DeleteUserWebSessions(ctx context.Context, userID int64) error

	// 上游渠道管理（含管理员全局公共共享渠道）
	CreateUpstreamChannel(ctx context.Context, ch *model.UpstreamChannel) (*model.UpstreamChannel, error)
	UpdateUpstreamChannel(ctx context.Context, ch *model.UpstreamChannel) error
	DeleteUpstreamChannel(ctx context.Context, userID, channelID int64) error
	GetUpstreamChannel(ctx context.Context, userID, channelID int64) (*model.UpstreamChannel, error)
	// GetAccessibleUpstreamChannel 查询用户自有渠道或全站公共共享渠道（is_shared=1），供定时任务执行与 Key 绑定校验。
	GetAccessibleUpstreamChannel(ctx context.Context, userID, channelID int64) (*model.UpstreamChannel, error)
	ListUpstreamChannels(ctx context.Context, userID int64) ([]model.UpstreamChannel, error)
	// ListAvailableChannelsForUser 返回用户自有渠道及全站公共共享渠道（供签发 ek_ Key 与创建定时任务下拉选择）。
	ListAvailableChannelsForUser(ctx context.Context, userID int64) ([]model.UpstreamChannel, error)

	// 网关专属 API Key 与每日熔断限额管理
	CreateGatewayKey(ctx context.Context, key *model.GatewayKey) (*model.GatewayKey, error)
	UpdateGatewayKeyLimits(ctx context.Context, userID, keyID int64, dailyTokenLimit int64, dailyRequestLimit int) error
	GetGatewayKeyByID(ctx context.Context, userID, keyID int64) (*model.GatewayKey, error)
	ListGatewayKeys(ctx context.Context, userID int64) ([]model.GatewayKey, error)
	DeleteGatewayKey(ctx context.Context, userID, keyID int64) error
	// LookupGatewayKey 通过 ek_ Key 的 SHA-256 哈希一次性联表查出所属 User 与 UpstreamChannel，并顺带刷新 last_used_at。
	LookupGatewayKey(ctx context.Context, keyHash string) (*model.User, *model.UpstreamChannel, int64, error)

	// Token 用量统计与日熔断账本（usageDate 格式固定为 UTC "YYYY-MM-DD"）
	RecordTokenUsage(ctx context.Context, usageDate string, userID, gatewayKeyID, channelID, promptTokens, completionTokens int64, requests int) error
	GetKeyDailyUsage(ctx context.Context, usageDate string, gatewayKeyID int64) (totalTokens int64, requestCount int, err error)
	GetUserSharedChannelDailyUsage(ctx context.Context, usageDate string, userID, channelID int64) (totalTokens int64, requestCount int, err error)
	GetUserDailyUsage(ctx context.Context, usageDate string, userID int64) (model.DailyUsageSummary, error)
	GetGlobalDailyUsage(ctx context.Context, usageDate string) (model.DailyUsageSummary, error)

	// 主动消息推送渠道管理（Bark / Telegram / 飞书 / 企微 / Discord / Webhook）
	CreateNotificationChannel(ctx context.Context, nc *model.NotificationChannel) (*model.NotificationChannel, error)
	UpdateNotificationChannel(ctx context.Context, nc *model.NotificationChannel) error
	GetNotificationChannel(ctx context.Context, userID, id int64) (*model.NotificationChannel, error)
	ListNotificationChannels(ctx context.Context, userID int64) ([]model.NotificationChannel, error)
	DeleteNotificationChannel(ctx context.Context, userID, id int64) error

	// 用户级持久化沙箱环境变量管理（按 (user_id, key) 唯一索引幂等创建或覆盖更新）
	UpsertUserSandboxEnv(ctx context.Context, env *model.SandboxEnvVar) (*model.SandboxEnvVar, error)
	ListUserSandboxEnvs(ctx context.Context, userID int64) ([]model.SandboxEnvVar, error)
	DeleteUserSandboxEnv(ctx context.Context, userID, envID int64) error

	// 用户上传文件库管理 (/v1/files)
	CreateUserFile(ctx context.Context, f *model.UserFile) (*model.UserFile, error)
	GetUserFile(ctx context.Context, userID int64, fileID string) (*model.UserFile, error)
	ListUserFiles(ctx context.Context, userID int64) ([]model.UserFile, error)
	DeleteUserFile(ctx context.Context, userID int64, fileID string) (*model.UserFile, error)

	// 模块化技能包管理 (/v1/skills)
	CreateSkill(ctx context.Context, sk *model.Skill) (*model.Skill, error)
	UpdateSkill(ctx context.Context, sk *model.Skill) (*model.Skill, error)
	GetSkill(ctx context.Context, userID int64, skillID string) (*model.Skill, error)
	ListSkills(ctx context.Context, userID int64) ([]model.Skill, error)
	DeleteSkill(ctx context.Context, userID int64, skillID string) error

	// Agent 预设蓝图管理 (/v1/agents)
	CreateAgentProfile(ctx context.Context, ag *model.AgentProfile) (*model.AgentProfile, error)
	UpdateAgentProfile(ctx context.Context, ag *model.AgentProfile) (*model.AgentProfile, error)
	GetAgentProfile(ctx context.Context, userID int64, agentID string) (*model.AgentProfile, error)
	ListAgentProfiles(ctx context.Context, userID int64) ([]model.AgentProfile, error)
	DeleteAgentProfile(ctx context.Context, userID int64, agentID string) error

	// 异步有状态会话与事件流管理 (/v1/agents/sessions)
	CreateAgentSession(ctx context.Context, sess *model.AgentSession) (*model.AgentSession, error)
	GetAgentSession(ctx context.Context, userID int64, sessionID string) (*model.AgentSession, error)
	ListAgentSessions(ctx context.Context, userID int64) ([]model.AgentSession, error)
	UpdateAgentSession(ctx context.Context, sess *model.AgentSession) error
	DeleteAgentSession(ctx context.Context, userID int64, sessionID string) error
	AppendAgentSessionEvent(ctx context.Context, sessionID, turnID, eventType string, payload []byte) (*model.AgentSessionEvent, error)
	ListAgentSessionEventsAfter(ctx context.Context, sessionID string, afterSeq int64, limit int) ([]model.AgentSessionEvent, error)

	// 定时与预约自启动任务管理 (/v1/agents/automations)
	CreateAutomation(ctx context.Context, auto *model.AgentAutomation) (*model.AgentAutomation, error)
	UpdateAutomation(ctx context.Context, auto *model.AgentAutomation) (*model.AgentAutomation, error)
	GetAutomation(ctx context.Context, userID int64, automationID string) (*model.AgentAutomation, error)
	ListAutomations(ctx context.Context, userID int64) ([]model.AgentAutomation, error)
	DeleteAutomation(ctx context.Context, userID int64, automationID string) error
	// ListDueAutomations 返回所有已到触发时刻（status='active' 且 next_run_at <= now）的有效激活用户任务（若所属用户已被禁用则自动置为 paused）。
	ListDueAutomations(ctx context.Context, now time.Time, limit int) ([]model.AgentAutomation, error)
	CreateAutomationInvocation(ctx context.Context, inv *model.AutomationInvocation) (*model.AutomationInvocation, error)
	UpdateAutomationInvocation(ctx context.Context, inv *model.AutomationInvocation) error
	ListAutomationInvocations(ctx context.Context, userID int64, automationID string, limit int) ([]model.AutomationInvocation, error)

	// 沙箱账本持久化
	UpsertSandbox(ctx context.Context, info *model.SandboxInfo) error
	GetSandbox(ctx context.Context, sandboxID string) (*model.SandboxInfo, error)
	ListSandboxesByUser(ctx context.Context, userID int64) ([]model.SandboxInfo, error)
	ListAllSandboxes(ctx context.Context) ([]model.SandboxInfo, error)
	DeleteSandboxRecord(ctx context.Context, sandboxID string) error

	// 多轮轨迹锚点与 Responses API 状态链
	SaveTurnTrajectory(ctx context.Context, traj *model.TurnTrajectory) error
	GetTurnTrajectoriesByHashes(ctx context.Context, userID int64, hashes []string) (map[string]model.TurnTrajectory, error)
	SaveResponseRecord(ctx context.Context, rec *model.ResponseRecord) error
	GetResponseRecord(ctx context.Context, userID int64, responseID string) (*model.ResponseRecord, error)
	// DeleteSandboxTrajectories 清理绑定指定沙箱的所有多轮轨迹锚点与 Responses 记录（随沙箱物理销毁同步调用）。
	DeleteSandboxTrajectories(ctx context.Context, sandboxID string) error
	// PruneExpiredData 定期清理已过期的 Web 会话及早于 trajectoryCutoff 的陈旧对话轨迹与 Responses 记录。
	PruneExpiredData(ctx context.Context, now, trajectoryCutoff time.Time) error

	Close() error
}
