// Package store 定义网关持久化存储层契约，隔离 SQLite 实现细节以便上层模块单元测试。
package store

import (
	"context"
	"errors"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
)

var (
	ErrNotFound      = errors.New("记录不存在")
	ErrAlreadyExists = errors.New("记录已存在")
	ErrUnauthorized  = errors.New("凭证无效或已过期")
	ErrUserNotActive = errors.New("账号尚未激活或已被禁用")
)

// Repository 定义账号、Web 会话、上游渠道、网关 Key、沙箱账本与多轮轨迹的数据访问接口。
type Repository interface {
	// 用户与审批管理
	CreateUser(ctx context.Context, username, passwordHash string, role model.UserRole, status model.UserStatus, maxSandboxes int) (*model.User, error)
	GetUserByUsername(ctx context.Context, username string) (*model.User, error)
	GetUserByID(ctx context.Context, id int64) (*model.User, error)
	CountUsers(ctx context.Context) (int, error)
	ListUsers(ctx context.Context) ([]model.User, error)
	UpdateUserStatusAndQuota(ctx context.Context, userID int64, status model.UserStatus, maxSandboxes int) error

	// Web 登录会话管理 (存储随机 Session Token 的 SHA-256 哈希)
	CreateWebSession(ctx context.Context, tokenHash string, userID int64, expiresAt time.Time) error
	GetUserByWebSession(ctx context.Context, tokenHash string, now time.Time) (*model.User, error)
	DeleteWebSession(ctx context.Context, tokenHash string) error
	DeleteUserWebSessions(ctx context.Context, userID int64) error

	// 上游渠道管理
	CreateUpstreamChannel(ctx context.Context, ch *model.UpstreamChannel) (*model.UpstreamChannel, error)
	UpdateUpstreamChannel(ctx context.Context, ch *model.UpstreamChannel) error
	DeleteUpstreamChannel(ctx context.Context, userID, channelID int64) error
	GetUpstreamChannel(ctx context.Context, userID, channelID int64) (*model.UpstreamChannel, error)
	ListUpstreamChannels(ctx context.Context, userID int64) ([]model.UpstreamChannel, error)

	// 网关专属 API Key 管理
	CreateGatewayKey(ctx context.Context, key *model.GatewayKey) (*model.GatewayKey, error)
	ListGatewayKeys(ctx context.Context, userID int64) ([]model.GatewayKey, error)
	DeleteGatewayKey(ctx context.Context, userID, keyID int64) error
	// LookupGatewayKey 通过 ek_ Key 的 SHA-256 哈希一次性联表查出所属 User 与 UpstreamChannel，并异步/顺带刷新 last_used_at。
	LookupGatewayKey(ctx context.Context, keyHash string) (*model.User, *model.UpstreamChannel, int64, error)

	// 用户级持久化沙箱环境变量管理（按 (user_id, key) 唯一索引幂等创建或覆盖更新）
	UpsertUserSandboxEnv(ctx context.Context, env *model.SandboxEnvVar) (*model.SandboxEnvVar, error)
	ListUserSandboxEnvs(ctx context.Context, userID int64) ([]model.SandboxEnvVar, error)
	DeleteUserSandboxEnv(ctx context.Context, userID, envID int64) error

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

	Close() error
}
