package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/go-sql-driver/mysql"
)

func TestOpenFactory(t *testing.T) {
	ctx := context.Background()

	t.Run("默认空驱动打开本地SQLite文件", func(t *testing.T) {
		tmpDir := t.TempDir()
		cfg := config.Default()
		cfg.DataDir = tmpDir
		cfg.Database.Driver = ""
		cfg.Database.DSN = ""

		repo, err := Open(cfg)
		if err != nil {
			t.Fatalf("Open 默认配置失败: %v", err)
		}
		defer repo.Close()

		if _, ok := repo.(*SQLiteStore); !ok {
			t.Fatalf("期望返回 *SQLiteStore，实际得到 %T", repo)
		}
		if _, err := os.Stat(filepath.Join(tmpDir, "gateway.db")); err != nil {
			t.Fatalf("期望在 DataDir 下创建 gateway.db: %v", err)
		}
		count, err := repo.CountUsers(ctx)
		if err != nil || count != 0 {
			t.Fatalf("期望新库用户数为 0，得到 count=%d err=%v", count, err)
		}
	})

	t.Run("SQLite显式内存DSN", func(t *testing.T) {
		cfg := config.Default()
		cfg.Database.Driver = "SQLite"
		cfg.Database.DSN = ":memory:"

		repo, err := Open(cfg)
		if err != nil {
			t.Fatalf("Open SQLite 内存库失败: %v", err)
		}
		defer repo.Close()
	})

	t.Run("未知驱动报错", func(t *testing.T) {
		cfg := config.Default()
		cfg.Database.Driver = "postgres"
		if _, err := Open(cfg); err == nil {
			t.Fatal("未知驱动应返回错误")
		}
	})

	t.Run("MySQL空DSN报错", func(t *testing.T) {
		cfg := config.Default()
		cfg.Database.Driver = "mysql"
		cfg.Database.DSN = "   "
		if _, err := Open(cfg); err == nil {
			t.Fatal("MySQL 空 DSN 应返回错误")
		}
	})
}

func TestNormalizeMySQLDSN(t *testing.T) {
	t.Run("补齐默认utf8mb4与超时参数", func(t *testing.T) {
		out, err := NormalizeMySQLDSN("asg:secret@tcp(127.0.0.1:3306)/gateway")
		if err != nil {
			t.Fatalf("NormalizeMySQLDSN 失败: %v", err)
		}
		mc, err := mysql.ParseDSN(out)
		if err != nil {
			t.Fatalf("解析规范化后的 DSN 失败: %v", err)
		}
		if mc.Timeout != 10*time.Second {
			t.Fatalf("期望 Timeout=10s，得到 %v", mc.Timeout)
		}
		if mc.ReadTimeout != 30*time.Second {
			t.Fatalf("期望 ReadTimeout=30s，得到 %v", mc.ReadTimeout)
		}
		if mc.WriteTimeout != 30*time.Second {
			t.Fatalf("期望 WriteTimeout=30s，得到 %v", mc.WriteTimeout)
		}
		_, rawQ, _ := strings.Cut(out, "?")
		qv, err := url.ParseQuery(rawQ)
		if err != nil {
			t.Fatalf("解析 DSN 查询参数失败: %v", err)
		}
		if got := qv["charset"]; len(got) != 1 || got[0] != "utf8mb4" {
			t.Fatalf("期望唯一默认 charset=utf8mb4，得到 %v (dsn=%s)", got, out)
		}
		if !mc.ClientFoundRows {
			t.Fatal("期望默认开启 ClientFoundRows 以对齐 SQLite RowsAffected 语义")
		}
	})

	t.Run("保留用户显式指定的参数", func(t *testing.T) {
		raw := "asg:secret@tcp(10.0.0.2:3307)/gw?charset=utf8mb4_bin&timeout=5s&readTimeout=12s&writeTimeout=15s&clientFoundRows=false"
		out, err := NormalizeMySQLDSN(raw)
		if err != nil {
			t.Fatalf("NormalizeMySQLDSN 失败: %v", err)
		}
		mc, err := mysql.ParseDSN(out)
		if err != nil {
			t.Fatalf("解析规范化后的 DSN 失败: %v", err)
		}
		if mc.Timeout != 5*time.Second || mc.ReadTimeout != 12*time.Second || mc.WriteTimeout != 15*time.Second {
			t.Fatalf("未保留用户显式超时参数: timeout=%v read=%v write=%v", mc.Timeout, mc.ReadTimeout, mc.WriteTimeout)
		}
		_, rawQ, _ := strings.Cut(out, "?")
		qv, err := url.ParseQuery(rawQ)
		if err != nil {
			t.Fatalf("解析 DSN 查询参数失败: %v", err)
		}
		if got := qv["charset"]; len(got) != 1 || got[0] != "utf8mb4_bin" {
			t.Fatalf("未保留唯一用户显式 charset，得到 %v (dsn=%s)", got, out)
		}
		if mc.ClientFoundRows {
			t.Fatal("未保留用户显式 clientFoundRows=false")
		}
	})

	t.Run("拒绝空或非法DSN", func(t *testing.T) {
		if _, err := NormalizeMySQLDSN("  "); err == nil {
			t.Fatal("空 DSN 应报错")
		}
		if _, err := NormalizeMySQLDSN("not-a-valid-dsn-without-slash"); err == nil {
			t.Fatal("非法 DSN 应报错")
		}
	})
}

func TestMySQLErrorMapping(t *testing.T) {
	dupErr := fmt.Errorf("wrapped: %w", &mysql.MySQLError{Number: 1062, Message: "Duplicate entry"})
	if !isUniqueConstraintErr(dupErr) {
		t.Fatal("MySQL Error 1062 应识别为唯一键冲突")
	}
	if isForeignKeyConstraintErr(dupErr) {
		t.Fatal("MySQL Error 1062 不应识别为外键冲突")
	}

	fkChildErr := fmt.Errorf("wrapped: %w", &mysql.MySQLError{Number: 1452, Message: "Cannot add or update a child row"})
	if !isForeignKeyConstraintErr(fkChildErr) {
		t.Fatal("MySQL Error 1452 应识别为外键冲突")
	}
	fkParentErr := &mysql.MySQLError{Number: 1451, Message: "Cannot delete or update a parent row"}
	if !isForeignKeyConstraintErr(fkParentErr) {
		t.Fatal("MySQL Error 1451 应识别为外键冲突")
	}

	syntaxErr := &mysql.MySQLError{Number: 1064, Message: "SQL syntax error"}
	if isUniqueConstraintErr(syntaxErr) || isForeignKeyConstraintErr(syntaxErr) {
		t.Fatal("MySQL Error 1064 不应被识别为约束冲突")
	}
}

// ---------- 内存 SQL 协议拦截测试驱动（验证 MySQL 方言 DDL、UPSERT 与命名锁） ----------

type mockMySQLRecorder struct {
	mu              sync.Mutex
	queries         []string
	infoSchemaCount int64
	bootstrapCount  int64
	getLockResult   int64
}

func (r *mockMySQLRecorder) record(q string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queries = append(r.queries, q)
}

func (r *mockMySQLRecorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.queries))
	copy(out, r.queries)
	return out
}

func (r *mockMySQLRecorder) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.queries = nil
}

var (
	mockMySQLDriverOnce sync.Once
	mockMySQLRegistryMu sync.Mutex
	mockMySQLRecorders  = map[string]*mockMySQLRecorder{}
)

func openMockMySQLStore(t *testing.T) (*SQLiteStore, *mockMySQLRecorder) {
	t.Helper()
	mockMySQLDriverOnce.Do(func() {
		sql.Register("mysql_mock_test", &mockMySQLDriver{})
	})

	rec := &mockMySQLRecorder{
		infoSchemaCount: 1,
		bootstrapCount:  0,
		getLockResult:   1,
	}
	dsn := fmt.Sprintf("mock-%s-%d", t.Name(), time.Now().UnixNano())
	mockMySQLRegistryMu.Lock()
	mockMySQLRecorders[dsn] = rec
	mockMySQLRegistryMu.Unlock()

	db, err := sql.Open("mysql_mock_test", dsn)
	if err != nil {
		t.Fatalf("打开 mock MySQL DB 失败: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		mockMySQLRegistryMu.Lock()
		delete(mockMySQLRecorders, dsn)
		mockMySQLRegistryMu.Unlock()
	})
	return &SQLiteStore{db: db, dialect: dialectMySQL}, rec
}

type mockMySQLDriver struct{}

func (d *mockMySQLDriver) Open(name string) (driver.Conn, error) {
	mockMySQLRegistryMu.Lock()
	rec := mockMySQLRecorders[name]
	mockMySQLRegistryMu.Unlock()
	if rec == nil {
		return nil, fmt.Errorf("未找到 mock recorder: %s", name)
	}
	return &mockMySQLConn{rec: rec}, nil
}

type mockMySQLConn struct {
	rec *mockMySQLRecorder
}

func (c *mockMySQLConn) Prepare(query string) (driver.Stmt, error) {
	return nil, errors.New("mock 驱动使用直连 ExecContext/QueryContext")
}
func (c *mockMySQLConn) Close() error              { return nil }
func (c *mockMySQLConn) Begin() (driver.Tx, error) { return &mockMySQLTx{}, nil }
func (c *mockMySQLConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	return &mockMySQLTx{}, nil
}

func (c *mockMySQLConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.rec.record(query)
	return mockMySQLResult{lastID: 1, affected: 1}, nil
}

type mockMySQLResult struct {
	lastID   int64
	affected int64
}

func (r mockMySQLResult) LastInsertId() (int64, error) { return r.lastID, nil }
func (r mockMySQLResult) RowsAffected() (int64, error) { return r.affected, nil }

func (c *mockMySQLConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.rec.record(query)
	upper := strings.ToUpper(query)
	switch {
	case strings.Contains(upper, "INFORMATION_SCHEMA.COLUMNS"):
		c.rec.mu.Lock()
		cnt := c.rec.infoSchemaCount
		c.rec.mu.Unlock()
		return newMockRows([]string{"cnt"}, [][]driver.Value{{cnt}}), nil
	case strings.Contains(upper, "GET_LOCK"):
		c.rec.mu.Lock()
		locked := c.rec.getLockResult
		c.rec.mu.Unlock()
		return newMockRows([]string{"locked"}, [][]driver.Value{{locked}}), nil
	case strings.Contains(upper, "SELECT COUNT(*) FROM USERS"):
		c.rec.mu.Lock()
		cnt := c.rec.bootstrapCount
		c.rec.mu.Unlock()
		return newMockRows([]string{"cnt"}, [][]driver.Value{{cnt}}), nil
	case strings.Contains(upper, "FROM USER_SANDBOX_ENVS"):
		nowNS := time.Now().UTC().UnixNano()
		return newMockRows(
			[]string{"id", "user_id", "env_key", "encrypted_value", "masked_value", "description", "created_at", "updated_at"},
			[][]driver.Value{{int64(1), int64(1), "API_TOKEN", "enc", "****", "desc", nowNS, nowNS}},
		), nil
	default:
		return newMockRows([]string{"col"}, nil), nil
	}
}

type mockMySQLTx struct{}

func (tx *mockMySQLTx) Commit() error   { return nil }
func (tx *mockMySQLTx) Rollback() error { return nil }

type mockMySQLRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func newMockRows(cols []string, data [][]driver.Value) *mockMySQLRows {
	return &mockMySQLRows{cols: cols, data: data}
}

func (r *mockMySQLRows) Columns() []string { return r.cols }
func (r *mockMySQLRows) Close() error      { return nil }
func (r *mockMySQLRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

func TestMySQLMigrateDDLAndIdempotentAlter(t *testing.T) {
	s, rec := openMockMySQLStore(t)

	// 场景 1：列已存在时不执行 ALTER TABLE。
	if err := s.migrateMySQL(); err != nil {
		t.Fatalf("migrateMySQL 执行失败: %v", err)
	}

	expectedTables := []string{
		"users", "user_totp", "user_passkeys", "user_recovery_codes",
		"invite_codes", "web_sessions", "upstream_channels", "gateway_keys",
		"user_sandbox_envs", "sandboxes", "turn_trajectories", "response_records",
		"user_files", "skills", "agent_profiles", "agent_sessions",
		"agent_session_events", "agent_automations", "automation_invocations",
		"daily_usage_stats", "notification_channels",
	}

	// 检测任意 TEXT/LONGTEXT/BLOB/LONGBLOB 列上违规携带 DEFAULT 的模式。
	illegalDefaultRe := regexp.MustCompile(`(?i)\b(TINYTEXT|TEXT|MEDIUMTEXT|LONGTEXT|TINYBLOB|BLOB|MEDIUMBLOB|LONGBLOB)\b[^,\n]*\bDEFAULT\b`)
	createTableRe := regexp.MustCompile(`(?i)CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+([a-z0-9_]+)`)

	seenTables := make(map[string]bool, len(expectedTables))
	infoSchemaChecks := 0
	alterCount := 0

	for _, q := range rec.snapshot() {
		upper := strings.ToUpper(q)
		if strings.Contains(upper, "CREATE INDEX") {
			t.Fatalf("MySQL DDL 不应包含独立 CREATE INDEX 语句: %s", q)
		}
		if m := createTableRe.FindStringSubmatch(q); len(m) == 2 {
			tbl := strings.ToLower(m[1])
			seenTables[tbl] = true
			if !strings.Contains(q, "ENGINE=InnoDB") || !strings.Contains(q, "DEFAULT CHARSET=utf8mb4") {
				t.Fatalf("数据表 %s 缺少 ENGINE=InnoDB 或 DEFAULT CHARSET=utf8mb4", tbl)
			}
			if illegalDefaultRe.MatchString(q) {
				t.Fatalf("数据表 %s 在 TEXT/LONGTEXT/BLOB 列上非法声明了 DEFAULT:\n%s", tbl, q)
			}
		}
		if strings.Contains(upper, "INFORMATION_SCHEMA.COLUMNS") {
			infoSchemaChecks++
		}
		if strings.Contains(upper, "ALTER TABLE") {
			alterCount++
		}
	}

	if len(seenTables) != len(expectedTables) {
		t.Fatalf("期望 21 张表，实际建表 %d 张", len(seenTables))
	}
	for _, tbl := range expectedTables {
		if !seenTables[tbl] {
			t.Fatalf("缺少 MySQL 建表语句: %s", tbl)
		}
	}
	if infoSchemaChecks != 13 {
		t.Fatalf("期望执行 13 次 INFORMATION_SCHEMA.COLUMNS 检查，实际 %d 次", infoSchemaChecks)
	}
	if alterCount != 0 {
		t.Fatalf("列已存在时不应执行 ALTER TABLE，实际执行 %d 次", alterCount)
	}

	// 场景 2：模拟旧库缺列时幂等补齐 13 列。
	rec.reset()
	rec.mu.Lock()
	rec.infoSchemaCount = 0
	rec.mu.Unlock()
	if err := s.migrateMySQL(); err != nil {
		t.Fatalf("旧库补列 migrateMySQL 失败: %v", err)
	}
	alterCount = 0
	for _, q := range rec.snapshot() {
		if strings.Contains(strings.ToUpper(q), "ALTER TABLE") {
			alterCount++
			if illegalDefaultRe.MatchString(q) {
				t.Fatalf("ALTER TABLE 语句非法在 TEXT/BLOB 上声明 DEFAULT: %s", q)
			}
		}
	}
	if alterCount != 13 {
		t.Fatalf("期望补齐 13 列 ALTER TABLE，实际执行 %d 次", alterCount)
	}
}

func TestMySQLDialectUpsertsAndLock(t *testing.T) {
	ctx := context.Background()
	s, rec := openMockMySQLStore(t)

	assertUpsert := func(name string, fn func() error) {
		t.Helper()
		rec.reset()
		if err := fn(); err != nil {
			t.Fatalf("%s 执行失败: %v", name, err)
		}
		foundDuplicateKey := false
		for _, q := range rec.snapshot() {
			upper := strings.ToUpper(q)
			if strings.Contains(upper, "ON CONFLICT") {
				t.Fatalf("%s 在 MySQL 模式下不应发出 ON CONFLICT: %s", name, q)
			}
			if strings.Contains(upper, "ON DUPLICATE KEY UPDATE") {
				foundDuplicateKey = true
			}
		}
		if !foundDuplicateKey {
			t.Fatalf("%s 在 MySQL 模式下未发出 ON DUPLICATE KEY UPDATE，记录到的 SQL: %v", name, rec.snapshot())
		}
	}

	assertUpsert("CreateWebSession", func() error {
		return s.CreateWebSession(ctx, "tok-hash", 1, time.Now().Add(time.Hour))
	})
	assertUpsert("UpsertUserSandboxEnv", func() error {
		_, err := s.UpsertUserSandboxEnv(ctx, &model.SandboxEnvVar{
			UserID: 1, Key: "API_TOKEN", EncryptedValue: "enc", MaskedValue: "****",
		})
		return err
	})
	assertUpsert("UpsertSandbox", func() error {
		return s.UpsertSandbox(ctx, &model.SandboxInfo{
			ID: "sbx-1", UserID: 1, State: model.SandboxHot,
		})
	})
	assertUpsert("SaveTurnTrajectory", func() error {
		return s.SaveTurnTrajectory(ctx, &model.TurnTrajectory{
			AnchorHash: "h1", UserID: 1, ChannelID: 1, SandboxID: "sbx-1",
		})
	})
	assertUpsert("SaveResponseRecord", func() error {
		return s.SaveResponseRecord(ctx, &model.ResponseRecord{
			ResponseID: "resp-1", UserID: 1, ChannelID: 1, SandboxID: "sbx-1",
		})
	})
	assertUpsert("UpsertUserTOTP", func() error {
		return s.UpsertUserTOTP(ctx, &model.UserTOTP{
			UserID: 1, EncryptedSecret: "enc-secret", Verified: true, LastUsedStep: 100,
		})
	})

	// 验证 CreateAutomationInvocation 历史裁剪使用兼容派生表子查询。
	rec.reset()
	if _, err := s.CreateAutomationInvocation(ctx, &model.AutomationInvocation{
		ID: "inv-1", AutomationID: "auto-1", UserID: 1, TriggerSource: "schedule", Status: "running",
	}); err != nil {
		t.Fatalf("CreateAutomationInvocation 失败: %v", err)
	}
	foundDerivedPrune := false
	for _, q := range rec.snapshot() {
		if strings.Contains(q, "DELETE FROM automation_invocations") && strings.Contains(q, "AS keep_rows") {
			foundDerivedPrune = true
		}
	}
	if !foundDerivedPrune {
		t.Fatalf("CreateAutomationInvocation 未使用派生表兼容裁剪语句: %v", rec.snapshot())
	}

	// 验证 BootstrapFirstAdmin 在 MySQL 模式下获取并释放会话级命名锁。
	rec.reset()
	u, err := s.BootstrapFirstAdmin(ctx, "admin", "hash", 5)
	if err != nil {
		t.Fatalf("BootstrapFirstAdmin 失败: %v", err)
	}
	if u.Username != "admin" {
		t.Fatalf("期望用户名 admin，得到 %q", u.Username)
	}
	hasGetLock, hasReleaseLock := false, false
	for _, q := range rec.snapshot() {
		if strings.Contains(q, "GET_LOCK('asg_bootstrap_first_admin'") {
			hasGetLock = true
		}
		if strings.Contains(q, "RELEASE_LOCK('asg_bootstrap_first_admin')") {
			hasReleaseLock = true
		}
	}
	if !hasGetLock || !hasReleaseLock {
		t.Fatalf("BootstrapFirstAdmin 缺少 GET_LOCK/RELEASE_LOCK: get=%v release=%v queries=%v", hasGetLock, hasReleaseLock, rec.snapshot())
	}

	// 当已有用户时，应返回 ErrBootstrapClosed 并仍释放命名锁。
	rec.reset()
	rec.mu.Lock()
	rec.bootstrapCount = 1
	rec.mu.Unlock()
	_, err = s.BootstrapFirstAdmin(ctx, "admin2", "hash", 5)
	if !errors.Is(err, ErrBootstrapClosed) {
		t.Fatalf("期望返回 ErrBootstrapClosed，得到 %v", err)
	}
	hasReleaseLock = false
	for _, q := range rec.snapshot() {
		if strings.Contains(q, "RELEASE_LOCK('asg_bootstrap_first_admin')") {
			hasReleaseLock = true
		}
	}
	if !hasReleaseLock {
		t.Fatalf("BootstrapFirstAdmin 失败分支未释放命名锁: %v", rec.snapshot())
	}
}

func TestMySQLIntegration(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("ASG_TEST_MYSQL_DSN"))
	if dsn == "" {
		t.Skip("未设置 ASG_TEST_MYSQL_DSN，跳过真实 MySQL 集成测试")
	}

	ctx := context.Background()
	cfg := config.Default()
	cfg.Database.Driver = "mysql"
	cfg.Database.DSN = dsn

	repo, err := Open(cfg)
	if err != nil {
		t.Fatalf("连接真实 MySQL 失败: %v", err)
	}
	defer repo.Close()

	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	user, err := repo.CreateUser(ctx, "it_user_"+suffix, "pw_hash", model.RoleAdmin, model.StatusActive, 5)
	if err != nil {
		t.Fatalf("CreateUser 失败: %v", err)
	}

	// 邀请码与注册核销
	invCode, err := repo.CreateInviteCode(ctx, &model.InviteCode{
		Code: "INV" + suffix[len(suffix)-6:], Note: "mysql integration", MaxUses: 1, MaxConcurrentSandboxes: 2, CreatedBy: user.ID,
	})
	if err != nil {
		t.Fatalf("CreateInviteCode 失败: %v", err)
	}
	defer func() { _ = repo.DeleteInviteCode(ctx, invCode.ID) }()

	regUser, err := repo.RegisterUserWithInviteCode(ctx, "it_reg_"+suffix, "pw2", invCode.Code, time.Now().UTC())
	if err != nil {
		t.Fatalf("RegisterUserWithInviteCode 失败: %v", err)
	}
	if regUser.InviteCode != invCode.Code {
		t.Fatalf("邀请码未回写，得到 %q", regUser.InviteCode)
	}

	// Web Session UPSERT
	tokHash := "tok_" + suffix
	if err := repo.CreateWebSession(ctx, tokHash, user.ID, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("CreateWebSession 首次失败: %v", err)
	}
	if err := repo.CreateWebSession(ctx, tokHash, user.ID, time.Now().Add(2*time.Hour)); err != nil {
		t.Fatalf("CreateWebSession 覆盖失败: %v", err)
	}
	if gotU, err := repo.GetUserByWebSession(ctx, tokHash, time.Now()); err != nil || gotU.ID != user.ID {
		t.Fatalf("GetUserByWebSession 失败: u=%v err=%v", gotU, err)
	}
	_ = repo.DeleteWebSession(ctx, tokHash)

	// 渠道、Key 与环境变量
	ch, err := repo.CreateUpstreamChannel(ctx, &model.UpstreamChannel{
		UserID: user.ID, Name: "ch-" + suffix, BaseURL: "https://api.example.com/v1",
		EncryptedAPIKey: "enc-key", MaskedAPIKey: "sk-***", DefaultModel: "gpt-4o",
	})
	if err != nil {
		t.Fatalf("CreateUpstreamChannel 失败: %v", err)
	}
	defer func() { _ = repo.DeleteUpstreamChannel(ctx, user.ID, ch.ID) }()

	gk, err := repo.CreateGatewayKey(ctx, &model.GatewayKey{
		UserID: user.ID, ChannelID: ch.ID, Name: "key-" + suffix, KeyPrefix: "ek_test", KeyHash: "kh_" + suffix,
	})
	if err != nil {
		t.Fatalf("CreateGatewayKey 失败: %v", err)
	}
	if _, _, id, err := repo.LookupGatewayKey(ctx, gk.KeyHash); err != nil || id != gk.ID {
		t.Fatalf("LookupGatewayKey 失败: id=%d err=%v", id, err)
	}

	env, err := repo.UpsertUserSandboxEnv(ctx, &model.SandboxEnvVar{
		UserID: user.ID, Key: "MYSQL_TEST_ENV", EncryptedValue: "v1", MaskedValue: "****",
	})
	if err != nil {
		t.Fatalf("UpsertUserSandboxEnv 失败: %v", err)
	}
	if _, err := repo.UpsertUserSandboxEnv(ctx, &model.SandboxEnvVar{
		UserID: user.ID, Key: "MYSQL_TEST_ENV", EncryptedValue: "v2", MaskedValue: "****",
	}); err != nil {
		t.Fatalf("UpsertUserSandboxEnv 覆盖失败: %v", err)
	}
	_ = repo.DeleteUserSandboxEnv(ctx, user.ID, env.ID)

	// 沙箱、轨迹与 Responses
	sbxID := "sbx_" + suffix
	if err := repo.UpsertSandbox(ctx, &model.SandboxInfo{ID: sbxID, UserID: user.ID, State: model.SandboxHot}); err != nil {
		t.Fatalf("UpsertSandbox 失败: %v", err)
	}
	defer func() { _ = repo.DeleteSandboxRecord(ctx, sbxID) }()
	if err := repo.SaveTurnTrajectory(ctx, &model.TurnTrajectory{
		AnchorHash: "ah_" + suffix, UserID: user.ID, ChannelID: ch.ID, SandboxID: sbxID,
	}); err != nil {
		t.Fatalf("SaveTurnTrajectory 失败: %v", err)
	}
	if err := repo.SaveResponseRecord(ctx, &model.ResponseRecord{
		ResponseID: "resp_" + suffix, UserID: user.ID, ChannelID: ch.ID, SandboxID: sbxID, ResponseJSON: []byte(`{"ok":true}`),
	}); err != nil {
		t.Fatalf("SaveResponseRecord 失败: %v", err)
	}
	_ = repo.DeleteSandboxTrajectories(ctx, sbxID)

	// Agent、Session 与事件流
	ag, err := repo.CreateAgentProfile(ctx, &model.AgentProfile{
		ID: "ag_" + suffix, UserID: user.ID, Name: "agent",
	})
	if err != nil {
		t.Fatalf("CreateAgentProfile 失败: %v", err)
	}
	defer func() { _ = repo.DeleteAgentProfile(ctx, user.ID, ag.ID) }()

	sess, err := repo.CreateAgentSession(ctx, &model.AgentSession{
		ID: "sess_" + suffix, UserID: user.ID, ChannelID: ch.ID, AgentID: ag.ID, Status: model.SessionIdle,
	})
	if err != nil {
		t.Fatalf("CreateAgentSession 失败: %v", err)
	}
	defer func() { _ = repo.DeleteAgentSession(ctx, user.ID, sess.ID) }()
	if ev, err := repo.AppendAgentSessionEvent(ctx, sess.ID, "t1", "delta", []byte(`{"text":"hi"}`)); err != nil || ev.Seq != 1 {
		t.Fatalf("AppendAgentSessionEvent 失败: ev=%+v err=%v", ev, err)
	}

	// 定时任务与执行记录裁剪
	auto, err := repo.CreateAutomation(ctx, &model.AgentAutomation{
		ID: "auto_" + suffix, UserID: user.ID, ChannelID: ch.ID, Name: "daily",
		ScheduleType: model.AutomationPeriodic, CronExpression: "0 * * * *", Timezone: "UTC",
		TargetType: model.AutomationTargetNewSession, Prompt: "hello", Status: model.AutomationPaused,
	})
	if err != nil {
		t.Fatalf("CreateAutomation 失败: %v", err)
	}
	defer func() { _ = repo.DeleteAutomation(ctx, user.ID, auto.ID) }()
	if _, err := repo.CreateAutomationInvocation(ctx, &model.AutomationInvocation{
		ID: "inv_" + suffix, AutomationID: auto.ID, UserID: user.ID, TriggerSource: "manual", Status: "completed",
	}); err != nil {
		t.Fatalf("CreateAutomationInvocation 失败: %v", err)
	}

	// MFA（TOTP、Passkey 幂等重命名与恢复码）
	if err := repo.UpsertUserTOTP(ctx, &model.UserTOTP{
		UserID: user.ID, EncryptedSecret: "sec", Verified: true, LastUsedStep: 10,
	}); err != nil {
		t.Fatalf("UpsertUserTOTP 失败: %v", err)
	}
	if ok, err := repo.AdvanceUserTOTPStep(ctx, user.ID, 11); err != nil || !ok {
		t.Fatalf("AdvanceUserTOTPStep 失败: ok=%v err=%v", ok, err)
	}
	pk, err := repo.CreateUserPasskey(ctx, &model.UserPasskey{
		UserID: user.ID, Name: "My Key", CredentialID: "cred_" + suffix, PublicKeyDER: "der", Algorithm: -7,
	})
	if err != nil {
		t.Fatalf("CreateUserPasskey 失败: %v", err)
	}
	// 使用相同名称再次重命名，验证 clientFoundRows=true 下不会误判 ErrNotFound。
	if err := repo.RenameUserPasskey(ctx, user.ID, pk.ID, "My Key"); err != nil {
		t.Fatalf("RenameUserPasskey 幂等重命名失败: %v", err)
	}
	if err := repo.ReplaceUserRecoveryCodes(ctx, user.ID, []string{"rc1_" + suffix}); err != nil {
		t.Fatalf("ReplaceUserRecoveryCodes 失败: %v", err)
	}
	if ok, err := repo.ConsumeUserRecoveryCode(ctx, user.ID, "rc1_"+suffix, time.Now()); err != nil || !ok {
		t.Fatalf("ConsumeUserRecoveryCode 失败: ok=%v err=%v", ok, err)
	}
	if err := repo.ResetUserMFA(ctx, user.ID); err != nil {
		t.Fatalf("ResetUserMFA 失败: %v", err)
	}
}
