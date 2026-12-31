package cronexpr

import (
	"testing"
	"time"
)

func TestParseAndNextWithTimezone(t *testing.T) {
	sched, err := Parse("30 9 * * MON-FRI", "Asia/Shanghai")
	if err != nil {
		t.Fatalf("解析工作日定时表达式失败: %v", err)
	}

	// 2026-01-02 是周五（北京时间 10:00 -> UTC 02:00），下一次应跳到下周一 2026-01-05 09:30 (+08:00) = UTC 01:30
	ref := time.Date(2026, 1, 2, 2, 0, 0, 0, time.UTC)
	next, ok := sched.Next(ref)
	if !ok {
		t.Fatalf("期望计算出下一次触发时间")
	}
	want := time.Date(2026, 1, 5, 1, 30, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("Next() = %s, 期望 %s", next.Format(time.RFC3339), want.Format(time.RFC3339))
	}

	// 验证最小间隔防刷保护：每 2 分钟应被 5 分钟阈值拦截，每 15 分钟应放行
	fast, err := Parse("*/2 * * * *", "UTC")
	if err != nil {
		t.Fatalf("解析 */2 失败: %v", err)
	}
	if err := fast.ValidateMinInterval(ref, 5*time.Minute); err == nil {
		t.Fatalf("期望 */2 被 5 分钟最小间隔规则拒绝")
	}

	normal, err := Parse("*/15 * * * *", "UTC")
	if err != nil {
		t.Fatalf("解析 */15 失败: %v", err)
	}
	if err := normal.ValidateMinInterval(ref, 5*time.Minute); err != nil {
		t.Fatalf("期望 */15 通过 5 分钟间隔校验，实际错误: %v", err)
	}

	// 验证永不可达日期（如 2 月 31 日）被拦截
	impossible, err := Parse("0 0 31 2 *", "UTC")
	if err != nil {
		t.Fatalf("解析 2 月 31 日语法不应失败: %v", err)
	}
	if _, ok := impossible.Next(ref); ok {
		t.Fatalf("2 月 31 日不应存在有效触发时刻")
	}
}
