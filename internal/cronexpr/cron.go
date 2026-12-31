// Package cronexpr 实现纯标准库 5 段 Cron 表达式解析、时区感知的下次触发时刻跳跃计算与最小触发间隔防刷校验。
package cronexpr

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Schedule 表示已编译的 5 段 Cron 计划及关联时区。
type Schedule struct {
	raw        string
	tzName     string
	loc        *time.Location
	minuteBits uint64 // bits 0..59
	hourBits   uint32 // bits 0..23
	domBits    uint32 // bits 1..31
	monthBits  uint16 // bits 1..12
	dowBits    uint8  // bits 0..6 (0=Sunday)
	domStar    bool
	dowStar    bool
}

var monthAliases = map[string]int{
	"JAN": 1, "FEB": 2, "MAR": 3, "APR": 4, "MAY": 5, "JUN": 6,
	"JUL": 7, "AUG": 8, "SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12,
}

var dowAliases = map[string]int{
	"SUN": 0, "MON": 1, "TUE": 2, "WED": 3, "THU": 4, "FRI": 5, "SAT": 6,
}

// Parse 编译标准 5 段 Cron 表达式（分钟 小时 日 月 星期，或 @hourly/@daily/@weekly/@monthly）并绑定指定 IANA 时区。
func Parse(expr string, timezone string) (*Schedule, error) {
	raw := strings.TrimSpace(expr)
	if raw == "" {
		return nil, errors.New("Cron 表达式不能为空")
	}

	tz := strings.TrimSpace(timezone)
	if tz == "" {
		tz = "UTC"
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("无效的时区 %q: %w", tz, err)
	}

	expanded := expandMacro(raw)
	fields := strings.Fields(expanded)
	if len(fields) != 5 {
		return nil, fmt.Errorf("Cron 表达式需包含 5 个字段（分 时 日 月 周），当前为 %d 个", len(fields))
	}

	minMask, _, err := parseField(fields[0], 0, 59, nil, false)
	if err != nil {
		return nil, fmt.Errorf("分钟字段 %q 无效: %w", fields[0], err)
	}
	hourMask, _, err := parseField(fields[1], 0, 23, nil, false)
	if err != nil {
		return nil, fmt.Errorf("小时字段 %q 无效: %w", fields[1], err)
	}
	domMask, domStar, err := parseField(fields[2], 1, 31, nil, false)
	if err != nil {
		return nil, fmt.Errorf("日期字段 %q 无效: %w", fields[2], err)
	}
	monMask, _, err := parseField(fields[3], 1, 12, monthAliases, false)
	if err != nil {
		return nil, fmt.Errorf("月份字段 %q 无效: %w", fields[3], err)
	}
	dowMask, dowStar, err := parseField(fields[4], 0, 7, dowAliases, true)
	if err != nil {
		return nil, fmt.Errorf("星期字段 %q 无效: %w", fields[4], err)
	}

	return &Schedule{
		raw:        raw,
		tzName:     tz,
		loc:        loc,
		minuteBits: minMask,
		hourBits:   uint32(hourMask),
		domBits:    uint32(domMask),
		monthBits:  uint16(monMask),
		dowBits:    uint8(dowMask),
		domStar:    domStar,
		dowStar:    dowStar,
	}, nil
}

// Timezone 返回规范化后的时区名称。
func (s *Schedule) Timezone() string {
	return s.tzName
}

// Next 计算严格晚于 after 的下一次触发时刻（以 UTC 返回，内部按计划绑定时区对齐分针）。
// 若未来 5 年内不存在有效日期（例如 2 月 31 日），返回 false。
func (s *Schedule) Next(after time.Time) (time.Time, bool) {
	t := after.In(s.loc).Truncate(time.Minute).Add(time.Minute)
	limitYear := t.Year() + 5

	for t.Year() <= limitYear {
		if s.monthBits&(1<<uint(t.Month())) == 0 {
			// 跳至下月 1 日 00:00
			t = time.Date(t.Year(), t.Month()+1, 1, 0, 0, 0, 0, s.loc)
			continue
		}

		if !s.matchDay(t) {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, s.loc)
			continue
		}

		if s.hourBits&(1<<uint(t.Hour())) == 0 {
			t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, s.loc)
			continue
		}

		if s.minuteBits&(1<<uint(t.Minute())) == 0 {
			nextMin := nextSetBit64(s.minuteBits, t.Minute()+1, 59)
			if nextMin < 0 {
				t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()+1, 0, 0, 0, s.loc)
			} else {
				t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), nextMin, 0, 0, s.loc)
			}
			continue
		}

		return t.UTC(), true
	}
	return time.Time{}, false
}

// ValidateMinInterval 采样连续多个触发周期，拒绝低于 minGap 的高频表达式，防止无人值守死循环刷爆配额。
func (s *Schedule) ValidateMinInterval(ref time.Time, minGap time.Duration) error {
	cur, ok := s.Next(ref)
	if !ok {
		return errors.New("Cron 表达式在未来 5 年内没有可匹配的触发日期")
	}
	if minGap <= time.Minute {
		return nil
	}
	for i := 0; i < 12; i++ {
		nxt, ok := s.Next(cur)
		if !ok {
			break
		}
		if nxt.Sub(cur) < minGap {
			return fmt.Errorf("定时触发间隔不能小于 %v", minGap)
		}
		cur = nxt
	}
	return nil
}

func (s *Schedule) matchDay(t time.Time) bool {
	domMatch := s.domBits&(1<<uint(t.Day())) != 0
	dowMatch := s.dowBits&(1<<uint(t.Weekday())) != 0
	// 标准 Vixie Cron 语义：当日与周均显式受限时取并集（OR），任一为 * 时取交集（AND）。
	if !s.domStar && !s.dowStar {
		return domMatch || dowMatch
	}
	return domMatch && dowMatch
}

func nextSetBit64(mask uint64, from, maxBit int) int {
	for b := from; b <= maxBit; b++ {
		if mask&(1<<uint(b)) != 0 {
			return b
		}
	}
	return -1
}

func expandMacro(raw string) string {
	switch strings.ToLower(raw) {
	case "@hourly":
		return "0 * * * *"
	case "@daily", "@midnight":
		return "0 0 * * *"
	case "@weekly":
		return "0 0 * * 0"
	case "@monthly":
		return "0 0 1 * *"
	default:
		return raw
	}
}

func parseField(field string, minVal, maxVal int, aliases map[string]int, wrapSunday bool) (uint64, bool, error) {
	f := strings.TrimSpace(field)
	if f == "" {
		return 0, false, errors.New("字段为空")
	}
	isWildcard := f == "*" || strings.HasPrefix(f, "*/")

	var mask uint64
	parts := strings.Split(f, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return 0, false, errors.New("存在空的逗号分段")
		}

		step := 1
		rangePart := part
		if slash := strings.IndexByte(part, '/'); slash >= 0 {
			rangePart = part[:slash]
			stepStr := part[slash+1:]
			parsedStep, err := strconv.Atoi(stepStr)
			if err != nil || parsedStep <= 0 {
				return 0, false, fmt.Errorf("无效的步长 %q", stepStr)
			}
			step = parsedStep
		}

		var start, end int
		var err error
		if rangePart == "*" {
			start, end = minVal, maxVal
			if wrapSunday && end == 7 {
				end = 6
			}
		} else if dash := strings.IndexByte(rangePart, '-'); dash >= 0 {
			start, err = parseValue(rangePart[:dash], minVal, maxVal, aliases)
			if err != nil {
				return 0, false, err
			}
			end, err = parseValue(rangePart[dash+1:], minVal, maxVal, aliases)
			if err != nil {
				return 0, false, err
			}
			if end < start {
				return 0, false, fmt.Errorf("范围起点 %d 大于终点 %d", start, end)
			}
		} else {
			start, err = parseValue(rangePart, minVal, maxVal, aliases)
			if err != nil {
				return 0, false, err
			}
			if strings.Contains(part, "/") {
				end = maxVal
				if wrapSunday && end == 7 {
					end = 6
				}
			} else {
				end = start
			}
		}

		for v := start; v <= end; v += step {
			bit := v
			if wrapSunday && bit == 7 {
				bit = 0
			}
			mask |= 1 << uint(bit)
		}
	}

	if mask == 0 {
		return 0, false, errors.New("未匹配任何有效刻度")
	}
	return mask, isWildcard && len(parts) == 1, nil
}

func parseValue(tok string, minVal, maxVal int, aliases map[string]int) (int, error) {
	upper := strings.ToUpper(strings.TrimSpace(tok))
	if aliases != nil {
		if v, ok := aliases[upper]; ok {
			return v, nil
		}
	}
	v, err := strconv.Atoi(upper)
	if err != nil {
		return 0, fmt.Errorf("无法解析数值 %q", tok)
	}
	if v < minVal || v > maxVal {
		return 0, fmt.Errorf("数值 %d 超出允许范围 [%d, %d]", v, minVal, maxVal)
	}
	return v, nil
}
