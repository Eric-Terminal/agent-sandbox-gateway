package netguard

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ErrBlockedTarget 表示目标主机、IP 或端口命中网络安全策略而被拒绝。
var ErrBlockedTarget = errors.New("目标地址被安全策略拦截")

var (
	// defaultBlockedCIDRs 严格遵循 IANA 标准保留/私网/特殊用途网段规范，
	// 不硬编码任何个人私有拓扑或公网段（如 44.0.0.0/8），以保证开源可移植性。
	defaultBlockedCIDRs = mustParseCIDRs([]string{
		// IPv4 标准保留与私网网段
		"0.0.0.0/8",          // RFC 1122 本机未指定网络
		"10.0.0.0/8",         // RFC 1918 私网
		"100.64.0.0/10",      // RFC 6598 CGNAT / 云元数据与虚拟内网
		"127.0.0.0/8",        // RFC 1122 回环地址
		"169.254.0.0/16",     // RFC 3927 链路本地 / 云实例元数据服务
		"172.16.0.0/12",      // RFC 1918 私网
		"192.0.0.0/24",       // RFC 6890 IETF 协议分配保留段
		"192.0.2.0/24",       // RFC 5737 TEST-NET-1
		"192.168.0.0/16",     // RFC 1918 私网
		"198.18.0.0/15",      // RFC 2544 基准测试段（常被透明代理用作 Fake-IP 段）
		"198.51.100.0/24",    // RFC 5737 TEST-NET-2
		"203.0.113.0/24",     // RFC 5737 TEST-NET-3
		"224.0.0.0/4",        // RFC 5771 组播地址
		"240.0.0.0/4",        // RFC 1112 保留地址
		"255.255.255.255/32", // 受限广播地址

		// IPv6 标准保留与私网网段
		"::/128",        // 未指定地址
		"::1/128",       // 回环地址
		"100::/64",      // RFC 6666 丢弃前缀
		"2001:db8::/32", // RFC 3849 文档保留前缀
		"64:ff9b::/96",  // RFC 6052 NAT64 转换前缀（防通过 NAT64 绕过 IPv4 私网拦截）
		"64:ff9b:1::/48",
		"fc00::/7",  // RFC 4193 唯一本地地址 (ULA)
		"fe80::/10", // RFC 4291 链路本地地址
		"ff00::/8",  // RFC 4291 组播地址
	})

	// strictPrivateCIDRs 表示明确属于私网/内网基础设施的网段（排除 0.0.0.0/8 与 127.0.0.0/8，
	// 用于在启用远端出站代理隧道时做本地 DNS 辅助复查，既拦截私有 DNS 指向的内网地址，
	// 又不因受限网络中 DNS 污染返回 0.0.0.0 / 127.0.0.1 而误杀正常海外域名）。
	strictPrivateCIDRs = mustParseCIDRs([]string{
		"10.0.0.0/8",
		"100.64.0.0/10",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"198.18.0.0/15",
		"64:ff9b::/96",
		"64:ff9b:1::/48",
		"fc00::/7",
		"fe80::/10",
	})

	// blockedExactHosts 拦截常见本机及云元数据保留主机名。
	blockedExactHosts = map[string]struct{}{
		"localhost":               {},
		"localhost.localdomain":   {},
		"ip6-localhost":           {},
		"ip6-loopback":            {},
		"metadata":                {},
		"metadata.google.internal": {},
		"instance-data":           {},
	}

	// blockedHostSuffixes 拦截内网专用域名后缀及泛解析 DNS 重绑定服务域名。
	blockedHostSuffixes = []string{
		// 内网与局域网专用后缀
		"localhost",
		"local",
		"lan",
		"internal",
		"home",
		"home.arpa",
		"corp",
		"intranet",
		"localdomain",
		"ts.net",
		// 常见 DNS 重绑定 / 泛解析回环服务
		"nip.io",
		"sslip.io",
		"xip.io",
		"localtest.me",
		"lvh.me",
		"vcap.me",
		"traefik.me",
	}

	// blockedInfraPorts 禁止上游 Base URL 指向常见非 HTTP 管理或数据库端口。
	blockedInfraPorts = map[int]struct{}{
		21:    {}, // FTP
		22:    {}, // SSH
		23:    {}, // Telnet
		25:    {}, // SMTP
		53:    {}, // DNS
		110:   {}, // POP3
		111:   {}, // RPCBind
		135:   {}, // MSRPC
		137:   {}, // NetBIOS
		138:   {}, // NetBIOS
		139:   {}, // NetBIOS
		143:   {}, // IMAP
		445:   {}, // SMB
		512:   {}, // rexec
		513:   {}, // rlogin
		514:   {}, // rsh/syslog
		1433:  {}, // MSSQL
		1521:  {}, // Oracle
		2049:  {}, // NFS
		2375:  {}, // Docker API
		2376:  {}, // Docker TLS API
		3306:  {}, // MySQL
		3389:  {}, // RDP
		5432:  {}, // PostgreSQL
		5900:  {}, // VNC
		6379:  {}, // Redis
		9200:  {}, // Elasticsearch
		11211: {}, // Memcached
		27017: {}, // MongoDB
	}
)

func mustParseCIDRs(cidrs []string) []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, ipNet, err := net.ParseCIDR(c)
		if err != nil {
			panic(fmt.Sprintf("内置 CIDR %q 解析失败: %v", c, err))
		}
		nets = append(nets, ipNet)
	}
	return nets
}

// ParseCIDRs 将字符串形式的 CIDR 列表解析为 *net.IPNet 切片。
func ParseCIDRs(cidrs []string) ([]*net.IPNet, error) {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("无效的 CIDR 网段 %q: %w", raw, err)
		}
		nets = append(nets, ipNet)
	}
	return nets, nil
}

// IsBlockedIP 判断给定 IP 是否命中标准 IANA 保留、私网、回环、链路本地、CGNAT、Fake-IP 或特殊用途网段。
// 支持自动解包 IPv4-mapped IPv6 (::ffff:0:0/96) 与旧式 IPv4-compatible IPv6 (::/96)。
func IsBlockedIP(ip net.IP) bool {
	return isBlockedIPWithExtra(ip, nil)
}

func isBlockedIPWithExtra(ip net.IP, extra []*net.IPNet) bool {
	if ip == nil {
		return true
	}

	// net.IP.To4() 会自动将 IPv4-mapped IPv6 (::ffff:a.b.c.d) 转为 4 字节 IPv4。
	if v4 := ip.To4(); v4 != nil {
		return matchesAnyCIDR(v4, defaultBlockedCIDRs) || matchesAnyCIDR(v4, extra)
	}

	v6 := ip.To16()
	if v6 == nil {
		return true
	}

	// 检测旧式 IPv4-compatible IPv6 (前 12 字节全 0，例如 ::127.0.0.1 或 ::192.168.1.1)。
	if isAllZero(v6[:12]) && !v6.Equal(net.IPv6zero) && !v6.Equal(net.IPv6loopback) {
		embeddedV4 := net.IPv4(v6[12], v6[13], v6[14], v6[15])
		if matchesAnyCIDR(embeddedV4, defaultBlockedCIDRs) || matchesAnyCIDR(embeddedV4, extra) {
			return true
		}
	}

	return matchesAnyCIDR(v6, defaultBlockedCIDRs) || matchesAnyCIDR(v6, extra)
}

func isStrictPrivateIP(ip net.IP, extra []*net.IPNet) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		return matchesAnyCIDR(v4, strictPrivateCIDRs) || matchesAnyCIDR(v4, extra)
	}
	v6 := ip.To16()
	if v6 == nil {
		return true
	}
	return matchesAnyCIDR(v6, strictPrivateCIDRs) || matchesAnyCIDR(v6, extra)
}

func matchesAnyCIDR(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// NormalizeHost 清洗主机名：去除空白、IPv6 方括号、尾部根域名点并统一为小写。
func NormalizeHost(host string) string {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

// ParseObfuscatedIP 检测并解析非规范点分十进制的变形 IPv4 表示法，
// 包含十进制整数 (2130706433)、十六进制 (0x7f000001 / 0x7f.0.0.1)、
// 八进制 (0177.0.0.1) 以及 POSIX inet_aton 1/2/3 段省略写法 (127.1 / 192.168.1)。
func ParseObfuscatedIP(host string) (net.IP, bool) {
	h := NormalizeHost(host)
	if h == "" {
		return nil, false
	}
	// 标准 IP 字面量由 net.ParseIP 单独处理，此处专抓非标准变形写法。
	if net.ParseIP(h) != nil {
		return nil, false
	}
	// 包含冒号属于 IPv6 或非法主机，不按 IPv4 变形解析。
	if strings.Contains(h, ":") {
		return nil, false
	}

	parts := strings.Split(h, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return nil, false
	}

	nums := make([]uint64, len(parts))
	for i, part := range parts {
		if part == "" {
			return nil, false
		}
		// 仅允许纯十进制、0x 十六进制或前导 0 八进制数字段。
		if strings.HasPrefix(part, "+") || strings.HasPrefix(part, "-") {
			return nil, false
		}
		v, err := parseInetAtonPart(part)
		if err != nil {
			return nil, false
		}
		nums[i] = v
	}

	var ipUint uint32
	switch len(nums) {
	case 1:
		if nums[0] > 0xffffffff {
			return nil, false
		}
		ipUint = uint32(nums[0])
	case 2:
		if nums[0] > 0xff || nums[1] > 0xffffff {
			return nil, false
		}
		ipUint = uint32(nums[0]<<24 | nums[1])
	case 3:
		if nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xffff {
			return nil, false
		}
		ipUint = uint32(nums[0]<<24 | nums[1]<<16 | nums[2])
	case 4:
		if nums[0] > 0xff || nums[1] > 0xff || nums[2] > 0xff || nums[3] > 0xff {
			return nil, false
		}
		ipUint = uint32(nums[0]<<24 | nums[1]<<16 | nums[2]<<8 | nums[3])
	}

	return net.IPv4(byte(ipUint>>24), byte(ipUint>>16), byte(ipUint>>8), byte(ipUint)), true
}

func parseInetAtonPart(s string) (uint64, error) {
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		if len(s) == 2 {
			return 0, errors.New("空十六进制分段")
		}
		return strconv.ParseUint(s[2:], 16, 64)
	}
	if len(s) > 1 && s[0] == '0' {
		return strconv.ParseUint(s[1:], 8, 64)
	}
	return strconv.ParseUint(s, 10, 64)
}

// IsBlockedHostname 判断主机名是否命中内网专用后缀或泛解析 DNS 重绑定服务域名。
func IsBlockedHostname(host string) bool {
	h := NormalizeHost(host)
	if h == "" {
		return true
	}
	if _, blocked := blockedExactHosts[h]; blocked {
		return true
	}
	for _, suffix := range blockedHostSuffixes {
		if h == suffix || strings.HasSuffix(h, "."+suffix) {
			return true
		}
	}
	return false
}

// ValidateTargetHost 对目标主机执行静态安全检查，在拨号或转发至出站代理前拦截：
// 1. 畸形或包含控制字符的主机名；
// 2. 私网/保留字面量 IP（含 IPv6 Zone ID 剥离校验与额外自定义封禁 CIDR）；
// 3. 十进制/八进制/十六进制/缺段变形 IP（防绕过解析器差异）；
// 4. 内网专用后缀（.lan/.local/.internal/localhost/.ts.net 等）及泛解析重绑定域名（.nip.io/.sslip.io/.xip.io 等）。
func ValidateTargetHost(host string, extraBlocked []*net.IPNet) error {
	h := NormalizeHost(host)
	if h == "" {
		return fmt.Errorf("%w: 目标主机不能为空", ErrBlockedTarget)
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' || c == '@' || c == '?' || c == '#' {
			return fmt.Errorf("%w: 目标主机包含非法字符", ErrBlockedTarget)
		}
	}

	// 处理可能携带链路本地 Zone ID 的 IPv6 字面量（如 fe80::1%eth0）。
	ipCandidate := h
	if idx := strings.IndexByte(ipCandidate, '%'); idx >= 0 {
		ipCandidate = ipCandidate[:idx]
	}
	if ip := net.ParseIP(ipCandidate); ip != nil {
		if isBlockedIPWithExtra(ip, extraBlocked) {
			return fmt.Errorf("%w: 禁止访问保留或私网 IP 地址 %s", ErrBlockedTarget, ip.String())
		}
		return nil
	}

	// 拦截一切非标准点分十进制的变形 IPv4，防止不同 OS/代理对八进制/整数 IP 解析行为差异导致 SSRF。
	if obfIP, ok := ParseObfuscatedIP(h); ok {
		return fmt.Errorf("%w: 禁止使用非标准变形 IP 表示法 (%s -> %s)", ErrBlockedTarget, h, obfIP.String())
	}

	if IsBlockedHostname(h) {
		return fmt.Errorf("%w: 禁止访问内网或重绑定风险域名 %s", ErrBlockedTarget, h)
	}

	return nil
}
