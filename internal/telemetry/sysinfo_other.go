//go:build !linux

package telemetry

func fillOSMemoryAndLoad(_ *HostStats) {
	// 非 Linux 开发环境（如 macOS）不依赖 /proc，前端自动回退展示网关进程内存指标。
}
