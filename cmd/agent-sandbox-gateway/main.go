// Agent Sandbox Gateway 主程序入口：装配存储层、安全出站守卫、gVisor 沙箱引擎、双协议 Harness 网关与嵌入式管理控制台。
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/config"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/crypto"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/harness"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/model"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/netguard"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/notify"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/sandbox"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/store"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/telemetry"
	"github.com/Eric-Terminal/agent-sandbox-gateway/internal/web"
)

func main() {
	configPath := flag.String("config", "config.json", "JSON 配置文件路径（文件不存在时自动使用默认配置与环境变量）")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := config.Load(*configPath)
	if err != nil {
		slog.Error("加载配置失败", "err", err)
		os.Exit(1)
	}

	vault, err := crypto.NewVault(cfg.MasterKey)
	if err != nil {
		slog.Error("初始化凭证加密保险库失败", "err", err)
		os.Exit(1)
	}

	repo, err := store.Open(cfg)
	if err != nil {
		slog.Error("初始化持久化存储失败", "driver", cfg.Database.Driver, "err", err)
		os.Exit(1)
	}
	defer func() {
		if cerr := repo.Close(); cerr != nil {
			slog.Warn("关闭数据库时出现错误", "err", cerr)
		}
	}()

	netRouter, err := netguard.NewSafeRouter(cfg.Network)
	if err != nil {
		slog.Error("初始化安全出站路由器失败", "err", err)
		os.Exit(1)
	}
	if len(cfg.Network.ExtraBlockedCIDRs) > 0 {
		if err := netRouter.SetExtraBlockedCIDRs(cfg.Network.ExtraBlockedCIDRs); err != nil {
			slog.Error("解析自定义封禁网段 (extra_blocked_cidrs) 失败", "err", err)
			os.Exit(1)
		}
	}

	appCtx, cancelApp := context.WithCancel(context.Background())
	defer cancelApp()

	// 先确保 Docker 隔离网桥就绪，使宿主机网桥网关 IP（如 172.28.0.1）在启动七层出站代理前已存在于网卡上。
	dockerClient := sandbox.NewDockerClient(cfg.Sandbox.DockerSocket)
	dockerReady := true
	initNetCtx, cancelInitNet := context.WithTimeout(appCtx, 10*time.Second)
	if _, err := dockerClient.EnsureIsolatedNetwork(initNetCtx, cfg.Sandbox.NetworkName, cfg.Sandbox.NetworkSubnet); err != nil {
		dockerReady = false
		slog.Warn("初始化 Docker 隔离网桥未就绪（若当前为无 Docker 本地调试环境可忽略，调用沙箱工具前请确保 Docker 与运行时可用）",
			"socket", cfg.Sandbox.DockerSocket,
			"network", cfg.Sandbox.NetworkName,
			"err", err,
		)
	}
	cancelInitNet()

	sbxMgr, err := sandbox.NewDockerManager(
		cfg.Sandbox,
		cfg.DataDir,
		repo,
		dockerClient,
		sandbox.WithMaxOutputBytes(cfg.Harness.MaxToolOutputBytes),
		sandbox.WithDefaultTimeoutMS(cfg.Harness.DefaultCmdTimeoutMS, cfg.Harness.MaxCmdTimeoutMS),
	)
	if err != nil {
		slog.Error("初始化沙箱调度管理器失败", "err", err)
		os.Exit(1)
	}
	sbxMgr.StartLifecycleWorker(appCtx)
	defer func() {
		if cerr := sbxMgr.Close(); cerr != nil {
			slog.Warn("关闭沙箱管理器时出现错误", "err", cerr)
		}
	}()

	telemetryCollector := telemetry.NewCollector(telemetry.DefaultBufferSize)

	var egressProxy *netguard.EgressProxy
	if strings.TrimSpace(cfg.Network.EgressListenAddr) != "" {
		egressProxy = netguard.NewEgressProxy(cfg.Network, netRouter, sbxMgr.FindSandboxByIP)
		egressProxy.SetTelemetry(telemetryCollector)
		if err := egressProxy.Start(); err != nil {
			if dockerReady {
				slog.Error("启动沙箱七层出站过滤网关失败", "addr", cfg.Network.EgressListenAddr, "err", err)
				os.Exit(1)
			}
			slog.Warn("Docker 网桥尚未就绪，跳过绑定沙箱出站代理监听", "addr", cfg.Network.EgressListenAddr, "err", err)
			egressProxy = nil
		} else {
			slog.Info("沙箱七层出站过滤网关已启动",
				"addr", egressProxy.Addr(),
				"tunnel_enabled", cfg.Network.TunnelProxyURL != "",
			)
		}
	}

	notifyDispatcher := notify.NewDispatcher(repo, vault, netRouter)

	mux := http.NewServeMux()
	harnessSrv := harness.NewServer(cfg, repo, sbxMgr, vault, netRouter)
	harnessSrv.SetTelemetry(telemetryCollector)
	harnessSrv.SetAutomationNotifier(notifyDispatcher.NotifyAutomationResult)
	harnessSrv.StartAutomationScheduler(appCtx)
	harnessSrv.RegisterRoutes(mux)

	consoleSrv := web.NewConsoleServer(cfg, repo, sbxMgr, vault, netRouter)
	consoleSrv.SetTelemetry(telemetryCollector)
	consoleSrv.SetNotificationValidator(notifyDispatcher.ValidateAndSeal)
	consoleSrv.SetNotificationTester(notifyDispatcher.SendTest)
	consoleSrv.SetAutomationTrigger(func(ctx context.Context, userID int64, automationID string) (*model.AutomationInvocation, error) {
		return harnessSrv.TriggerAutomation(ctx, userID, automationID, "manual")
	})
	consoleSrv.RegisterRoutes(mux)

	httpSrv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		slog.Info("Agent Sandbox Gateway 已启动",
			"listen", cfg.ListenAddr,
			"db_driver", cfg.Database.Driver,
			"runtime", cfg.Sandbox.Runtime,
			"data_dir", cfg.DataDir,
		)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		slog.Info("收到退出信号，开始优雅停机...", "signal", sig.String())
	case srvErr := <-errCh:
		slog.Error("HTTP 服务异常退出", "err", srvErr)
		os.Exit(1)
	}

	cancelApp()
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelShutdown()

	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		slog.Warn("关闭主 HTTP 服务超时", "err", err)
	}
	harnessSrv.Close()
	if egressProxy != nil {
		if err := egressProxy.Shutdown(shutdownCtx); err != nil {
			slog.Warn("关闭沙箱出站代理超时", "err", err)
		}
	}
	slog.Info("服务已安全退出")
}
