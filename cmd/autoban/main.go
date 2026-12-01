package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/mengzhuo/autoban/internal/config"
	"github.com/mengzhuo/autoban/internal/engine"
	"github.com/mengzhuo/autoban/internal/logging"
	"github.com/mengzhuo/autoban/internal/systemd"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("autoban", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configFlag := fs.String("config", "", "comma-separated configuration directories (default: ./config or /etc/autoban)")
	socket := fs.String("socket", "", "override control socket path")
	pidfile := fs.String("pidfile", "", "override pidfile path")
	dbfile := fs.String("dbfile", "", "override database path (empty disables persistence)")
	metrics := fs.String("metrics", "", "override metrics listen address (empty uses configuration)")
	logtarget := fs.String("logtarget", "", "override log target: STDOUT, STDERR, SYSLOG or a file path")
	loglevel := fs.String("loglevel", "", "override log level: DEBUG, INFO, WARN, ERROR")
	validate := fs.Bool("test", false, "validate configuration and exit")
	version := fs.Bool("version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	if *version {
		_, _ = fmt.Fprintf(stdout, "autoban %s\n", engine.Version)
		return 0
	}
	dirs := resolveConfigDirs(*configFlag)
	for _, dir := range dirs {
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			_, _ = fmt.Fprintf(stderr, "autoban: configuration directory %q is not accessible\n", dir)
			return 1
		}
	}
	global, err := config.LoadGlobal(dirs)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "autoban: %v\n", err)
		return 1
	}
	if *socket != "" {
		global.Socket = *socket
	}
	if *pidfile != "" {
		global.PIDFile = *pidfile
	}
	if *dbfile != "" {
		global.DBFile = *dbfile
	}
	if *metrics != "" {
		global.MetricsAddr = *metrics
	}
	if *logtarget != "" {
		global.LogTarget = *logtarget
	}
	if *loglevel != "" {
		global.LogLevel = *loglevel
	}

	logger, cleanup, err := logging.Setup(global.LogLevel, global.LogTarget)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "autoban: logging setup failed: %v\n", err)
		return 1
	}
	defer cleanup()

	e := engine.New(dirs, global, logger)
	if err := e.Build(); err != nil {
		logger.Error("configuration error", "error", err)
		return 1
	}
	if *validate {
		_, _ = fmt.Fprintln(stdout, "configuration OK")
		return 0
	}
	if err := e.Start(); err != nil {
		logger.Error("startup failed", "error", err)
		return 1
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigCh)

	// Tell systemd that the control socket, jails and metrics listener are up.
	if err := systemd.Notify("READY=1"); err != nil {
		logger.Warn("systemd readiness notification failed", "error", err)
	}
	watchdogCtx, stopWatchdog := context.WithCancel(context.Background())
	defer stopWatchdog()
	if interval := systemd.WatchdogInterval(); interval > 0 {
		send := func(state string) error {
			if !e.Healthy() {
				logger.Warn("systemd watchdog skipped: engine is unhealthy")
				return errors.New("engine is unhealthy")
			}
			return systemd.Notify(state)
		}
		go systemd.RunWatchdog(watchdogCtx, interval, send)
		logger.Info("systemd watchdog enabled", "interval", interval)
	}

	done := make(chan struct{})
	go func() {
		e.Wait()
		close(done)
	}()

	for {
		select {
		case sig := <-sigCh:
			switch sig {
			case syscall.SIGHUP:
				logger.Info("reload requested")
				if err := e.Reload(); err != nil {
					logger.Error("reload failed", "error", err)
				}
			default:
				logger.Info("signal received, shutting down", "signal", sig.String())
				stopWatchdog()
				if err := systemd.Notify("STOPPING=1"); err != nil {
					logger.Warn("systemd stopping notification failed", "error", err)
				}
				e.Stop()
				<-done
				return 0
			}
		case <-done:
			stopWatchdog()
			return 0
		}
	}
}

func resolveConfigDirs(flagValue string) []string {
	if strings.TrimSpace(flagValue) != "" {
		var out []string
		for _, p := range strings.Split(flagValue, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	return config.DefaultConfigDirs()
}
