// Package systemd implements the small subset of the sd_notify protocol that
// autoban needs: readiness, watchdog keepalives and shutdown notifications.
package systemd

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	notifySocketEnv = "NOTIFY_SOCKET"
	watchdogUsecEnv = "WATCHDOG_USEC"
	watchdogPIDEnv  = "WATCHDOG_PID"
)

// Notify sends a state notification to the systemd notify socket.
// It is a no-op when the process is not running under systemd.
func Notify(state string) error {
	return notifySocket(os.Getenv(notifySocketEnv), state)
}

func notifySocket(socket, state string) error {
	if socket == "" {
		return nil
	}
	if !strings.HasSuffix(state, "\n") {
		state += "\n"
	}
	name := socket
	if strings.HasPrefix(name, "@") {
		// systemd also supports abstract namespace sockets, written as "@name".
		name = "\x00" + name[1:]
	}
	addr := &net.UnixAddr{Name: name, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		return fmt.Errorf("systemd notify: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte(state)); err != nil {
		return fmt.Errorf("systemd notify: %w", err)
	}
	return nil
}

// WatchdogInterval returns how often WATCHDOG=1 should be sent.
// It returns zero when the watchdog is disabled or WATCHDOG_PID does not match
// the current process. systemd recommends pinging at half the configured
// WatchdogSec interval.
func WatchdogInterval() time.Duration {
	value := strings.TrimSpace(os.Getenv(watchdogUsecEnv))
	if value == "" {
		return 0
	}
	usec, err := strconv.ParseInt(value, 10, 64)
	if err != nil || usec <= 0 {
		return 0
	}
	if pidValue := strings.TrimSpace(os.Getenv(watchdogPIDEnv)); pidValue != "" {
		pid, err := strconv.Atoi(pidValue)
		if err != nil || pid != os.Getpid() {
			return 0
		}
	}
	interval := time.Duration(usec) * time.Microsecond / 2
	if interval <= 0 {
		return 0
	}
	return interval
}

// RunWatchdog sends WATCHDOG=1 at the given interval until ctx is cancelled.
// It returns immediately when interval is not positive.
func RunWatchdog(ctx context.Context, interval time.Duration, send func(string) error) {
	if interval <= 0 || send == nil {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = send("WATCHDOG=1")
		}
	}
}
