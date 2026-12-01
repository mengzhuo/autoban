package systemd

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"
)

func receive(t *testing.T, ln *net.UnixConn) string {
	t.Helper()
	if err := ln.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	n, _, err := ln.ReadFromUnix(buf)
	if err != nil {
		t.Fatal(err)
	}
	return string(buf[:n])
}

func TestNotifyNoSocket(t *testing.T) {
	t.Setenv(notifySocketEnv, "")
	if err := Notify("READY=1"); err != nil {
		t.Fatalf("Notify without socket = %v", err)
	}
}

func TestNotifyUnixgramSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify.sock")
	ln, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	t.Setenv(notifySocketEnv, path)

	if err := Notify("READY=1"); err != nil {
		t.Fatalf("Notify = %v", err)
	}
	if got := receive(t, ln); got != "READY=1\n" {
		t.Fatalf("notification = %q", got)
	}

	if err := Notify("STOPPING=1\n"); err != nil {
		t.Fatalf("Notify with newline = %v", err)
	}
	if got := receive(t, ln); got != "STOPPING=1\n" {
		t.Fatalf("notification = %q", got)
	}
}

func TestNotifyAbstractSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("abstract unix sockets are Linux-specific")
	}
	name := fmt.Sprintf("@autoban-test-%d", os.Getpid())
	ln, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: "\x00" + name[1:], Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	t.Setenv(notifySocketEnv, name)

	if err := Notify("WATCHDOG=1"); err != nil {
		t.Fatalf("Notify = %v", err)
	}
	if got := receive(t, ln); got != "WATCHDOG=1\n" {
		t.Fatalf("notification = %q", got)
	}
}

func TestNotifyMissingSocket(t *testing.T) {
	t.Setenv(notifySocketEnv, filepath.Join(t.TempDir(), "missing.sock"))
	if err := Notify("READY=1"); err == nil {
		t.Fatal("expected an error for a missing notify socket")
	}
}

func TestWatchdogInterval(t *testing.T) {
	self := strconv.Itoa(os.Getpid())
	other := strconv.Itoa(os.Getpid() + 1)
	cases := []struct {
		name string
		usec string
		pid  string
		want time.Duration
	}{
		{"disabled", "", "", 0},
		{"enabled", "1000000", "", 500 * time.Millisecond},
		{"matching pid", "2000000", self, time.Second},
		{"other pid", "1000000", other, 0},
		{"invalid usec", "nope", "", 0},
		{"zero usec", "0", "", 0},
		{"negative usec", "-1", "", 0},
		{"invalid pid", "1000000", "nope", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(watchdogUsecEnv, tc.usec)
			t.Setenv(watchdogPIDEnv, tc.pid)
			if got := WatchdogInterval(); got != tc.want {
				t.Fatalf("WatchdogInterval() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRunWatchdog(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pings := make(chan string, 4)
	done := make(chan struct{})
	go func() {
		RunWatchdog(ctx, 10*time.Millisecond, func(state string) error {
			pings <- state
			return nil
		})
		close(done)
	}()

	select {
	case got := <-pings:
		if got != "WATCHDOG=1" {
			t.Fatalf("ping = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not send a ping")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not stop after cancellation")
	}
}

func TestRunWatchdogDisabled(t *testing.T) {
	called := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		RunWatchdog(context.Background(), 0, func(string) error {
			called <- struct{}{}
			return nil
		})
		RunWatchdog(context.Background(), time.Second, nil)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("disabled watchdog did not return")
	}
	select {
	case <-called:
		t.Fatal("disabled watchdog sent a ping")
	default:
	}
}
