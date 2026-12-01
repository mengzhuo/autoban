package engine_test

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mengzhuo/autoban/internal/api"
	"github.com/mengzhuo/autoban/internal/config"
	"github.com/mengzhuo/autoban/internal/engine"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeConfig(t *testing.T, dir string, bantime string) (authLog, actionLog string) {
	t.Helper()
	authLog = filepath.Join(dir, "auth.log")
	actionLog = filepath.Join(dir, "actions.log")
	if err := os.WriteFile(authLog, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "autoban.conf"), `[Definition]
socket = `+filepath.Join(dir, "autoban.sock")+`
pidfile = `+filepath.Join(dir, "autoban.pid")+`
dbfile = `+filepath.Join(dir, "autoban.db")+`
dbpurgeage = 1d
pollinterval = 100ms
loglevel = DEBUG
`)
	writeFile(t, filepath.Join(dir, "jail.local"), `[DEFAULT]
ignoreip = 127.0.0.1/8 ::1
maxretry = 2
findtime = 10s
bantime = `+bantime+`
backend = auto
usedns = no
pollinterval = 100ms

[demo]
enabled = true
filter = demo
logpath = `+authLog+`
action = dummy[name=demo, logpath=`+actionLog+`]
`)
	writeFile(t, filepath.Join(dir, "filter.d", "demo.conf"), `[Definition]
failregex = ^BAD <HOST>$
ignoreregex =
`)
	writeFile(t, filepath.Join(dir, "action.d", "dummy.conf"), `[Definition]
actionstart = printf '%s\n' "start <name>" >> "<logpath>"
actionstop = printf '%s\n' "stop <name>" >> "<logpath>"
actioncheck =
actionban = printf '%s\n' "ban <ip> <family> <bancount>" >> "<logpath>"
actionunban = printf '%s\n' "unban <ip>" >> "<logpath>"

[Init]
name = default
logpath = /dev/null
`)
	return authLog, actionLog
}

func appendLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range lines {
		if _, err := f.WriteString(line + "\n"); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func fileContains(t *testing.T, path, substr string) bool {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return strings.Contains(string(data), substr)
}

func startEngine(t *testing.T, dir string) (*engine.Engine, *api.Client, *config.Global) {
	t.Helper()
	g, err := config.LoadGlobal([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := engine.New([]string{dir}, g, logger)
	if err := e.Build(); err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	return e, api.NewClient(g.Socket), g
}

func TestEngineBanAndExpire(t *testing.T) {
	dir := t.TempDir()
	authLog, actionLog := writeConfig(t, dir, "2s")
	e, client, g := startEngine(t, dir)
	defer e.Stop()

	appendLines(t, authLog, "BAD 203.0.113.9", "BAD 203.0.113.9")
	var st api.JailStatus
	waitFor(t, 5*time.Second, "ban", func() bool {
		st = api.JailStatus{}
		if err := client.Do(api.Request{Cmd: "status", Jail: "demo"}, &st); err != nil {
			return false
		}
		return st.CurrentlyBanned == 1
	})
	if len(st.BannedIPs) != 1 || st.BannedIPs[0] != "203.0.113.9" {
		t.Fatalf("banned = %#v", st.BannedIPs)
	}
	if st.TotalFailed != 2 {
		t.Fatalf("total failed = %d", st.TotalFailed)
	}
	waitFor(t, 2*time.Second, "ban action", func() bool {
		return fileContains(t, actionLog, "ban 203.0.113.9 inet 1")
	})

	waitFor(t, 6*time.Second, "expiry", func() bool {
		st = api.JailStatus{}
		if err := client.Do(api.Request{Cmd: "status", Jail: "demo"}, &st); err != nil {
			return false
		}
		return st.CurrentlyBanned == 0
	})
	waitFor(t, 2*time.Second, "unban action", func() bool {
		return fileContains(t, actionLog, "unban 203.0.113.9")
	})

	e.Stop()
	if _, err := os.Stat(g.Socket); !os.IsNotExist(err) {
		t.Fatalf("socket still exists: %v", err)
	}
}

func TestEngineMaxLinesLimitsBanMatches(t *testing.T) {
	dir := t.TempDir()
	authLog, _ := writeConfig(t, dir, "1h")
	appendLines(t, filepath.Join(dir, "jail.local"), "maxretry = 3", "maxlines = 2")
	e, client, _ := startEngine(t, dir)
	defer e.Stop()

	appendLines(t, authLog,
		"BAD 198.51.100.1",
		"BAD 198.51.100.1",
		"BAD 198.51.100.1",
	)
	var st api.JailStatus
	waitFor(t, 5*time.Second, "ban with maxlines", func() bool {
		st = api.JailStatus{}
		return client.Do(api.Request{Cmd: "status", Jail: "demo"}, &st) == nil && st.CurrentlyBanned == 1
	})
	if len(st.Banned) != 1 {
		t.Fatalf("banned = %#v", st.Banned)
	}
	if got := len(st.Banned[0].Matches); got != 2 {
		t.Fatalf("matches = %#v, want 2 lines", st.Banned[0].Matches)
	}
	if st.Banned[0].Failures != 3 {
		t.Fatalf("failures = %d, want 3", st.Banned[0].Failures)
	}

	if err := client.Do(api.Request{Cmd: "jail.set", Jail: "demo", Args: []string{"maxlines", "1"}}, nil); err != nil {
		t.Fatal(err)
	}
	var value api.Value
	if err := client.Do(api.Request{Cmd: "jail.get", Jail: "demo", Args: []string{"maxlines"}}, &value); err != nil {
		t.Fatal(err)
	}
	if value.Value != "1" {
		t.Fatalf("maxlines = %q, want 1", value.Value)
	}
}

func TestEngineReloadPreservesLogPosition(t *testing.T) {
	dir := t.TempDir()
	authLog, actionLog := writeConfig(t, dir, "1h")
	// Slow actionstop creates a deterministic window between the old jail
	// stopping and the new one starting.
	writeFile(t, filepath.Join(dir, "action.d", "dummy.conf"), `[Definition]
actionstart = true
actionstop = printf '%s\n' "stop" >> "<logpath>"; sleep 1
actioncheck =
actionban = true
actionunban = true

[Init]
name = default
logpath = /dev/null
`)
	e, client, _ := startEngine(t, dir)
	defer e.Stop()

	appendLines(t, authLog, "BAD 203.0.113.50")
	waitFor(t, 5*time.Second, "initial failure", func() bool {
		var st api.JailStatus
		return client.Do(api.Request{Cmd: "status", Jail: "demo"}, &st) == nil && st.TotalFailed == 1
	})

	done := make(chan error, 1)
	go func() { done <- client.Do(api.Request{Cmd: "reload"}, nil) }()
	waitFor(t, 5*time.Second, "old jail stop", func() bool {
		return fileContains(t, actionLog, "stop")
	})
	// This line is written after the old backend stopped but before the new
	// backend starts. It must not be skipped.
	appendLines(t, authLog, "BAD 203.0.113.50")

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("reload did not finish")
	}

	waitFor(t, 5*time.Second, "failure written during reload", func() bool {
		var st api.JailStatus
		return client.Do(api.Request{Cmd: "status", Jail: "demo"}, &st) == nil && st.TotalFailed >= 2
	})
}

func TestEngineBanTimeMultiplierOption(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	e, client, _ := startEngine(t, dir)
	defer e.Stop()

	if err := client.Do(api.Request{Cmd: "jail.set", Jail: "demo", Args: []string{"bantime.multiplier", "10s"}}, nil); err != nil {
		t.Fatal(err)
	}
	var value api.Value
	if err := client.Do(api.Request{Cmd: "jail.get", Jail: "demo", Args: []string{"bantime.multiplier"}}, &value); err != nil {
		t.Fatal(err)
	}
	if value.Value != "10" {
		t.Fatalf("bantime.multiplier = %q, want 10", value.Value)
	}
	var st api.JailStatus
	if err := client.Do(api.Request{Cmd: "status", Jail: "demo"}, &st); err != nil {
		t.Fatal(err)
	}
	if st.BanTimeMultiplier != 10 {
		t.Fatalf("status multiplier = %d, want 10", st.BanTimeMultiplier)
	}
}

func TestEngineMetricsEndpoint(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	appendLines(t, filepath.Join(dir, "autoban.conf"), "metrics = 127.0.0.1:0")
	e, _, _ := startEngine(t, dir)
	defer e.Stop()

	addr := e.MetricsAddr()
	if addr == "" {
		t.Fatal("metrics server was not started")
	}
	resp, err := http.Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	for _, want := range []string{
		"autoban_up 1",
		`autoban_jail_started{jail="demo"} 1`,
		`autoban_jail_files{jail="demo"} 1`,
	} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("missing %q in metrics:\n%s", want, body)
		}
	}
}

func TestEngineBuildError(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "autoban.conf"), "[Definition]\nsocket = "+filepath.Join(dir, "x.sock")+"\npidfile = "+filepath.Join(dir, "x.pid")+"\ndbfile = "+filepath.Join(dir, "x.db")+"\n")
	writeFile(t, filepath.Join(dir, "jail.local"), "[bad]\nenabled = true\nfilter = missing\nlogpath = /tmp/x\naction = missing\n")
	g, err := config.LoadGlobal([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	e := engine.New([]string{dir}, g, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := e.Build(); err == nil {
		t.Fatal("expected build error")
	}
}

func TestEngineBuildJailErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		jail    string
		wantErr string
	}{
		{"backend", "[demo]\nenabled = true\nfilter = demo\nlogpath = /tmp/auth.log\naction = dummy\nbackend = docker\n", "not supported"},
		{"filter", "[demo]\nenabled = true\nfilter = missing\nlogpath = /tmp/auth.log\naction = dummy\n", "filter"},
		{"action", "[demo]\nenabled = true\nfilter = demo\nlogpath = /tmp/auth.log\naction = missing\n", "action"},
		{"regex", "[demo]\nenabled = true\nfilter = bad\nlogpath = /tmp/auth.log\naction = dummy\n", "failregex"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeConfig(t, dir, "1h")
			writeFile(t, filepath.Join(dir, "jail.local"), tc.jail)
			writeFile(t, filepath.Join(dir, "filter.d", "bad.conf"), "[Definition]\nfailregex = [\n")
			g, err := config.LoadGlobal([]string{dir})
			if err != nil {
				t.Fatal(err)
			}
			e := engine.New([]string{dir}, g, slog.New(slog.NewTextHandler(io.Discard, nil)))
			err = e.Build()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}
		})
	}

	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	writeFile(t, filepath.Join(dir, "jail.local"), "[demo]\nenabled = false\nfilter = missing\nlogpath = /tmp/x\naction = missing\n")
	g, err := config.LoadGlobal([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	e := engine.New([]string{dir}, g, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := e.Build(); err != nil {
		t.Fatalf("disabled invalid jail should be skipped: %v", err)
	}
}

func TestEngineReloadRejectsBadConfig(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	e, client, _ := startEngine(t, dir)
	defer e.Stop()

	writeFile(t, filepath.Join(dir, "jail.local"), "this is not ini\n")
	if err := client.Do(api.Request{Cmd: "reload"}, nil); err == nil {
		t.Fatal("expected reload error")
	}
	var st api.JailStatus
	if err := client.Do(api.Request{Cmd: "status", Jail: "demo"}, &st); err != nil {
		t.Fatal(err)
	}
	if !st.Started {
		t.Fatal("old jail stopped after failed reload")
	}
}

func TestEngineRuntimeOptionsAndErrors(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	e, client, _ := startEngine(t, dir)
	defer e.Stop()

	for _, tc := range []struct {
		key, value, want string
	}{
		{"maxretry", "7", "7"},
		{"findtime", "2m", "120"},
		{"bantime", "3m", "180"},
		{"usedns", "no", "no"},
		{"maxlines", "4", "4"},
		{"ignorecommand", "exit 1", "exit 1"},
		{"bantime.increment", "true", "true"},
		{"bantime.factor", "3", "3"},
		{"bantime.maxtime", "2h", "7200"},
		{"bantime.rndtime", "5s", "5"},
		{"bantime.multiplier", "20s", "20"},
	} {
		if err := client.Do(api.Request{Cmd: "jail.set", Jail: "demo", Args: []string{tc.key, tc.value}}, nil); err != nil {
			t.Fatalf("set %s: %v", tc.key, err)
		}
		var v api.Value
		if err := client.Do(api.Request{Cmd: "jail.get", Jail: "demo", Args: []string{tc.key}}, &v); err != nil {
			t.Fatalf("get %s: %v", tc.key, err)
		}
		if v.Value != tc.want {
			t.Fatalf("%s = %q, want %q", tc.key, v.Value, tc.want)
		}
	}
	if err := client.Do(api.Request{Cmd: "jail.set", Jail: "demo", Args: []string{"maxretry", "0"}}, nil); err == nil {
		t.Fatal("expected invalid maxretry error")
	}
	if err := client.Do(api.Request{Cmd: "jail.set", Jail: "demo", Args: []string{"unknown", "x"}}, nil); err == nil {
		t.Fatal("expected unknown option error")
	}
	if err := client.Do(api.Request{Cmd: "jail.get", Jail: "demo", Args: []string{"unknown"}}, nil); err == nil {
		t.Fatal("expected unknown get error")
	}
	if err := client.Do(api.Request{Cmd: "nope"}, nil); err == nil {
		t.Fatal("expected unknown command error")
	}
	if err := client.Do(api.Request{Cmd: "status", Jail: "missing"}, nil); err == nil {
		t.Fatal("expected missing jail error")
	}
	var status api.ServerStatus
	if err := client.Do(api.Request{Cmd: "status"}, &status); err != nil {
		t.Fatal(err)
	}
	if status.JailCount == 0 {
		t.Fatal("server status has no jails")
	}
}

func TestEngineMetricsDisabledAndStopIdempotent(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	e, _, _ := startEngine(t, dir)
	if addr := e.MetricsAddr(); addr != "" {
		t.Fatalf("metrics unexpectedly enabled: %s", addr)
	}
	e.Stop()
	e.Stop()
}

func TestEngineHealthy(t *testing.T) {
	unbuilt := engine.New(nil, &config.Global{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if unbuilt.Healthy() {
		t.Fatal("unbuilt engine reported healthy")
	}

	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	e, client, _ := startEngine(t, dir)
	defer e.Stop()
	if !e.Healthy() {
		t.Fatal("engine reported unhealthy after Start")
	}
	var out api.Message
	if err := client.Do(api.Request{Cmd: "jail.stop", Jail: "demo"}, &out); err != nil {
		t.Fatal(err)
	}
	if e.Healthy() {
		t.Fatal("engine reported healthy after its only jail stopped")
	}
}

func TestEngineStartRequiresBuild(t *testing.T) {
	e := engine.New(nil, &config.Global{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := e.Start(); err == nil {
		t.Fatal("expected start error before Build")
	}
}

func TestEngineStartActionFailureAndPIDLock(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	writeFile(t, filepath.Join(dir, "action.d", "dummy.conf"), `[Definition]
actioncheck = exit 1
actionban = true
actionunban = true

[Init]
name = default
logpath = /dev/null
`)
	g, err := config.LoadGlobal([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := engine.New([]string{dir}, g, logger)
	if err := e.Build(); err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err == nil {
		t.Fatal("expected action check failure")
	}
	e.Stop()

	writeConfig(t, dir, "1h")
	g2, err := config.LoadGlobal([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	e1 := engine.New([]string{dir}, g2, logger)
	if err := e1.Build(); err != nil {
		t.Fatal(err)
	}
	if err := e1.Start(); err != nil {
		t.Fatal(err)
	}
	e2 := engine.New([]string{dir}, g2, logger)
	if err := e2.Build(); err != nil {
		t.Fatal(err)
	}
	if err := e2.Start(); err == nil {
		t.Fatal("expected second instance PID/socket error")
	}
	e1.Stop()
}

func TestEngineControlCommands(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	e, client, g := startEngine(t, dir)
	defer e.Stop()

	var st api.JailStatus
	if err := client.Do(api.Request{Cmd: "status", Jail: "demo"}, &st); err != nil {
		t.Fatal(err)
	}
	var version api.Value
	if err := client.Do(api.Request{Cmd: "version"}, &version); err != nil || version.Value == "" {
		t.Fatalf("version = %#v, %v", version, err)
	}
	if err := client.Do(api.Request{Cmd: "jail.status", Jail: ""}, nil); err == nil {
		t.Fatal("expected jail.status error")
	}
	if err := client.Do(api.Request{Cmd: "jail.start", Jail: "demo"}, nil); err == nil {
		t.Fatal("expected already started error")
	}
	if err := client.Do(api.Request{Cmd: "jail.banip", Jail: "demo"}, nil); err == nil {
		t.Fatal("expected missing ban IP error")
	}
	if err := client.Do(api.Request{Cmd: "jail.unbanip", Jail: "demo"}, nil); err == nil {
		t.Fatal("expected missing unban IP error")
	}
	if err := client.Do(api.Request{Cmd: "jail.get", Jail: "demo"}, nil); err == nil {
		t.Fatal("expected missing get option error")
	}
	if err := client.Do(api.Request{Cmd: "jail.get", Jail: ""}, nil); err == nil {
		t.Fatal("expected empty jail error")
	}
	if err := client.Do(api.Request{Cmd: "jail.set", Jail: "demo"}, nil); err == nil {
		t.Fatal("expected missing set args error")
	}
	if err := client.Do(api.Request{Cmd: "jail.stop", Jail: "demo"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := client.Do(api.Request{Cmd: "jail.stop", Jail: "demo"}, nil); err == nil {
		t.Fatal("expected already stopped error")
	}
	if err := client.Do(api.Request{Cmd: "jail.restart", Jail: "demo"}, nil); err != nil {
		t.Fatal(err)
	}
	var ban api.BanInfo
	if err := client.Do(api.Request{Cmd: "jail.banip", Jail: "demo", Args: []string{"203.0.113.70"}}, &ban); err != nil {
		t.Fatal(err)
	}
	if ban.IP != "203.0.113.70" {
		t.Fatalf("ban = %#v", ban)
	}
	if err := client.Do(api.Request{Cmd: "jail.banip", Jail: "demo", Args: []string{"203.0.113.70"}}, nil); err == nil {
		t.Fatal("expected already banned error")
	}
	var banned []api.BanInfo
	if err := client.Do(api.Request{Cmd: "jail.banned", Jail: "demo"}, &banned); err != nil || len(banned) != 1 {
		t.Fatalf("banned = %#v, %v", banned, err)
	}
	var failures []api.FailureInfo
	if err := client.Do(api.Request{Cmd: "jail.failures", Jail: "demo"}, &failures); err != nil {
		t.Fatal(err)
	}
	if err := client.Do(api.Request{Cmd: "jail.unbanip", Jail: "demo", Args: []string{"203.0.113.70"}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := client.Do(api.Request{Cmd: "jail.unbanip", Jail: "demo", Args: []string{"203.0.113.70"}}, nil); err == nil {
		t.Fatal("expected already unbanned error")
	}
	if err := client.Do(api.Request{Cmd: "jail.flush", Jail: "demo"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := client.Do(api.Request{Cmd: "jail.get", Jail: "demo", Args: []string{"filter"}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := client.Do(api.Request{Cmd: "jail.set", Jail: "demo", Args: []string{"maxretry", "9"}}, nil); err != nil {
		t.Fatal(err)
	}
	if err := client.Do(api.Request{Cmd: "status", Jail: "missing"}, nil); err == nil {
		t.Fatal("expected status missing jail error")
	}
	if _, err := engine.LoadGlobalForCLI([]string{dir}); err != nil {
		t.Fatal(err)
	}
	_ = g
	e.Stop()
	e.Wait()
}

func TestEngineStaleSocket(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	g, err := config.LoadGlobal([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", g.Socket)
	if err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
	e, client, _ := startEngine(t, dir)
	if err := client.Do(api.Request{Cmd: "ping"}, nil); err != nil {
		t.Fatal(err)
	}
	e.Stop()
}

func TestEngineListenAndPIDErrors(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	g, err := config.LoadGlobal([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(g.Socket, []byte("not a socket"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := engine.New([]string{dir}, g, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := e.Build(); err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err == nil {
		t.Fatal("expected non-socket path error")
	}
	e.Stop()

	dir2 := t.TempDir()
	writeConfig(t, dir2, "1h")
	g2, err := config.LoadGlobal([]string{dir2})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(g2.PIDFile, 0o755); err != nil {
		t.Fatal(err)
	}
	e2 := engine.New([]string{dir2}, g2, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := e2.Build(); err != nil {
		t.Fatal(err)
	}
	if err := e2.Start(); err == nil {
		t.Fatal("expected pidfile directory error")
	}
	e2.Stop()
}

func TestEngineBuildStoreError(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	g, err := config.LoadGlobal([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	g.DBFile = dir
	e := engine.New([]string{dir}, g, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := e.Build(); err == nil {
		t.Fatal("expected database read error")
	}
}

func TestEngineMetricsStartFailure(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	appendLines(t, filepath.Join(dir, "autoban.conf"), "metrics = bad-address")
	e, client, _ := startEngine(t, dir)
	defer e.Stop()
	if e.MetricsAddr() != "" {
		t.Fatalf("metrics unexpectedly started: %s", e.MetricsAddr())
	}
	if err := client.Do(api.Request{Cmd: "ping"}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestEngineListenInUse(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	g, err := config.LoadGlobal([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	g.PIDFile = ""
	ln, err := net.Listen("unix", g.Socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	e := engine.New([]string{dir}, g, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := e.Build(); err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err == nil {
		t.Fatal("expected socket in use error")
	}
	e.Stop()
}

func TestEngineStopCommand(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	e, client, _ := startEngine(t, dir)
	if err := client.Do(api.Request{Cmd: "stop"}, nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		e.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("engine did not stop")
	}
}

func TestEngineBuildLoadJailsError(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	writeFile(t, filepath.Join(dir, "jail.local"), "this is not ini\n")
	g, err := config.LoadGlobal([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	e := engine.New([]string{dir}, g, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := e.Build(); err == nil {
		t.Fatal("expected LoadJails error")
	}
}

func TestEngineBuildFilterModes(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	writeFile(t, filepath.Join(dir, "jail.local"), `[DEFAULT]
ignoreip = 127.0.0.1/8 ::1
maxretry = 2
findtime = 10s
bantime = 1h
backend = auto
pollinterval = 100ms
bantime.increment = true
bantime.multiplier = 10s

[demo]
enabled = true
filter = demo[x=1]
logpath = `+filepath.Join(dir, "auth.log")+`
action = dummy[name=demo, logpath=`+filepath.Join(dir, "actions.log")+`]

[off]
enabled = false
filter = demo
logpath = `+filepath.Join(dir, "auth.log")+`
action = dummy[name=off, logpath=`+filepath.Join(dir, "actions.log")+`]
`)
	writeFile(t, filepath.Join(dir, "filter.d", "demo.conf"), `[Definition]
mode = extra
usedns = no
failregex = ^BAD <HOST>$
datepattern = %Q
`)
	g, err := config.LoadGlobal([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	e := engine.New([]string{dir}, g, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := e.Build(); err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err != nil {
		t.Fatal(err)
	}
	defer e.Stop()
	var st api.JailStatus
	if err := api.NewClient(g.Socket).Do(api.Request{Cmd: "status", Jail: "demo"}, &st); err != nil {
		t.Fatal(err)
	}
	if st.FilterMode != "extra" || st.UsedNS != "no" || len(st.FilterWarnings) == 0 {
		t.Fatalf("status = %#v", st)
	}
	if err := e.Start(); err == nil {
		t.Fatal("expected start twice error")
	}
}

func TestEngineReloadAfterStop(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	e, _, _ := startEngine(t, dir)
	e.Stop()
	if err := e.Reload(); err == nil {
		t.Fatal("expected reload after stop error")
	}
}

func TestEngineSocketPathErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*config.Global)
	}{
		{"empty", func(g *config.Global) { g.Socket = "" }},
		{"parent-file", func(g *config.Global) { g.Socket = filepath.Join(g.Socket, "sub", "s.sock") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeConfig(t, dir, "1h")
			g, err := config.LoadGlobal([]string{dir})
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "parent-file" {
				if err := os.WriteFile(filepath.Join(dir, "autoban.sock"), []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			tc.set(g)
			e := engine.New([]string{dir}, g, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err := e.Build(); err != nil {
				t.Fatal(err)
			}
			if err := e.Start(); err == nil {
				t.Fatal("expected socket path error")
			}
			e.Stop()
		})
	}
}

func TestEngineStartAndReloadFailures(t *testing.T) {
	dir := t.TempDir()
	authLog, actionLog := writeConfig(t, dir, "1h")
	writeFile(t, filepath.Join(dir, "action.d", "fail.conf"), `[Definition]
actioncheck = exit 1
actionban = true
actionunban = true

[Init]
name = default
`)
	appendLines(t, filepath.Join(dir, "jail.local"), "",
		"[zzz]",
		"enabled = true",
		"filter = demo",
		"logpath = "+authLog,
		"action = fail[name=zzz]",
	)
	g, err := config.LoadGlobal([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := engine.New([]string{dir}, g, logger)
	if err := e.Build(); err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err == nil {
		t.Fatal("expected second jail start failure")
	}
	e.Stop()

	dir2 := t.TempDir()
	authLog2, actionLog2 := writeConfig(t, dir2, "1h")
	e2, client, _ := startEngine(t, dir2)
	writeFile(t, filepath.Join(dir2, "action.d", "fail.conf"), `[Definition]
actioncheck = exit 1
actionban = true
actionunban = true

[Init]
name = default
`)
	appendLines(t, filepath.Join(dir2, "jail.local"), "",
		"[zzz]",
		"enabled = true",
		"filter = demo",
		"logpath = "+authLog2,
		"action = fail[name=zzz]",
	)
	if err := client.Do(api.Request{Cmd: "reload"}, nil); err == nil {
		t.Fatal("expected reload start failure")
	}
	_ = actionLog
	_ = actionLog2
	e2.Stop()
}

func TestEngineBadControlConnection(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	e, _, g := startEngine(t, dir)
	defer e.Stop()
	conn, err := net.Dial("unix", g.Socket)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte("not json\n"))
	_ = conn.Close()
	time.Sleep(50 * time.Millisecond)
	var pong api.Pong
	if err := api.NewClient(g.Socket).Do(api.Request{Cmd: "ping"}, &pong); err != nil || !pong.Pong {
		t.Fatalf("engine not responsive after bad connection: %#v, %v", pong, err)
	}
}

func TestEnginePIDFileErrors(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "1h")
	g, err := config.LoadGlobal([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(dir, "file")
	if err := os.WriteFile(parent, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	g.PIDFile = filepath.Join(parent, "sub", "autoban.pid")
	e := engine.New([]string{dir}, g, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := e.Build(); err != nil {
		t.Fatal(err)
	}
	if err := e.Start(); err == nil {
		t.Fatal("expected pidfile directory error")
	}
	e.Stop()
}

func TestEnginePersistenceAndManualUnban(t *testing.T) {
	dir := t.TempDir()
	authLog, actionLog := writeConfig(t, dir, "1h")
	e, client, g := startEngine(t, dir)

	appendLines(t, authLog, "BAD 198.51.100.7", "BAD 198.51.100.7")
	waitFor(t, 5*time.Second, "ban", func() bool {
		var st api.JailStatus
		return client.Do(api.Request{Cmd: "status", Jail: "demo"}, &st) == nil && st.CurrentlyBanned == 1
	})
	waitFor(t, 2*time.Second, "ban action", func() bool {
		return fileContains(t, actionLog, "ban 198.51.100.7")
	})
	e.Stop()

	e2, client2, g2 := startEngine(t, dir)
	defer e2.Stop()
	if g2.Socket != g.Socket {
		t.Fatalf("socket changed: %s vs %s", g.Socket, g2.Socket)
	}
	var st api.JailStatus
	if err := client2.Do(api.Request{Cmd: "status", Jail: "demo"}, &st); err != nil {
		t.Fatal(err)
	}
	if st.CurrentlyBanned != 1 || len(st.Banned) != 1 || st.Banned[0].IP != "198.51.100.7" || !st.Banned[0].Restored {
		t.Fatalf("restored status = %#v", st)
	}
	if !fileContains(t, actionLog, "start demo") {
		t.Fatalf("actionstart did not run after restart")
	}
	data, err := os.ReadFile(actionLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(data), "ban 198.51.100.7") < 2 {
		t.Fatalf("restored ban was not re-applied after restart:\n%s", data)
	}

	// Reload the configuration and confirm the restored ban survives.
	jailPath := filepath.Join(dir, "jail.local")
	jailData, err := os.ReadFile(jailPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(jailPath, []byte(strings.ReplaceAll(string(jailData), "maxretry = 2", "maxretry = 4")), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := client2.Do(api.Request{Cmd: "reload"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := client2.Do(api.Request{Cmd: "status", Jail: "demo"}, &st); err != nil {
		t.Fatal(err)
	}
	if st.MaxRetry != 4 || st.CurrentlyBanned != 1 {
		t.Fatalf("after reload = %#v", st)
	}

	if err := client2.Do(api.Request{Cmd: "jail.unbanip", Jail: "demo", Args: []string{"198.51.100.7"}}, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "unban action", func() bool {
		return fileContains(t, actionLog, "unban 198.51.100.7")
	})
	if err := client2.Do(api.Request{Cmd: "status", Jail: "demo"}, &st); err != nil {
		t.Fatal(err)
	}
	if st.CurrentlyBanned != 0 {
		t.Fatalf("still banned: %#v", st)
	}
}

func TestJailRestartReplaysLinesAccumulatedWhileStopped(t *testing.T) {
	dir := t.TempDir()
	authLog, _ := writeConfig(t, dir, "1h")
	e, client, _ := startEngine(t, dir)
	defer e.Stop()

	if err := client.Do(api.Request{Cmd: "jail.stop", Jail: "demo"}, nil); err != nil {
		t.Fatal(err)
	}
	appendLines(t, authLog, "BAD 203.0.113.3", "BAD 203.0.113.3")
	// This used to deadlock: the backend replays accumulated lines from inside
	// Start, while processLine needs the jail status lock.
	if err := client.Do(api.Request{Cmd: "jail.start", Jail: "demo"}, nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "ban after restart", func() bool {
		var st api.JailStatus
		return client.Do(api.Request{Cmd: "status", Jail: "demo"}, &st) == nil && st.CurrentlyBanned == 1
	})
}
