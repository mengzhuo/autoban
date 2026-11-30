package jail

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mengzhuo/autoban/internal/action"
	"github.com/mengzhuo/autoban/internal/ban"
	"github.com/mengzhuo/autoban/internal/config"
	"github.com/mengzhuo/autoban/internal/filter"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newTestJail(t *testing.T, banTime time.Duration) (*Jail, *ban.Tracker, string, string, *atomic.Int64) {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(logPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	actionLog := filepath.Join(dir, "actions.log")
	f, err := filter.Compile(filter.Options{
		Name:      "test",
		FailRegex: []string{`^BAD <HOST>$`},
		UsedNS:    "no",
	})
	if err != nil {
		t.Fatal(err)
	}
	tracker, err := ban.New(ban.Options{
		MaxRetry: 2,
		FindTime: time.Minute,
		BanTime:  banTime,
		MaxLines: 1,
		Now:      time.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	spec := &config.ActionSpec{
		Name:    "dummy",
		Params:  map[string]string{"name": "test", "logpath": actionLog},
		Start:   `printf '%s\n' "start" >> "<logpath>"`,
		Stop:    `printf '%s\n' "stop" >> "<logpath>"`,
		Ban:     `printf '%s\n' "ban <ip>" >> "<logpath>"`,
		Unban:   `printf '%s\n' "unban <ip>" >> "<logpath>"`,
		Flush:   `printf '%s\n' "flush" >> "<logpath>"`,
		Timeout: 5 * time.Second,
	}
	a := action.New("test", spec, testLogger())
	var changes atomic.Int64
	j := New(config.JailSpec{
		Name:         "test",
		Filter:       "test",
		LogPaths:     []string{logPath},
		Backend:      "polling",
		PollInterval: 50 * time.Millisecond,
		UsedNS:       "no",
		MaxRetry:     2,
		FindTime:     time.Minute,
		BanTime:      banTime,
		MaxLines:     1,
	}, f, tracker, []*action.Action{a}, testLogger(), func() { changes.Add(1) })
	return j, tracker, logPath, actionLog, &changes
}

func appendLog(t *testing.T, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(line + "\n"); err != nil {
		t.Fatal(err)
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
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

func TestJailLifecycleAndBanning(t *testing.T) {
	j, tracker, logPath, actionLog, changes := newTestJail(t, time.Minute)
	if err := j.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Stop(context.Background()) }()

	appendLog(t, logPath, "BAD 203.0.113.10")
	appendLog(t, logPath, "BAD 203.0.113.10")
	waitFor(t, 3*time.Second, "ban", func() bool {
		return j.Status().CurrentlyBanned == 1 && changes.Load() > 0
	})
	if j.Status().CurrentlyFailed != 0 || j.Status().TotalFailed != 2 {
		t.Fatalf("status = %#v", j.Status())
	}
	if changes.Load() == 0 {
		t.Fatal("onChange was not called")
	}
	if !strings.Contains(readFile(t, actionLog), "ban 203.0.113.10") {
		t.Fatalf("action log = %q", readFile(t, actionLog))
	}
	if j.ActionBans() == 0 {
		t.Fatal("action ban counter is zero")
	}

	if _, err := j.BanIP("203.0.113.11"); err != nil {
		t.Fatal(err)
	}
	if j.Status().CurrentlyBanned != 2 {
		t.Fatalf("after manual ban = %#v", j.Status())
	}
	if _, err := j.BanIP("203.0.113.11"); err == nil {
		t.Fatal("expected already-banned error")
	}
	if err := j.UnbanIP("203.0.113.11"); err != nil {
		t.Fatal(err)
	}
	if j.ActionUnbans() == 0 {
		t.Fatal("action unban counter is zero")
	}
	if failures := j.Failures(); len(failures) != 0 {
		t.Fatalf("failures = %#v", failures)
	}
	if j.GetValue(t, "action") == "" {
		t.Fatal("action list should not be empty")
	}
	j.processLine("no match")
	j.processLine("BAD bad host")
	if j.Tracker() != tracker {
		t.Fatal("tracker mismatch")
	}
	if j.Filter() == nil || j.Spec().Name != "test" || j.Name() != "test" {
		t.Fatal("accessor mismatch")
	}
}

func TestJailFlushExpireAndRestart(t *testing.T) {
	j, tracker, _, actionLog, _ := newTestJail(t, 40*time.Millisecond)
	if err := j.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := j.BanIP("203.0.113.20"); err != nil {
		t.Fatal(err)
	}
	if j.Status().CurrentlyBanned != 1 {
		t.Fatalf("ban missing")
	}
	time.Sleep(80 * time.Millisecond)
	j.expireOnce()
	if j.Status().CurrentlyBanned != 0 {
		t.Fatalf("ban did not expire")
	}
	if !strings.Contains(readFile(t, actionLog), "unban 203.0.113.20") {
		t.Fatalf("action log = %q", readFile(t, actionLog))
	}

	if _, err := j.BanIP("203.0.113.21"); err != nil {
		t.Fatal(err)
	}
	n, err := j.Flush()
	if err != nil || n != 1 {
		t.Fatalf("flush = %d, %v", n, err)
	}
	if !strings.Contains(readFile(t, actionLog), "flush") {
		t.Fatalf("action log = %q", readFile(t, actionLog))
	}
	if tracker.Status(time.Now()).CurrentlyBanned != 0 {
		t.Fatal("flush left bans")
	}
	if err := j.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := j.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := j.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := j.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestJailHostResolutionIgnoreAndOptions(t *testing.T) {
	f, err := filter.Compile(filter.Options{Name: "test", FailRegex: []string{`^BAD <HOST>$`}, UsedNS: "no"})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := ban.New(ban.Options{MaxRetry: 2, FindTime: time.Minute, BanTime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	j := New(config.JailSpec{Name: "test", UsedNS: "no", MaxLines: 1}, f, tr, nil, testLogger(), nil)
	if r := tr.AddFailure("203.0.113.31", time.Now(), "x"); !r.Counted {
		t.Fatalf("failure not counted: %#v", r)
	}
	if len(j.Failures()) != 1 {
		t.Fatalf("failures = %#v", j.Failures())
	}

	if ip, ok := j.resolveHost("203.0.113.30"); !ok || ip != "203.0.113.30" {
		t.Fatalf("IP resolution = %q, %v", ip, ok)
	}
	if _, ok := j.resolveHost("example.com"); ok {
		t.Fatal("hostname should be rejected with usedns=no")
	}
	if err := j.Set("usedns", "raw"); err != nil {
		t.Fatal(err)
	}
	if ip, ok := j.resolveHost("example.com"); !ok || ip != "example.com" {
		t.Fatalf("raw resolution = %q, %v", ip, ok)
	}
	if _, ok := j.resolveHost("bad host"); ok {
		t.Fatal("invalid raw host should be rejected")
	}
	if !j.ignoredByCommand("203.0.113.30", "exit 0") {
		t.Fatal("ignorecommand should ignore")
	}
	if j.ignoredByCommand("203.0.113.30", "exit 1") {
		t.Fatal("ignorecommand should not ignore")
	}

	if err := j.Set("maxretry", "3"); err != nil || j.GetValue(t, "maxretry") != "3" {
		t.Fatalf("maxretry = %v", err)
	}
	if err := j.Set("ignoreip", "127.0.0.1 192.0.2.0/24"); err != nil {
		t.Fatal(err)
	}
	if err := j.Set("ignoreip", "bad/host"); err == nil {
		t.Fatal("expected invalid ignoreip error")
	}
	if err := j.Set("findtime", "2m"); err != nil {
		t.Fatal(err)
	}
	if err := j.Set("bantime", "3m"); err != nil {
		t.Fatal(err)
	}
	if err := j.Set("maxlines", "4"); err != nil {
		t.Fatal(err)
	}
	if err := j.Set("ignorecommand", "exit 1"); err != nil {
		t.Fatal(err)
	}
	if err := j.Set("bantime.increment", "true"); err != nil {
		t.Fatal(err)
	}
	if err := j.Set("bantime.factor", "2.5"); err != nil {
		t.Fatal(err)
	}
	if err := j.Set("bantime.maxtime", "1h"); err != nil {
		t.Fatal(err)
	}
	if err := j.Set("bantime.rndtime", "5s"); err != nil {
		t.Fatal(err)
	}
	if err := j.Set("bantime.multiplier", "10s"); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"maxretry", "findtime", "bantime", "ignoreip", "usedns", "maxlines",
		"ignorecommand", "bantime.increment", "bantime.factor", "bantime.multiplier",
		"bantime.maxtime", "bantime.rndtime", "filter", "logpath", "backend",
		"action", "datepattern",
	} {
		if _, err := j.Get(key); err != nil {
			t.Fatalf("get %s: %v", key, err)
		}
	}
	if err := j.Set("usedns", "warn"); err != nil {
		t.Fatal(err)
	}
	if ip, ok := j.resolveHost("localhost"); !ok || ip == "" {
		t.Fatalf("warn resolution = %q, %v", ip, ok)
	}
	if ip, ok := j.resolveHost("localhost"); !ok || ip == "" {
		t.Fatalf("cached resolution = %q, %v", ip, ok)
	}
	snap := j.BackendSnapshot()
	if err := j.RestoreBackend(snap); err != nil {
		t.Fatal(err)
	}
	if err := j.Set("unknown", "x"); err == nil {
		t.Fatal("expected unknown set error")
	}
	if _, err := j.Get("unknown"); err == nil {
		t.Fatal("expected unknown get error")
	}
	for key, value := range map[string]string{
		"maxretry":           "0",
		"findtime":           "bad",
		"bantime":            "0",
		"maxlines":           "0",
		"usedns":             "bad",
		"bantime.factor":     "0",
		"bantime.maxtime":    "-1",
		"bantime.rndtime":    "-1",
		"bantime.multiplier": "-1",
	} {
		if err := j.Set(key, value); err == nil {
			t.Fatalf("expected invalid value for %s", key)
		}
	}
	if j.ignoredByCommand("203.0.113.30", "command-that-does-not-exist") {
		t.Fatal("invalid ignorecommand should not ignore")
	}
	if err := j.Set("usedns", "warn"); err != nil {
		t.Fatal(err)
	}
	if _, ok := j.resolveHost("bad host"); ok {
		t.Fatal("invalid DNS host should be rejected")
	}
	if _, ok := j.resolveHost("bad host"); ok {
		t.Fatal("cached invalid DNS host should be rejected")
	}
	if familyOf("203.0.113.30") != "inet" || familyOf("2001:db8::1") != "inet6" {
		t.Fatal("family mismatch")
	}
	if !parseBool("yes") || parseBool("no") {
		t.Fatal("parseBool mismatch")
	}
}

func TestJailReapplyAndIgnoreCommand(t *testing.T) {
	j, tracker, logPath, actionLog, _ := newTestJail(t, time.Minute)
	if _, err := tracker.BanIP("203.0.113.40"); err != nil {
		t.Fatal(err)
	}
	if err := j.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Stop(context.Background()) }()
	if !strings.Contains(readFile(t, actionLog), "ban 203.0.113.40") {
		t.Fatalf("restored ban not applied: %q", readFile(t, actionLog))
	}
	if j.Status().CurrentlyBanned != 1 {
		t.Fatalf("status = %#v", j.Status())
	}

	if err := j.Set("ignorecommand", "exit 0"); err != nil {
		t.Fatal(err)
	}
	appendLog(t, logPath, "BAD 203.0.113.41")
	time.Sleep(150 * time.Millisecond)
	if j.Status().TotalFailed != 0 {
		t.Fatalf("ignored line was counted: %#v", j.Status())
	}
}

func TestJailNilBackendAndNotStartedErrors(t *testing.T) {
	f, err := filter.Compile(filter.Options{Name: "test", FailRegex: []string{`^BAD <HOST>$`}, UsedNS: "no"})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := ban.New(ban.Options{MaxRetry: 1, FindTime: time.Minute, BanTime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	j := New(config.JailSpec{Name: "test", UsedNS: "no"}, f, tr, nil, nil, nil)
	if _, err := j.BanIP("203.0.113.50"); err == nil {
		t.Fatal("expected not-started ban error")
	}
	if err := j.UnbanIP("203.0.113.50"); err == nil {
		t.Fatal("expected not-banned error")
	}
	if snap := j.BackendSnapshot(); len(snap.Files) != 0 {
		t.Fatalf("snapshot = %#v", snap)
	}

	zero := &Jail{}
	if snap := zero.BackendSnapshot(); len(snap.Files) != 0 {
		t.Fatalf("zero snapshot = %#v", snap)
	}
	if err := zero.RestoreBackend(zero.BackendSnapshot()); err != nil {
		t.Fatal(err)
	}
}

func TestJailActionErrors(t *testing.T) {
	f, err := filter.Compile(filter.Options{Name: "test", FailRegex: []string{`^BAD <HOST>$`}, UsedNS: "no"})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := ban.New(ban.Options{MaxRetry: 1, FindTime: time.Minute, BanTime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	spec := &config.ActionSpec{Name: "fail", Ban: "exit 1", Unban: "exit 1", Flush: "exit 1", Timeout: time.Second}
	j := New(config.JailSpec{Name: "test", UsedNS: "no"}, f, tr, []*action.Action{action.New("test", spec, testLogger())}, testLogger(), nil)
	j.processLine("BAD 203.0.113.51")
	j.runBan(ban.Ban{IP: "203.0.113.51", Duration: time.Minute})
	j.runUnban(ban.Ban{IP: "203.0.113.51", Duration: time.Minute})
	if _, err := j.Flush(); err == nil || !strings.Contains(err.Error(), "flush failed") {
		t.Fatalf("flush error = %v", err)
	}
	if j.ActionBans() != 1 || j.ActionUnbans() != 1 {
		t.Fatalf("counters = %d/%d", j.ActionBans(), j.ActionUnbans())
	}
}

func TestJailStopActionFailure(t *testing.T) {
	f, err := filter.Compile(filter.Options{Name: "test", FailRegex: []string{`^BAD <HOST>$`}, UsedNS: "no"})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := ban.New(ban.Options{MaxRetry: 1, FindTime: time.Minute, BanTime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	spec := &config.ActionSpec{Name: "fail", Start: "true", Stop: "exit 1", Ban: "true", Timeout: time.Second}
	j := New(config.JailSpec{Name: "test", UsedNS: "no", LogPaths: []string{filepath.Join(t.TempDir(), "x.log")}}, f, tr, []*action.Action{action.New("test", spec, testLogger())}, testLogger(), nil)
	if err := j.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := j.Start(context.Background()); err != nil {
		t.Fatal("second start should be a no-op")
	}
	if err := j.Stop(context.Background()); err == nil || !strings.Contains(err.Error(), "stop failed") {
		t.Fatalf("stop error = %v", err)
	}
}

func TestJailExpireLoopTicks(t *testing.T) {
	j, _, _, actionLog, _ := newTestJail(t, 50*time.Millisecond)
	if err := j.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = j.Stop(context.Background()) }()
	if _, err := j.BanIP("203.0.113.60"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1200 * time.Millisecond)
	if j.Status().CurrentlyBanned != 0 {
		t.Fatalf("ban did not expire: %#v", j.Status())
	}
	if !strings.Contains(readFile(t, actionLog), "unban 203.0.113.60") {
		t.Fatalf("action log = %q", readFile(t, actionLog))
	}
}

func TestJailStartActionScriptFailure(t *testing.T) {
	f, err := filter.Compile(filter.Options{Name: "test", FailRegex: []string{`^BAD <HOST>$`}, UsedNS: "no"})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := ban.New(ban.Options{MaxRetry: 1, FindTime: time.Minute, BanTime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	spec := &config.ActionSpec{Name: "fail", Start: "exit 1", Ban: "true", Timeout: time.Second}
	j := New(config.JailSpec{Name: "test", UsedNS: "no", LogPaths: []string{filepath.Join(t.TempDir(), "x.log")}}, f, tr, []*action.Action{action.New("test", spec, testLogger())}, testLogger(), nil)
	if err := j.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "start failed") {
		t.Fatalf("start error = %v", err)
	}
}

func TestJailStartActionFailure(t *testing.T) {
	dir := t.TempDir()
	f, err := filter.Compile(filter.Options{Name: "test", FailRegex: []string{`^BAD <HOST>$`}, UsedNS: "no"})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := ban.New(ban.Options{MaxRetry: 1, FindTime: time.Minute, BanTime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	spec := &config.ActionSpec{Name: "fail", Params: map[string]string{}, Check: "exit 1", Ban: "true"}
	j := New(config.JailSpec{Name: "test", UsedNS: "no", LogPaths: []string{filepath.Join(dir, "x.log")}}, f, tr, []*action.Action{action.New("test", spec, testLogger())}, testLogger(), nil)
	if err := j.Start(context.Background()); err == nil {
		t.Fatal("expected action check failure")
	}
	if err := j.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (j *Jail) GetValue(t *testing.T, key string) string {
	t.Helper()
	v, err := j.Get(key)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
