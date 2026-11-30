package main

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mengzhuo/autoban/internal/api"
)

func fakeAPI(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "autoban-ctl-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "ctl.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go writeFake(conn, nil, "")
		}
	}()
	return path
}

func writeFake(conn net.Conn, data any, errText string) {
	defer func() { _ = conn.Close() }()
	var req api.Request
	_ = json.NewDecoder(conn).Decode(&req)
	resp := api.Response{OK: errText == ""}
	if errText != "" {
		resp.Error = errText
	} else if data != nil {
		raw, _ := json.Marshal(data)
		resp.Data = raw
	} else {
		switch req.Cmd {
		case "ping":
			resp.Data = json.RawMessage(`{"pong":true}`)
		case "version":
			resp.Data = json.RawMessage(`{"value":"0.1.0"}`)
		case "status":
			if req.Jail == "" {
				resp.Data = json.RawMessage(`{"version":"0.1.0","pid":1,"uptime":5,"jails":["sshd"],"jailCount":1,"socket":"/tmp/x.sock"}`)
			} else {
				resp.Data = json.RawMessage(`{"name":"sshd","filter":"sshd","backend":"polling","files":["/var/log/auth.log"],"actions":["nftables"],"started":true,"currentlyFailed":1,"totalFailed":2,"currentlyBanned":1,"totalBanned":3,"bannedIPs":["203.0.113.1"],"banned":[{"ip":"203.0.113.1","start":"2026-01-01T00:00:00Z","until":"2026-01-01T01:00:00Z","duration":3600,"failures":5,"banCount":1}],"maxRetry":5,"findTime":600,"banTime":600,"usedns":"warn","ignoreip":["127.0.0.1/8"],"actions":["nftables"]}`)
			}
		case "jail.banned":
			resp.Data = json.RawMessage(`[{"ip":"203.0.113.1","duration":3600,"failures":5,"banCount":1}]`)
		case "jail.failures":
			resp.Data = json.RawMessage(`[{"ip":"203.0.113.2","count":2,"firstSeen":"2026-01-01T00:00:00Z","lastSeen":"2026-01-01T00:01:00Z"}]`)
		case "jail.get":
			resp.Data = json.RawMessage(`{"value":"42"}`)
		case "jail.banip":
			resp.Data = json.RawMessage(`{"ip":"203.0.113.3","until":"2026-01-01T01:00:00Z","duration":3600}`)
		case "jail.unbanip", "jail.start", "jail.stop", "jail.restart", "jail.set", "jail.flush", "reload", "stop":
			resp.Data = json.RawMessage(`{"message":"ok"}`)
		default:
			resp = api.Response{OK: false, Error: "unknown command"}
		}
	}
	_ = json.NewEncoder(conn).Encode(resp)
}

func TestRunCLICommands(t *testing.T) {
	path := fakeAPI(t)
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"ping"}, "pong"},
		{[]string{"version"}, "autoban 0.1.0"},
		{[]string{"status"}, "Status"},
		{[]string{"status", "sshd"}, "Status for the jail: sshd"},
		{[]string{"banned", "sshd"}, "203.0.113.1"},
		{[]string{"failures", "sshd"}, "203.0.113.2"},
		{[]string{"start", "sshd"}, "ok"},
		{[]string{"stop", "sshd"}, "ok"},
		{[]string{"restart", "sshd"}, "ok"},
		{[]string{"banip", "sshd", "203.0.113.3"}, "Banned 203.0.113.3"},
		{[]string{"unbanip", "sshd", "203.0.113.3"}, "ok"},
		{[]string{"flush", "sshd"}, "ok"},
		{[]string{"get", "sshd", "maxretry"}, "42"},
		{[]string{"set", "sshd", "maxretry", "5"}, "ok"},
		{[]string{"reload"}, "ok"},
		{[]string{"stop"}, "ok"},
	}
	for _, tc := range cases {
		var out, errOut bytes.Buffer
		args := append([]string{"-socket", path}, tc.args...)
		if code := runCLI(args, &out, &errOut); code != 0 {
			t.Fatalf("%v: code = %d, stderr = %s", tc.args, code, errOut.String())
		}
		if !strings.Contains(out.String(), tc.want) {
			t.Fatalf("%v: output = %q, want %q", tc.args, out.String(), tc.want)
		}
	}
}

func TestRunCLIErrorsAndJSON(t *testing.T) {
	path := fakeAPI(t)
	for _, args := range [][]string{
		{},
		{"banned"},
		{"failures"},
		{"start"},
		{"restart"},
		{"banip", "sshd"},
		{"unbanip", "sshd"},
		{"flush"},
		{"get", "sshd"},
		{"set", "sshd", "maxretry"},
		{"unknown"},
	} {
		var out, errOut bytes.Buffer
		if code := runCLI(append([]string{"-socket", path}, args...), &out, &errOut); code != 1 && code != 2 {
			t.Fatalf("%v: code = %d", args, code)
		}
	}
	var out, errOut bytes.Buffer
	if code := runCLI([]string{"-socket", path, "-json", "status"}, &out, &errOut); code != 0 {
		t.Fatalf("json code = %d", code)
	}
	var st api.ServerStatus
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatalf("json output = %q: %v", out.String(), err)
	}
	if st.JailCount != 1 {
		t.Fatalf("status = %#v", st)
	}
}

func TestRunCLIVersionHelpAndResolveSocket(t *testing.T) {
	for _, args := range [][]string{{"-version"}, {"-h"}} {
		var out, errOut bytes.Buffer
		if code := runCLI(args, &out, &errOut); code != 0 {
			t.Fatalf("%v: code = %d", args, code)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "autoban.conf"), []byte("[Definition]\nsocket = "+filepath.Join(dir, "custom.sock")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := resolveSocket(dir); !strings.HasSuffix(got, "custom.sock") {
		t.Fatalf("socket = %q", got)
	}
}

func TestPrintingEmptyAndStoppedStatus(t *testing.T) {
	var out bytes.Buffer
	printServerStatus(&out, api.ServerStatus{Version: "0.1.0", JailCount: 0})
	printJailStatus(&out, api.JailStatus{
		Name:           "sshd",
		Started:        false,
		FilterWarnings: []string{"warn"},
		Filter:         "sshd",
	})
	printBanned(&out, nil)
	printFailures(&out, nil)
	text := out.String()
	for _, want := range []string{"Jail list:", "(stopped)", "Warnings: warn", "No banned IPs", "No failures"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in:\n%s", want, text)
		}
	}
}

func TestFormattingHelpers(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.Local)
	if got := formatTime(now); got != "2026-01-02 03:04:05" {
		t.Fatalf("formatTime = %q", got)
	}
	if got := formatTime(time.Time{}); got != "-" {
		t.Fatalf("zero time = %q", got)
	}
	if got := formatUntil(api.BanInfo{}); got != "permanent" {
		t.Fatalf("zero until = %q", got)
	}
	if got := formatUntil(api.BanInfo{Until: now, Duration: 60}); got != "2026-01-02 03:04:05" {
		t.Fatalf("until = %q", got)
	}
	if got := banTimeString(-1); got != "permanent" {
		t.Fatalf("negative bantime = %q", got)
	}
	if got := banTimeString(60); got != "1m0s" {
		t.Fatalf("bantime = %q", got)
	}
}
