package metrics

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRender(t *testing.T) {
	out := Render(Snapshot{
		Version: "0.1.0",
		Uptime:  90 * time.Second,
		Jails: []Jail{{
			Name:              "sshd",
			Started:           true,
			CurrentlyFailed:   2,
			TotalFailed:       10,
			CurrentlyBanned:   1,
			TotalBanned:       3,
			TotalUnbanned:     2,
			FilterMatched:     9,
			FilterIgnored:     1,
			ActionBans:        3,
			ActionUnbans:      2,
			Files:             1,
			MaxRetry:          5,
			FindTime:          10 * time.Minute,
			BanTime:           time.Minute,
			BanTimeMultiplier: 10 * time.Second,
			BanTimeMax:        24 * time.Hour,
		}},
	})
	for _, want := range []string{
		"autoban_up 1\n",
		`autoban_info{version="0.1.0"} 1` + "\n",
		"autoban_uptime_seconds 90\n",
		`autoban_jail_started{jail="sshd"} 1` + "\n",
		`autoban_failures_current{jail="sshd"} 2` + "\n",
		`autoban_failures_total{jail="sshd"} 10` + "\n",
		`autoban_bans_current{jail="sshd"} 1` + "\n",
		`autoban_bans_total{jail="sshd"} 3` + "\n",
		`autoban_filter_matches_total{jail="sshd"} 9` + "\n",
		`autoban_action_bans_total{jail="sshd"} 3` + "\n",
		`autoban_jail_max_retry{jail="sshd"} 5` + "\n",
		`autoban_jail_findtime_seconds{jail="sshd"} 600` + "\n",
		`autoban_jail_bantime_seconds{jail="sshd"} 60` + "\n",
		`autoban_jail_bantime_multiplier_seconds{jail="sshd"} 10` + "\n",
		`autoban_jail_bantime_maxtime_seconds{jail="sshd"} 86400` + "\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if got := strings.Count(out, "# HELP autoban_failures_total "); got != 1 {
		t.Fatalf("HELP count = %d, want 1", got)
	}
}

func TestLabelEscaping(t *testing.T) {
	out := Render(Snapshot{Jails: []Jail{{Name: "a\"b\\c\nd"}}})
	if !strings.Contains(out, `jail="a\"b\\c\nd"`) {
		t.Fatalf("label was not escaped:\n%s", out)
	}
}

func TestHandler(t *testing.T) {
	snapshot := func() Snapshot {
		return Snapshot{Version: "test", Jails: []Jail{{Name: "sshd", TotalFailed: 7}}}
	}
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	Handler(snapshot).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain; version=0.0.4") {
		t.Fatalf("content type = %q", got)
	}
	if !strings.Contains(rec.Body.String(), `autoban_failures_total{jail="sshd"} 7`) {
		t.Fatalf("body = %s", rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPost, "/metrics", nil)
	rec = httptest.NewRecorder()
	Handler(snapshot).ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d", rec.Code)
	}
}

func TestServer(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	if _, err := Start("", func() Snapshot { return Snapshot{} }, logger); err == nil {
		t.Fatal("expected empty address error")
	}
	if _, err := Start("bad-address", func() Snapshot { return Snapshot{} }, logger); err == nil {
		t.Fatal("expected listen error")
	}
	if got := (&Server{}).Addr(); got != "" {
		t.Fatalf("nil addr = %q", got)
	}
	if err := (&Server{}).Close(); err != nil {
		t.Fatal(err)
	}
	srv, err := Start("127.0.0.1:0", func() Snapshot {
		return Snapshot{Version: "test", Jails: []Jail{{Name: "sshd", CurrentlyBanned: 1}}}
	}, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()

	base := "http://" + srv.Addr()
	resp, err := http.Get(base + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `autoban_bans_current{jail="sshd"} 1`) {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}

	resp, err = http.Get(base + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health status = %d", resp.StatusCode)
	}
}
