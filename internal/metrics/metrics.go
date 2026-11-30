// Package metrics exposes autoban state in Prometheus text exposition format.
package metrics

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Snapshot is one scrape's view of the daemon.
type Snapshot struct {
	Version string
	Uptime  time.Duration
	Jails   []Jail
}

// Jail is the metrics view of one jail.
type Jail struct {
	Name              string
	Started           bool
	CurrentlyFailed   int
	TotalFailed       int64
	CurrentlyBanned   int
	TotalBanned       int64
	TotalUnbanned     int64
	FilterMatched     int64
	FilterIgnored     int64
	ActionBans        int64
	ActionUnbans      int64
	Files             int
	MaxRetry          int
	FindTime          time.Duration
	BanTime           time.Duration
	BanTimeIncrement  bool
	BanTimeFactor     float64
	BanTimeMultiplier time.Duration
	BanTimeMax        time.Duration
}

// Server is the HTTP metrics listener.
type Server struct {
	srv *http.Server
	ln  net.Listener
}

// Start listens on addr and serves /metrics and /healthz.
func Start(addr string, snapshot func() Snapshot, logger *slog.Logger) (*Server, error) {
	if addr == "" {
		return nil, fmt.Errorf("metrics address is empty")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", Handler(snapshot))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	s := &Server{srv: srv, ln: ln}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("metrics server stopped", "error", err)
		}
	}()
	return s, nil
}

// Addr returns the actual listen address, useful when addr used port 0.
func (s *Server) Addr() string {
	if s == nil || s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Close gracefully stops the metrics server.
func (s *Server) Close() error {
	if s == nil || s.srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.srv.Shutdown(ctx)
}

// Handler returns an HTTP handler exposing the snapshot in Prometheus format.
func Handler(snapshot func() Snapshot) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(Render(snapshot())))
	})
}

// Render formats a snapshot using the Prometheus text exposition format.
func Render(s Snapshot) string {
	jails := append([]Jail(nil), s.Jails...)
	sort.Slice(jails, func(i, j int) bool { return jails[i].Name < jails[j].Name })

	var b strings.Builder
	writeHelpType(&b, "autoban_up", "Whether the autoban daemon is running.", "gauge")
	b.WriteString("autoban_up 1\n")
	writeHelpType(&b, "autoban_info", "Build information for autoban.", "gauge")
	fmt.Fprintf(&b, "autoban_info{version=%s} 1\n", quoteLabel(s.Version))
	writeHelpType(&b, "autoban_uptime_seconds", "Daemon uptime in seconds.", "gauge")
	fmt.Fprintf(&b, "autoban_uptime_seconds %s\n", formatFloat(s.Uptime.Seconds()))

	for _, m := range []struct {
		name string
		help string
		typ  string
	}{
		{"autoban_jail_started", "Whether the jail is running.", "gauge"},
		{"autoban_jail_files", "Number of monitored log files.", "gauge"},
		{"autoban_failures_current", "Current tracked failing hosts.", "gauge"},
		{"autoban_failures_total", "Total matched failures.", "counter"},
		{"autoban_bans_current", "Currently active bans.", "gauge"},
		{"autoban_bans_total", "Total bans created.", "counter"},
		{"autoban_unbans_total", "Total bans removed.", "counter"},
		{"autoban_filter_matches_total", "Total lines matched by the filter.", "counter"},
		{"autoban_filter_ignored_total", "Total lines ignored by ignoreregex.", "counter"},
		{"autoban_action_bans_total", "Total actionban executions.", "counter"},
		{"autoban_action_unbans_total", "Total actionunban executions.", "counter"},
		{"autoban_jail_max_retry", "Configured maxretry.", "gauge"},
		{"autoban_jail_findtime_seconds", "Configured findtime in seconds.", "gauge"},
		{"autoban_jail_bantime_seconds", "Configured base bantime in seconds.", "gauge"},
		{"autoban_jail_bantime_multiplier_seconds", "Configured linear bantime multiplier in seconds.", "gauge"},
		{"autoban_jail_bantime_maxtime_seconds", "Configured maximum bantime in seconds.", "gauge"},
	} {
		writeHelpType(&b, m.name, m.help, m.typ)
	}

	for _, j := range jails {
		name := quoteLabel(j.Name)
		fmt.Fprintf(&b, "autoban_jail_started{jail=%s} %s\n", name, formatBool(j.Started))
		fmt.Fprintf(&b, "autoban_jail_files{jail=%s} %d\n", name, j.Files)
		fmt.Fprintf(&b, "autoban_failures_current{jail=%s} %d\n", name, j.CurrentlyFailed)
		fmt.Fprintf(&b, "autoban_failures_total{jail=%s} %d\n", name, j.TotalFailed)
		fmt.Fprintf(&b, "autoban_bans_current{jail=%s} %d\n", name, j.CurrentlyBanned)
		fmt.Fprintf(&b, "autoban_bans_total{jail=%s} %d\n", name, j.TotalBanned)
		fmt.Fprintf(&b, "autoban_unbans_total{jail=%s} %d\n", name, j.TotalUnbanned)
		fmt.Fprintf(&b, "autoban_filter_matches_total{jail=%s} %d\n", name, j.FilterMatched)
		fmt.Fprintf(&b, "autoban_filter_ignored_total{jail=%s} %d\n", name, j.FilterIgnored)
		fmt.Fprintf(&b, "autoban_action_bans_total{jail=%s} %d\n", name, j.ActionBans)
		fmt.Fprintf(&b, "autoban_action_unbans_total{jail=%s} %d\n", name, j.ActionUnbans)
		fmt.Fprintf(&b, "autoban_jail_max_retry{jail=%s} %d\n", name, j.MaxRetry)
		fmt.Fprintf(&b, "autoban_jail_findtime_seconds{jail=%s} %s\n", name, formatFloat(j.FindTime.Seconds()))
		fmt.Fprintf(&b, "autoban_jail_bantime_seconds{jail=%s} %s\n", name, formatFloat(j.BanTime.Seconds()))
		fmt.Fprintf(&b, "autoban_jail_bantime_multiplier_seconds{jail=%s} %s\n", name, formatFloat(j.BanTimeMultiplier.Seconds()))
		fmt.Fprintf(&b, "autoban_jail_bantime_maxtime_seconds{jail=%s} %s\n", name, formatFloat(j.BanTimeMax.Seconds()))
	}
	return b.String()
}

func writeHelpType(b *strings.Builder, name, help, typ string) {
	fmt.Fprintf(b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(b, "# TYPE %s %s\n", name, typ)
}

func quoteLabel(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func formatBool(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func formatFloat(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64)
}
