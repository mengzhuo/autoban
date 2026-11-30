package logging

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func TestParseLevel(t *testing.T) {
	cases := map[string]slog.Level{
		"DEBUG":    slog.LevelDebug,
		"TRACE":    slog.LevelDebug,
		"INFO":     slog.LevelInfo,
		"NOTICE":   slog.LevelInfo,
		"WARN":     slog.LevelWarn,
		"WARNING":  slog.LevelWarn,
		"ERROR":    slog.LevelError,
		"ERR":      slog.LevelError,
		"CRITICAL": slog.LevelError + 4,
		"unknown":  slog.LevelInfo,
	}
	for in, want := range cases {
		if got := ParseLevel(in); got != want {
			t.Fatalf("ParseLevel(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestSetupStdoutStderr(t *testing.T) {
	for _, target := range []string{"", "STDERR", "STDOUT"} {
		logger, cleanup, err := Setup("INFO", target)
		if err != nil {
			t.Fatalf("%q: %v", target, err)
		}
		if logger == nil {
			t.Fatalf("%q: nil logger", target)
		}
		cleanup()
	}
}

func TestSetupFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "autoban.log")
	logger, cleanup, err := Setup("DEBUG", path)
	if err != nil {
		t.Fatal(err)
	}
	logger.Info("hello", "key", "value")
	cleanup()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) == 0 {
		t.Fatal("log file is empty")
	}
}

func TestSetupErrors(t *testing.T) {
	if _, _, err := Setup("INFO", "/proc/autoban/log"); err == nil {
		t.Fatal("expected directory creation error")
	}
	dir := t.TempDir()
	if _, _, err := Setup("INFO", dir); err == nil {
		t.Fatal("expected open directory error")
	}
}
