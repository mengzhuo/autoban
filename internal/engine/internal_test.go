package engine

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/mengzhuo/autoban/internal/config"
	"github.com/mengzhuo/autoban/internal/store"
)

func TestCompleteJail(t *testing.T) {
	if completeJail(config.JailSpec{}) {
		t.Fatal("empty jail should be incomplete")
	}
	if !completeJail(config.JailSpec{Filter: "x", LogPaths: []string{"/tmp/x"}, ActionRefs: []config.ActionRef{{Name: "dummy"}}}) {
		t.Fatal("complete jail reported incomplete")
	}
}

func TestNewDefaults(t *testing.T) {
	e := New(nil, &config.Global{}, nil)
	if e == nil || e.log == nil {
		t.Fatal("New did not install a default logger")
	}
}

func TestSaveStoreError(t *testing.T) {
	st, _, err := store.Open("/proc/autoban.db", nil)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	e := New(nil, &config.Global{}, logger)
	e.store = st
	e.save()
	if !strings.Contains(buf.String(), "save database") {
		t.Fatalf("save error was not logged: %q", buf.String())
	}
}
