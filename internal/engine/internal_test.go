package engine

import (
	"testing"

	"github.com/mengzhuo/autoban/internal/config"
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
