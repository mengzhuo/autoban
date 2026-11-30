package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveConfigDirs(t *testing.T) {
	if got := resolveConfigDirs(" /a, /b ,, "); len(got) != 2 || got[0] != "/a" || got[1] != "/b" {
		t.Fatalf("dirs = %#v", got)
	}
	if got := resolveConfigDirs(""); len(got) == 0 {
		t.Fatal("default dirs are empty")
	}
}

func TestRunVersionAndHelp(t *testing.T) {
	for _, args := range [][]string{{"-version"}, {"-h"}} {
		var out, errOut bytes.Buffer
		code := run(args, &out, &errOut)
		if code != 0 {
			t.Fatalf("%v: code = %d, stderr = %s", args, code, errOut.String())
		}
		if args[0] == "-version" && !strings.Contains(out.String(), "autoban ") {
			t.Fatalf("version output = %q", out.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"-bad-flag"}, &out, &errOut); code != 2 {
		t.Fatalf("bad flag code = %d", code)
	}
}

func TestRunConfigErrors(t *testing.T) {
	var out, errOut bytes.Buffer
	missing := filepath.Join(t.TempDir(), "missing")
	if code := run([]string{"-config", missing}, &out, &errOut); code != 1 {
		t.Fatalf("code = %d", code)
	}
	if !strings.Contains(errOut.String(), "not accessible") {
		t.Fatalf("stderr = %q", errOut.String())
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "autoban.conf"), []byte("[Definition]\ndbfile = /proc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"-config", dir, "-test"}, &out, &errOut); code != 1 {
		t.Fatalf("code = %d", code)
	}
}

func TestRunStartError(t *testing.T) {
	dir := t.TempDir()
	conf := "[Definition]\n" +
		"socket = " + filepath.Join(dir, "autoban.sock") + "\n" +
		"pidfile = " + filepath.Join(dir, "autoban.pid") + "\n" +
		"dbfile = " + filepath.Join(dir, "autoban.db") + "\n" +
		"logtarget = " + filepath.Join(dir, "autoban.log") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "autoban.conf"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "filter.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "action.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "filter.d", "demo.conf"), []byte("[Definition]\nfailregex = ^bad <HOST>$\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "action.d", "fail.conf"), []byte("[Definition]\nactioncheck = exit 1\nactionban = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "jail.local"), []byte("[demo]\nenabled = true\nfilter = demo\nlogpath = "+filepath.Join(dir, "auth.log")+"\naction = fail\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "auth.log"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"-config", dir}, &out, &errOut); code != 1 {
		t.Fatalf("code = %d, stderr = %s", code, errOut.String())
	}
}

func TestRunValidate(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "autoban.log")
	conf := "[Definition]\n" +
		"socket = " + filepath.Join(dir, "autoban.sock") + "\n" +
		"pidfile = " + filepath.Join(dir, "autoban.pid") + "\n" +
		"dbfile = " + filepath.Join(dir, "autoban.db") + "\n" +
		"logtarget = " + logPath + "\n" +
		"loglevel = INFO\n"
	if err := os.WriteFile(filepath.Join(dir, "autoban.conf"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "jail.local"), []byte("[demo]\nenabled = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"-config", dir, "-test"}, &out, &errOut); code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errOut.String())
	}
	if got := strings.TrimSpace(out.String()); got != "configuration OK" {
		t.Fatalf("output = %q", got)
	}
}
