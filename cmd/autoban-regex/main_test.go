package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLooksLikeRegex(t *testing.T) {
	for _, in := range []string{"<HOST>", "^bad", "a|b", "a[0-9]", `\d+`, "(x)"} {
		if !looksLikeRegex(in) {
			t.Fatalf("%q should look like a regex", in)
		}
	}
	for _, in := range []string{"sshd", "demo-filter", "plain"} {
		if looksLikeRegex(in) {
			t.Fatalf("%q should not look like a regex", in)
		}
	}
}

func TestRunInlineRegex(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(logPath, []byte("bad 203.0.113.1\nbad 203.0.113.1\nnoise\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := run([]string{logPath, `^bad <HOST>$`}, nil, &out, &errOut)
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errOut.String())
	}
	for _, want := range []string{"Lines: 3", "Matched: 2", "Unmatched: 1", "Hosts: 1", "203.0.113.1"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in:\n%s", want, out.String())
		}
	}
}

func TestRunStdinVerboseAndWarnings(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"-v", "-", `^bad <HOST>$`}, strings.NewReader("bad 203.0.113.2\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errOut.String())
	}
	for _, want := range []string{"203.0.113.2", "bad 203.0.113.2"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q in:\n%s", want, out.String())
		}
	}
}

func TestRunNamedFilterAndConfigDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "filter.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "filter.d", "demo.conf"), []byte("[Definition]\nfailregex = ^bad <HOST>$\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(logPath, []byte("bad 203.0.113.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := run([]string{"-config", dir, logPath, "demo"}, nil, &out, &errOut)
	if code != 0 {
		t.Fatalf("code = %d, stderr = %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "Matched: 1") {
		t.Fatalf("output = %s", out.String())
	}
}

func TestRunFlags(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(logPath, []byte("2024-03-04 05:06:07 bad 203.0.113.4\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	code := run([]string{"-usedns", "no", "-datepattern", "%Y-%m-%d %H:%M:%S", logPath, `^.*bad <HOST>$`}, nil, &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "Matched: 1") {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	dir2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir2, "filter.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, "filter.d", "demo.conf"), []byte("[Definition]\nmode = normal\nfailregex = ^.*bad <HOST>$\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	code = run([]string{"-config", dir2, "-mode", "normal", logPath, "demo"}, nil, &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "Matched: 1") {
		t.Fatalf("mode code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
}

func TestRunErrors(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(nil, nil, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "Usage:") {
		t.Fatalf("no args: code=%d stderr=%q", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"-h"}, nil, &out, &errOut); code != 0 {
		t.Fatalf("help code = %d", code)
	}
	out.Reset()
	errOut.Reset()
	dir := t.TempDir()
	if code := run([]string{filepath.Join(dir, "missing.log"), `^bad <HOST>$`}, nil, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "autoban-regex:") {
		t.Fatalf("missing file: code=%d stderr=%q", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"-", "missing-filter"}, strings.NewReader("x\n"), &out, &errOut); code != 1 {
		t.Fatalf("missing filter code = %d", code)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"-", "["}, strings.NewReader("x\n"), &out, &errOut); code != 1 {
		t.Fatalf("bad regex code = %d", code)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"-", `^bad <HOST>$`}, strings.NewReader("noise\n"), &out, &errOut); code != 1 {
		t.Fatalf("no match code = %d", code)
	}
}
