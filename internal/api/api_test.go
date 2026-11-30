package api

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func tempSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "autoban-api-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "test.sock")
}

func serveOnce(t *testing.T, path string, resp Response) {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		var req Request
		_ = json.NewDecoder(conn).Decode(&req)
		_ = json.NewEncoder(conn).Encode(resp)
	}()
}

func serveRaw(t *testing.T, path, raw string) {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		var req Request
		_ = json.NewDecoder(conn).Decode(&req)
		_, _ = conn.Write([]byte(raw))
	}()
}

func TestClientDo(t *testing.T) {
	path := tempSocket(t)
	serveOnce(t, path, Response{OK: true, Data: json.RawMessage(`{"pong":true}`)})
	var out Pong
	if err := NewClient(path).Do(Request{Cmd: "ping"}, &out); err != nil {
		t.Fatal(err)
	}
	if !out.Pong {
		t.Fatalf("pong = %#v", out)
	}

	path = tempSocket(t)
	serveOnce(t, path, Response{OK: true})
	if err := NewClient(path).Do(Request{Cmd: "stop"}, nil); err != nil {
		t.Fatal(err)
	}
}

func TestClientErrors(t *testing.T) {
	if err := NewClient("").Do(Request{Cmd: "ping"}, nil); err == nil || !strings.Contains(err.Error(), "no socket") {
		t.Fatalf("empty socket error = %v", err)
	}

	path := tempSocket(t)
	serveOnce(t, path, Response{OK: false, Error: "boom"})
	if err := NewClient(path).Do(Request{Cmd: "status"}, nil); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("server error = %v", err)
	}

	path = tempSocket(t)
	serveOnce(t, path, Response{OK: false})
	if err := NewClient(path).Do(Request{Cmd: "status"}, nil); err == nil || !strings.Contains(err.Error(), "unknown server error") {
		t.Fatalf("empty error = %v", err)
	}

	path = tempSocket(t)
	serveOnce(t, path, Response{OK: true, Data: json.RawMessage(`"not-json"`)})
	var out Pong
	if err := NewClient(path).Do(Request{Cmd: "ping"}, &out); err == nil || !strings.Contains(err.Error(), "decode response") {
		t.Fatalf("decode error = %v", err)
	}

	path = tempSocket(t)
	client := NewClient(path)
	client.Timeout = 200 * time.Millisecond
	if err := client.Do(Request{Cmd: "ping"}, nil); err == nil || !strings.Contains(err.Error(), "connect") {
		t.Fatalf("connect error = %v", err)
	}

	path = tempSocket(t)
	serveRaw(t, path, "{bad json\n")
	if err := NewClient(path).Do(Request{Cmd: "ping"}, nil); err == nil || !strings.Contains(err.Error(), "read response") {
		t.Fatalf("bad response error = %v", err)
	}

	path = tempSocket(t)
	serveOnce(t, path, Response{OK: true})
	client = &Client{Socket: path}
	var pong Pong
	if err := client.Do(Request{Cmd: "ping"}, &pong); err != nil {
		t.Fatalf("zero timeout: %v", err)
	}
}
