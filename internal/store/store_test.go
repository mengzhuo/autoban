package store

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mengzhuo/autoban/internal/ban"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestSaveOpenRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	st, state, err := Open(path, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Jails) != 0 {
		t.Fatalf("initial state = %#v", state)
	}
	now := time.Now().UTC().Truncate(time.Second)
	states := map[string]ban.Snapshot{
		"sshd": {
			Bans: []ban.Ban{{
				IP:       "203.0.113.5",
				Start:    now,
				Until:    now.Add(time.Hour),
				Duration: time.Hour,
				Failures: 3,
				Matches:  []string{"bad"},
			}},
			TotalBanned: 1,
		},
	}
	if err := st.Save(states); err != nil {
		t.Fatal(err)
	}
	st2, state2, err := Open(path, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	if st2.Path() != path {
		t.Fatalf("path = %q", st2.Path())
	}
	j, ok := state2.Jails["sshd"]
	if !ok || len(j.Bans) != 1 || j.Bans[0].IP != "203.0.113.5" || j.TotalBanned != 1 {
		t.Fatalf("state = %#v", state2)
	}
	if !j.Bans[0].Start.Equal(now) {
		t.Fatalf("start = %v, want %v", j.Bans[0].Start, now)
	}
}

func TestCorruptDatabaseIsQuarantined(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.db")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, state, err := Open(path, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Jails) != 0 {
		t.Fatalf("state = %#v", state)
	}
	matches, err := filepath.Glob(path + ".corrupt-*")
	if err != nil || len(matches) != 1 {
		t.Fatalf("quarantine files = %#v, %v", matches, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("corrupt file still exists")
	}
}

func TestPersistenceDisabled(t *testing.T) {
	st, state, err := Open("", testLogger())
	if err != nil {
		t.Fatal(err)
	}
	if st.Path() != "" || len(state.Jails) != 0 {
		t.Fatalf("state = %#v", state)
	}
	if err := st.Save(map[string]ban.Snapshot{"x": {}}); err != nil {
		t.Fatal(err)
	}
}

func TestOpenEmptyAndUnreadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty.db")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, state, err := Open(path, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Jails) != 0 {
		t.Fatalf("state = %#v", state)
	}

	if _, _, err := Open(dir, testLogger()); err == nil {
		t.Fatal("expected read-directory error")
	}
}

func TestSaveErrors(t *testing.T) {
	st, _, err := Open("/proc/autoban.db", testLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Save(nil); err == nil {
		t.Fatal("expected save error for /proc")
	}

	dir := t.TempDir()
	bad := &Store{path: dir, log: testLogger(), mu: make(chan struct{}, 1)}
	bad.mu <- struct{}{}
	if err := bad.Save(nil); err == nil {
		t.Fatal("expected rename-to-directory error")
	}
}

func TestOpenNilLogger(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	if _, _, err := Open(path, nil); err != nil {
		t.Fatal(err)
	}
}

func TestSaveNilState(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	st, _, err := Open(path, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Save(nil); err != nil {
		t.Fatal(err)
	}
	_, state, err := Open(path, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	if len(state.Jails) != 0 {
		t.Fatalf("state = %#v", state)
	}
}

func TestOpenNilJailsAndSaveDirError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(path, []byte(`{"version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, state, err := Open(path, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	if state.Jails == nil {
		t.Fatal("jails map should be initialized")
	}
	base := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(base, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	st := &Store{path: filepath.Join(base, "sub", "state.db"), log: testLogger(), mu: make(chan struct{}, 1)}
	st.mu <- struct{}{}
	if err := st.Save(nil); err == nil {
		t.Fatal("expected directory creation error")
	}
}

func TestOpenNewerVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(path, []byte(`{"version":99,"jails":{"sshd":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, state, err := Open(path, testLogger())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := state.Jails["sshd"]; !ok {
		t.Fatalf("state = %#v", state)
	}
}
