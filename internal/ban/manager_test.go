package ban

import (
	"strings"
	"testing"
	"time"
)

func newTestTracker(t *testing.T, now *time.Time, opts Options) *Tracker {
	t.Helper()
	opts.Now = func() time.Time { return *now }
	if opts.MaxRetry == 0 {
		opts.MaxRetry = 3
	}
	if opts.FindTime == 0 {
		opts.FindTime = 10 * time.Minute
	}
	if opts.BanTime == 0 {
		opts.BanTime = time.Hour
	}
	tr, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestThresholdAndExpiry(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	tr := newTestTracker(t, &now, Options{IgnoreIP: []string{"127.0.0.1/8", "::1"}})

	if r := tr.AddFailure("127.0.0.1", now, "ignored"); r.Counted {
		t.Fatal("loopback should be ignored")
	}
	for i := 1; i <= 2; i++ {
		r := tr.AddFailure("203.0.113.5", now, "bad line")
		if !r.Counted || r.Ban != nil || r.Count != i {
			t.Fatalf("failure %d: %#v", i, r)
		}
	}
	r := tr.AddFailure("203.0.113.5", now, "bad line")
	if r.Ban == nil {
		t.Fatal("expected ban")
	}
	if r.Ban.IP != "203.0.113.5" || r.Ban.Duration != time.Hour || r.Ban.BanCount != 1 || len(r.Ban.Matches) != 3 {
		t.Fatalf("ban = %#v", r.Ban)
	}
	if !tr.IsBanned("203.0.113.5") {
		t.Fatal("not banned")
	}
	if r := tr.AddFailure("203.0.113.5", now, "more"); r.Counted {
		t.Fatal("failures while banned should not count")
	}
	if got := tr.Expire(now.Add(30 * time.Minute)); len(got) != 0 {
		t.Fatalf("early expiry = %#v", got)
	}
	expired := tr.Expire(now.Add(time.Hour + time.Second))
	if len(expired) != 1 || expired[0].IP != "203.0.113.5" {
		t.Fatalf("expired = %#v", expired)
	}
	if tr.IsBanned("203.0.113.5") {
		t.Fatal("still banned")
	}
}

func TestMaxLinesInMatches(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	tr := newTestTracker(t, &now, Options{MaxRetry: 4, MaxLines: 2})
	for i, line := range []string{"first", "second", "third"} {
		r := tr.AddFailure("203.0.113.5", now, line)
		if r.Ban != nil {
			t.Fatalf("ban on failure %d: %#v", i+1, r.Ban)
		}
	}
	r := tr.AddFailure("203.0.113.5", now, "fourth")
	if r.Ban == nil {
		t.Fatal("expected ban")
	}
	if got := r.Ban.Matches; len(got) != 2 || got[0] != "third" || got[1] != "fourth" {
		t.Fatalf("matches = %#v, want last two lines", got)
	}
	if r.Ban.Failures != 4 {
		t.Fatalf("failures = %d, want 4", r.Ban.Failures)
	}
}

func TestSetMaxLines(t *testing.T) {
	now := time.Now()
	tr := newTestTracker(t, &now, Options{MaxRetry: 2, MaxLines: 1})
	if err := tr.SetMaxLines(3); err != nil {
		t.Fatal(err)
	}
	if got := tr.Options().MaxLines; got != 3 {
		t.Fatalf("maxlines = %d, want 3", got)
	}
	if err := tr.SetMaxLines(0); err == nil {
		t.Fatal("expected invalid maxlines error")
	}
	if err := tr.SetBanTimeMultiplier(10 * time.Second); err != nil {
		t.Fatal(err)
	}
	if got := tr.Options().BanTimeMultiplier; got != 10*time.Second {
		t.Fatalf("multiplier = %s, want 10s", got)
	}
	if err := tr.SetBanTimeMultiplier(-time.Second); err == nil {
		t.Fatal("expected invalid multiplier error")
	}
}

func TestLinearBanTimeMultiplier(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	tr := newTestTracker(t, &now, Options{
		MaxRetry:          1,
		BanTime:           60 * time.Second,
		BanTimeMultiplier: 10 * time.Second,
	})
	for i := 1; i <= 7; i++ {
		r := tr.AddFailure("203.0.113.5", now, "x")
		if r.Ban == nil {
			t.Fatalf("ban %d missing", i)
		}
		want := time.Duration(i*10) * time.Second
		if want < 60*time.Second {
			want = 60 * time.Second
		}
		if r.Ban.Duration != want {
			t.Fatalf("ban %d duration = %s, want %s", i, r.Ban.Duration, want)
		}
		if r.Ban.BanCount != i {
			t.Fatalf("ban %d count = %d", i, r.Ban.BanCount)
		}
		if _, err := tr.Unban("203.0.113.5"); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
	}
}

func TestLinearBanTimeMultiplierMax(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	tr := newTestTracker(t, &now, Options{
		MaxRetry:          1,
		BanTime:           60 * time.Second,
		BanTimeMultiplier: 10 * time.Second,
		BanTimeMax:        75 * time.Second,
	})
	for i := 1; i <= 8; i++ {
		r := tr.AddFailure("203.0.113.6", now, "x")
		if r.Ban == nil {
			t.Fatalf("ban %d missing", i)
		}
		want := time.Duration(i*10) * time.Second
		if want < 60*time.Second {
			want = 60 * time.Second
		}
		if want > 75*time.Second {
			want = 75 * time.Second
		}
		if r.Ban.Duration != want {
			t.Fatalf("ban %d duration = %s, want %s", i, r.Ban.Duration, want)
		}
		if _, err := tr.Unban("203.0.113.6"); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
	}
}

func TestSnapshotIncludesFailuresAndHistory(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	tr := newTestTracker(t, &now, Options{MaxRetry: 10, BanTime: time.Minute, DBPurgeAge: 24 * time.Hour})
	tr.AddFailure("203.0.113.60", now, "bad")
	if _, err := tr.BanIP("203.0.113.61"); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Unban("203.0.113.61"); err != nil {
		t.Fatal(err)
	}
	snap := tr.Snapshot(now)
	if len(snap.Failures["203.0.113.60"]) != 1 || len(snap.BanHistory["203.0.113.61"]) != 1 {
		t.Fatalf("snapshot = %#v", snap)
	}
	if tr.IsBanned("bad host") || tr.IsIgnored("bad host") {
		t.Fatal("invalid host should not be banned/ignored")
	}

	restored := newTestTracker(t, &now, Options{MaxRetry: 10, BanTime: time.Minute})
	restored.Restore(snap)
	if len(restored.Failures(now)) != 1 || restored.Options().BanTime != time.Minute {
		t.Fatalf("restored = %#v", restored.Failures(now))
	}
}

func TestNormalizeIPHostnameEdges(t *testing.T) {
	valid := []string{"example.com", "dm_arc.example.com", "a-b.example.com"}
	for _, host := range valid {
		if got, err := NormalizeIP(host); err != nil || got == "" {
			t.Fatalf("%q = %q, %v", host, got, err)
		}
	}
	invalid := []string{"-bad.example.com", "bad-.example.com", "a..b", "a b", strings.Repeat("a", 64) + ".com"}
	for _, host := range invalid {
		if _, err := NormalizeIP(host); err == nil {
			t.Fatalf("%q should be invalid", host)
		}
	}
}

func TestFindTimeWindowAndStale(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	tr := newTestTracker(t, &now, Options{MaxRetry: 2})
	if r := tr.AddFailure("203.0.113.5", now.Add(-11*time.Minute), "old"); !r.Stale {
		t.Fatalf("expected stale, got %#v", r)
	}
	if r := tr.AddFailure("203.0.113.5", now.Add(-9*time.Minute), "recent"); !r.Counted || r.Ban != nil {
		t.Fatalf("recent = %#v", r)
	}
	if r := tr.AddFailure("203.0.113.5", now, "now"); r.Ban == nil {
		t.Fatalf("expected ban, got %#v", r)
	}
}

func TestIgnoreIP(t *testing.T) {
	now := time.Now()
	tr := newTestTracker(t, &now, Options{MaxRetry: 1, IgnoreIP: []string{
		"192.0.2.0/24", "2001:db8::/32", "localhost",
	}})
	for _, ip := range []string{"192.0.2.55", "2001:db8::1", "localhost"} {
		if !tr.IsIgnored(ip) {
			t.Fatalf("%s should be ignored", ip)
		}
		if r := tr.AddFailure(ip, now, "x"); r.Counted || r.Ban != nil {
			t.Fatalf("%s counted: %#v", ip, r)
		}
	}
	if tr.IsIgnored("198.51.100.1") {
		t.Fatal("198.51.100.1 should not be ignored")
	}
	if r := tr.AddFailure("198.51.100.1", now, "x"); r.Ban == nil {
		t.Fatal("expected ban")
	}
}

func TestIncrementAndMaxTime(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	tr := newTestTracker(t, &now, Options{
		MaxRetry:         1,
		BanTime:          10 * time.Minute,
		BanTimeIncrement: true,
		BanTimeFactor:    2,
		BanTimeMax:       25 * time.Minute,
		DBPurgeAge:       24 * time.Hour,
	})
	if r := tr.AddFailure("203.0.113.5", now, "x"); r.Ban == nil || r.Ban.Duration != 10*time.Minute || r.Ban.BanCount != 1 {
		t.Fatalf("first = %#v", r.Ban)
	}
	now = now.Add(5 * time.Minute)
	if _, err := tr.Unban("203.0.113.5"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if r := tr.AddFailure("203.0.113.5", now, "x"); r.Ban == nil || r.Ban.Duration != 20*time.Minute || r.Ban.BanCount != 2 {
		t.Fatalf("second = %#v", r.Ban)
	}
	now = now.Add(5 * time.Minute)
	_, _ = tr.Unban("203.0.113.5")
	now = now.Add(time.Minute)
	if r := tr.AddFailure("203.0.113.5", now, "x"); r.Ban == nil || r.Ban.Duration != 25*time.Minute || r.Ban.BanCount != 3 {
		t.Fatalf("third = %#v", r.Ban)
	}
}

func TestPermanentBan(t *testing.T) {
	now := time.Now()
	tr := newTestTracker(t, &now, Options{MaxRetry: 1, BanTime: -time.Second})
	r := tr.AddFailure("203.0.113.5", now, "x")
	if r.Ban == nil || !r.Ban.Until.IsZero() || r.Ban.Duration >= 0 {
		t.Fatalf("permanent = %#v", r.Ban)
	}
	if got := tr.Expire(now.Add(100 * 365 * 24 * time.Hour)); len(got) != 0 {
		t.Fatalf("permanent expired: %#v", got)
	}
	if _, err := tr.Unban("203.0.113.5"); err != nil {
		t.Fatal(err)
	}
}

func TestManualBanUnban(t *testing.T) {
	now := time.Now()
	tr := newTestTracker(t, &now, Options{})
	b, err := tr.BanIP("203.0.113.5")
	if err != nil || b == nil || b.IP != "203.0.113.5" {
		t.Fatalf("ban = %#v, %v", b, err)
	}
	if b2, err := tr.BanIP("203.0.113.5"); err != nil || b2 != nil {
		t.Fatalf("second ban = %#v, %v", b2, err)
	}
	b, err = tr.Unban("203.0.113.5")
	if err != nil || b == nil {
		t.Fatalf("unban = %#v, %v", b, err)
	}
	if b, err := tr.Unban("203.0.113.5"); err != nil || b != nil {
		t.Fatalf("second unban = %#v, %v", b, err)
	}
}

func TestNewValidation(t *testing.T) {
	now := time.Now()
	cases := []Options{
		{FindTime: 0, BanTime: time.Minute},
		{FindTime: time.Minute, BanTime: 0},
		{FindTime: time.Minute, BanTime: time.Minute, BanTimeMultiplier: -time.Second},
		{FindTime: time.Minute, BanTime: time.Minute, IgnoreIP: []string{"not a host"}},
	}
	for i, opts := range cases {
		opts.Now = func() time.Time { return now }
		if _, err := New(opts); err == nil {
			t.Fatalf("case %d: expected error", i)
		}
	}
}

func TestStatusFailuresFlushAndPurge(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	tr := newTestTracker(t, &now, Options{MaxRetry: 10, BanTime: time.Hour, DBPurgeAge: time.Hour})
	tr.AddFailure("203.0.113.5", now, "a")
	tr.AddFailure("203.0.113.5", now, "b")
	tr.AddFailure("198.51.100.6", now, "c")

	st := tr.Status(now)
	if st.CurrentlyFailed != 2 || st.TotalFailed != 3 || st.FailureCounts["203.0.113.5"] != 2 {
		t.Fatalf("status = %#v", st)
	}
	fs := tr.Failures(now)
	if len(fs) != 2 || fs[0].IP != "198.51.100.6" || fs[1].Count != 2 {
		t.Fatalf("failures = %#v", fs)
	}

	now = now.Add(11 * time.Minute)
	if got := tr.Status(now).CurrentlyFailed; got != 0 {
		t.Fatalf("after findtime failures = %d", got)
	}
	tr.AddFailure("203.0.113.7", now, "d")
	tr.Purge(now)
	if len(tr.Failures(now)) != 1 {
		t.Fatalf("purge removed current failure")
	}

	if _, err := tr.BanIP("203.0.113.8"); err != nil {
		t.Fatal(err)
	}
	flushed := tr.Flush()
	if len(flushed) != 1 || flushed[0].IP != "203.0.113.8" {
		t.Fatalf("flushed = %#v", flushed)
	}
	if st := tr.Status(now); st.CurrentlyBanned != 0 || st.CurrentlyFailed != 0 {
		t.Fatalf("status after flush = %#v", st)
	}
}

func TestSettersAndHelpers(t *testing.T) {
	now := time.Now()
	tr := newTestTracker(t, &now, Options{MaxRetry: 1, BanTime: time.Minute, IgnoreIP: []string{"127.0.0.1"}})
	if !IsIPv6("2001:db8::1") || IsIPv6("203.0.113.1") || IsIPv6("::ffff:192.0.2.1") {
		t.Fatal("IsIPv6 mismatch")
	}
	if err := tr.SetMaxRetry(3); err != nil || tr.Options().MaxRetry != 3 {
		t.Fatalf("maxretry = %v", err)
	}
	if err := tr.SetMaxRetry(0); err == nil {
		t.Fatal("expected maxretry error")
	}
	if err := tr.SetFindTime(2 * time.Minute); err != nil || tr.Options().FindTime != 2*time.Minute {
		t.Fatalf("findtime = %v", err)
	}
	if err := tr.SetFindTime(0); err == nil {
		t.Fatal("expected findtime error")
	}
	if err := tr.SetBanTime(2 * time.Minute); err != nil || tr.Options().BanTime != 2*time.Minute {
		t.Fatalf("bantime = %v", err)
	}
	if err := tr.SetBanTime(0); err == nil {
		t.Fatal("expected bantime error")
	}
	if err := tr.SetIgnoreIP([]string{"192.0.2.0/24", "example.com"}); err != nil {
		t.Fatal(err)
	}
	if !tr.IsIgnored("192.0.2.1") || !tr.IsIgnored("example.com") {
		t.Fatal("ignoreip did not apply")
	}
	if err := tr.SetIgnoreIP([]string{"bad host"}); err == nil {
		t.Fatal("expected ignoreip error")
	}
	tr.SetBanTimeIncrement(true)
	if !tr.Options().BanTimeIncrement {
		t.Fatal("increment not set")
	}
	if err := tr.SetBanTimeFactor(3); err != nil || tr.Options().BanTimeFactor != 3 {
		t.Fatalf("factor = %v", err)
	}
	if err := tr.SetBanTimeFactor(0); err == nil {
		t.Fatal("expected factor error")
	}
	if err := tr.SetBanTimeMax(time.Hour); err != nil || tr.Options().BanTimeMax != time.Hour {
		t.Fatalf("maxtime = %v", err)
	}
	if err := tr.SetBanTimeMax(-time.Second); err == nil {
		t.Fatal("expected maxtime error")
	}
	if err := tr.SetBanTimeRnd(time.Second); err != nil || tr.Options().BanTimeRnd != time.Second {
		t.Fatalf("rndtime = %v", err)
	}
	if err := tr.SetBanTimeRnd(-time.Second); err == nil {
		t.Fatal("expected rndtime error")
	}
	if got := banCountDuration(0, 10*time.Second, time.Minute); got != time.Minute {
		t.Fatalf("banCountDuration minimum = %s", got)
	}
	if got := banCountDuration(1, 0, time.Minute); got != time.Minute {
		t.Fatalf("banCountDuration zero multiplier = %s", got)
	}
	if got := banCountDuration(1<<62, time.Hour, 0); got <= 0 {
		t.Fatalf("banCountDuration overflow = %s", got)
	}
}

func TestRestoreInvalidEntries(t *testing.T) {
	now := time.Now()
	tr := newTestTracker(t, &now, Options{MaxRetry: 1, BanTime: time.Minute})
	tr.Restore(Snapshot{
		Bans: []Ban{{IP: "bad host"}, {IP: "203.0.113.9", Start: now, Duration: time.Minute}},
		Failures: map[string][]Failure{
			"bad host": {{Time: now, Line: "x"}},
			"":         {},
		},
		BanHistory: map[string][]time.Time{
			"bad host":    {now},
			"203.0.113.9": {now},
		},
	})
	if !tr.IsBanned("203.0.113.9") {
		t.Fatal("valid ban not restored")
	}
	if len(tr.Failures(now)) != 0 {
		t.Fatalf("invalid failures restored: %#v", tr.Failures(now))
	}
}

func TestSnapshotRestore(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)
	tr := newTestTracker(t, &now, Options{MaxRetry: 1, BanTime: time.Hour})
	if r := tr.AddFailure("203.0.113.5", now, "bad"); r.Ban == nil {
		t.Fatal("expected ban")
	}
	snap := tr.Snapshot(now)

	now = now.Add(10 * time.Minute)
	tr2 := newTestTracker(t, &now, Options{MaxRetry: 1, BanTime: time.Hour})
	tr2.Restore(snap)
	if !tr2.IsBanned("203.0.113.5") {
		t.Fatal("ban not restored")
	}
	st := tr2.Status(now)
	if st.CurrentlyBanned != 1 || st.Banned[0].Restored != true {
		t.Fatalf("status = %#v", st)
	}

	now = now.Add(2 * time.Hour)
	expired := tr2.Expire(now)
	if len(expired) != 1 || expired[0].IP != "203.0.113.5" {
		t.Fatalf("expired = %#v", expired)
	}
}

func TestNormalizeIP(t *testing.T) {
	cases := map[string]string{
		"::ffff:192.0.2.1": "192.0.2.1",
		"[2001:db8::1]":    "2001:db8::1",
		"Example.COM.":     "example.com",
		"2001:db8::1%eth0": "2001:db8::1",
	}
	for in, want := range cases {
		got, err := NormalizeIP(in)
		if err != nil || got != want {
			t.Fatalf("%q = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "999.999.999.999", "not a host", "-option", "bad-"} {
		if _, err := NormalizeIP(bad); err == nil {
			t.Fatalf("%q should be invalid", bad)
		}
	}
}
