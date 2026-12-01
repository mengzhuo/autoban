package filter

import (
	"strings"
	"testing"
	"time"
)

func TestTrimOuterDotStar(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{`^.*Failed <HOST>.*$`, `Failed <HOST>`},
		{`^.*Failed <HOST>`, `Failed <HOST>`},
		{`Failed <HOST>.*$`, `Failed <HOST>`},
		{`^.*?Failed <HOST>`, `^.*?Failed <HOST>`},
		{`^.*`, ``},
		{`.*$`, ``},
		{`^.*$`, `$`},
		{`plain`, `plain`},
		{`foo.*bar`, `foo.*bar`},
	} {
		if got := trimOuterDotStar(tc.in); got != tc.want {
			t.Fatalf("trimOuterDotStar(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestSSHDIPv4AndIPv6(t *testing.T) {
	f, err := Compile(Options{
		Name: "sshd",
		FailRegex: []string{
			`^.*Failed password for (?:invalid user )?\S+ from <HOST> port \d+(?: ssh2)?\s*$`,
		},
		UsedNS: "no",
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.Local)
	for _, tc := range []struct {
		line string
		host string
	}{
		{"Nov 22 11:59:00 host sshd[1]: Failed password for invalid user admin from 203.0.113.7 port 4444 ssh2", "203.0.113.7"},
		{"2026-11-22T11:59:00Z host sshd[1]: Failed password for root from 2001:db8::1 port 22 ssh2", "2001:db8::1"},
		{"2026-11-22T11:59:00Z host sshd[1]: Failed password for root from ::ffff:192.0.2.9 port 22 ssh2", "::ffff:192.0.2.9"},
	} {
		m, ok := f.Match(tc.line, now)
		if !ok {
			t.Fatalf("expected match for %q", tc.line)
		}
		if m.Host != tc.host {
			t.Fatalf("host = %q, want %q", m.Host, tc.host)
		}
		if m.Time.IsZero() {
			t.Fatalf("zero timestamp")
		}
	}
}

func TestIgnoreRegex(t *testing.T) {
	f, err := Compile(Options{
		Name:      "test",
		FailRegex: []string{`^bad from <HOST>$`},
		IgnoreRegex: []string{
			`from 192\.0\.2\.1$`,
		},
		UsedNS: "no",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Match("bad from 192.0.2.1", time.Now()); ok {
		t.Fatal("expected ignore")
	}
	if m, ok := f.Match("bad from 198.51.100.2", time.Now()); !ok || m.Host != "198.51.100.2" {
		t.Fatalf("match failed: %#v %v", m, ok)
	}
}

func TestPrefRegexWithContentMarkers(t *testing.T) {
	f, err := Compile(Options{
		Name:      "pre",
		PreRegex:  `^PREFIX <F-CONTENT>.+</F-CONTENT>$`,
		FailRegex: []string{`^bad from <HOST>$`},
		UsedNS:    "no",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Match("PREFIX bad from 198.51.100.2", time.Now()); !ok {
		t.Fatal("expected prefixed match")
	}
}

func TestCompileErrors(t *testing.T) {
	for _, opts := range []Options{
		{Name: "empty"},
		{Name: "nohost", FailRegex: []string{`^bad$`}},
		{Name: "invalid", FailRegex: []string{`[`}},
		{Name: "pre", PreRegex: `[`, FailRegex: []string{`^<HOST>$`}},
		{Name: "tag", FailRegex: []string{`^<F-BOGUS> <HOST>$`}},
		{Name: "content", FailRegex: []string{`^<F-CONTENT> <HOST>$`}},
	} {
		if _, err := Compile(opts); err == nil {
			t.Fatalf("%s: expected error", opts.Name)
		}
	}
}

func TestFilterAccessorsAndStats(t *testing.T) {
	f, err := Compile(Options{
		Name:        "stats",
		FailRegex:   []string{`^bad from <HOST>$`},
		IgnoreRegex: []string{`from 192\.0\.2\.1$`},
		PreRegex:    `^PREFIX <F-CONTENT>.+</F-CONTENT>$`,
		MaxLines:    5,
		UsedNS:      "no",
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.Name() != "stats" || f.MaxLines() != 5 || f.UsedNS() != "no" {
		t.Fatalf("accessors: %q %d %q", f.Name(), f.MaxLines(), f.UsedNS())
	}
	now := time.Now()
	if _, ok := f.Match("PREFIX bad from 203.0.113.1", now); !ok {
		t.Fatal("expected match")
	}
	if _, ok := f.Match("PREFIX bad from 192.0.2.1", now); ok {
		t.Fatal("expected ignore")
	}
	m, i := f.Stats()
	if m != 1 || i != 1 {
		t.Fatalf("stats = %d/%d", m, i)
	}
	if len(f.Warnings()) != 0 {
		t.Fatalf("warnings = %#v", f.Warnings())
	}
}

func TestPrefRegexWithoutContentMarkers(t *testing.T) {
	f, err := Compile(Options{
		Name:      "pre",
		PreRegex:  `^PREFIX .*$`,
		FailRegex: []string{`^bad from <HOST>$`},
		UsedNS:    "no",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Match("PREFIX bad from 203.0.113.1", time.Now()); ok {
		t.Fatal("line should not match without F-CONTENT")
	}
}

func TestDatePatternsMore(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.Local)
	cases := []struct {
		pattern string
		line    string
		want    time.Time
	}{
		{"%Y-%m-%d %H:%M:%S", "2024-03-04 05:06:07 hello", time.Date(2024, 3, 4, 5, 6, 7, 0, time.Local)},
		{"%b %e %H:%M:%S", "Mar  4 05:06:07 hello", time.Date(2026, 3, 4, 5, 6, 7, 0, time.Local)},
		{"%s", "1709528767 hello", time.Unix(1709528767, 0).In(time.Local)},
		{"%Y-%m-%dT%H:%M:%S%z | %Y/%m/%d", "2024/03/04 hello", time.Date(2024, 3, 4, 0, 0, 0, 0, time.Local)},
	}
	for _, tc := range cases {
		p, warns, err := newDateParser(tc.pattern)
		if err != nil {
			t.Fatalf("%s: %v (warnings %v)", tc.pattern, err, warns)
		}
		got, ok := parseLogTime(tc.line, p, now)
		if !ok || !got.Equal(tc.want) {
			t.Fatalf("pattern %q: got %v, want %v", tc.pattern, got, tc.want)
		}
	}
	if _, _, err := newDateParser("%Q"); err == nil {
		t.Fatal("expected unsupported directive error")
	}
	if _, ok := parseEpochText("not-a-number"); ok {
		t.Fatal("invalid epoch parsed")
	}
	for _, tc := range []struct {
		in   string
		want bool
	}{
		{"1709528767", true},
		{"1709528767000", true},
		{"1709528767.5", true},
		{"1709528767e3", true},
		{"-1", true},
		{"", false},
	} {
		if _, ok := parseEpochText(tc.in); ok != tc.want {
			t.Fatalf("epoch %q = %v, want %v", tc.in, ok, tc.want)
		}
	}
}

func TestExpandRegexTokens(t *testing.T) {
	for _, raw := range []string{
		`^<HOST>$`,
		`^<F-HOST>$`,
		`^<ADDR>$`,
		`^<IP4>$`,
		`^<IP6>$`,
		`^<SUBNET>$`,
		`^<USER>$`,
		`^<KNOWN> <MODERATE> <HARD> <INVALID> <HOST>$`,
		`^<F-NOFAIL><F-DEF><F-ALT><F-MLFID>x</F-MLFID><HOST>$`,
		`^<SKIPLINES><F-MLFGAINED><HOST>$`,
	} {
		expanded, used, err := expandRegex(raw, "no", false)
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		if strings.Contains(raw, "HOST") && (!used || !strings.Contains(expanded, "(?P<host>")) {
			t.Fatalf("%q: expanded=%q used=%v", raw, expanded, used)
		}
	}
	if expanded, _, err := expandRegex(`^<HOST`, "no", false); err != nil || !strings.Contains(expanded, "<HOST") {
		t.Fatalf("unclosed tag = %q, %v", expanded, err)
	}
	if _, _, err := expandRegex(`^<F-CONTENT><HOST>$`, "no", false); err == nil {
		t.Fatal("expected content error")
	}
	if _, _, err := expandRegex(`^<F-CONTENT><HOST></F-CONTENT>$`, "no", true); err != nil {
		t.Fatal(err)
	}
	if got := hostPattern("no"); strings.Contains(got, "A-Za-z") {
		t.Fatalf("usedns=no should not include hostnames: %s", got)
	}
	if got := hostPattern("warn"); !strings.Contains(got, "A-Za-z") {
		t.Fatalf("usedns=warn should include hostnames: %s", got)
	}
	if got := subnetPattern(); !strings.Contains(got, "/") {
		t.Fatalf("subnet = %s", got)
	}
	if !isTagName("F-USER") || isTagName("bad tag") || isTagName("") {
		t.Fatal("isTagName mismatch")
	}
}

func TestFilterDateFallback(t *testing.T) {
	f, err := Compile(Options{
		Name:        "date",
		FailRegex:   []string{`^.*bad <HOST>$`},
		DatePattern: "%Q",
		UsedNS:      "no",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Warnings()) == 0 {
		t.Fatal("expected datepattern warning")
	}
	m, ok := f.Match("2024-03-04T05:06:07Z bad 203.0.113.1", time.Now())
	if !ok || m.Time.IsZero() {
		t.Fatalf("fallback match = %#v %v", m, ok)
	}
}

func TestDateDirectiveBranches(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.Local)
	cases := []struct {
		pattern string
		line    string
		want    time.Time
	}{
		{"%y-%m-%d %I:%M:%S %p", "24-03-04 05:06:07 PM", time.Date(2024, 3, 4, 17, 6, 7, 0, time.Local)},
		{"%Y %j %H:%M:%S", "2024 064 05:06:07", time.Date(2024, 3, 4, 5, 6, 7, 0, time.Local)},
		{"%A %B %d %Y %H:%M:%S", "Monday March 4 2024 05:06:07", time.Date(2024, 3, 4, 5, 6, 7, 0, time.Local)},
		{"%a %b %e %H:%M:%S %Y", "Mon Mar  4 05:06:07 2024", time.Date(2024, 3, 4, 5, 6, 7, 0, time.Local)},
		{"%d/%m/%Y %H:%M:%S%z", "04/03/2024 05:06:07+0800", time.Date(2024, 3, 4, 5, 6, 7, 0, time.FixedZone("", 8*3600))},
		{"%Y-%m-%dT%H:%M:%S.%fZ", "2024-03-04T05:06:07.123456Z", time.Date(2024, 3, 4, 5, 6, 7, 123456000, time.Local)},
		{"%-m/%-d/%Y", "3/4/2024", time.Date(2024, 3, 4, 0, 0, 0, 0, time.Local)},
		{"%Y-%m-%d%n%H:%M:%S", "2024-03-04 05:06:07", time.Date(2024, 3, 4, 5, 6, 7, 0, time.Local)},
	}
	for _, tc := range cases {
		p, warns, err := newDateParser(tc.pattern)
		if err != nil {
			t.Fatalf("%s: %v (warnings %v)", tc.pattern, err, warns)
		}
		got, ok := parseLogTime(tc.line, p, now)
		if !ok || !got.Equal(tc.want) {
			t.Fatalf("pattern %q: got %v, want %v", tc.pattern, got, tc.want)
		}
	}
	for _, pattern := range []string{"%Q", "%", "%-", "plain text"} {
		if _, _, err := newDateParser(pattern); err == nil {
			t.Fatalf("%q should fail", pattern)
		}
	}
	if got := splitDateAlternatives("a(b|c)|d"); len(got) != 2 || got[0] != "a(b|c)" || got[1] != "d" {
		t.Fatalf("alternatives = %#v", got)
	}
}

func TestDateParserEdgeTimes(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.Local)
	p, _, err := newDateParser("%H:%M:%S")
	if err != nil {
		t.Fatal(err)
	}
	got, ok := parseLogTime("23:59:59", p, now)
	if !ok || !got.Equal(time.Date(2025, 12, 31, 23, 59, 59, 0, time.Local)) {
		t.Fatalf("time-only = %v, %v", got, ok)
	}
	p, _, err = newDateParser("%m-%d %H:%M:%S")
	if err != nil {
		t.Fatal(err)
	}
	got, ok = parseLogTime("12-31 23:59:59", p, now)
	if !ok || !got.Equal(time.Date(2025, 12, 31, 23, 59, 59, 0, time.Local)) {
		t.Fatalf("no-year = %v, %v", got, ok)
	}
	p, _, err = newDateParser("%Y-%m-%dT%H:%M:%S%Z")
	if err != nil {
		t.Fatal(err)
	}
	got, ok = parseLogTime("2024-03-04T05:06:07UTC", p, now)
	if !ok || got.IsZero() {
		t.Fatalf("zone = %v, %v", got, ok)
	}
	for _, tc := range []struct {
		in   string
		want time.Time
	}{
		{"1709528767.123456789", time.Unix(1709528767, 123456789)},
		{"1.7e9", time.Unix(1700000000, 0)},
	} {
		got, ok := parseEpochText(tc.in)
		if !ok || !got.Equal(tc.want) {
			t.Fatalf("epoch %q = %v, %v; want %v", tc.in, got, ok, tc.want)
		}
	}
	if _, ok := parseEpochText("not"); ok {
		t.Fatal("invalid epoch parsed")
	}
}

func TestDatePatterns(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.Local)
	cases := []struct {
		pattern string
		line    string
		want    time.Time
	}{
		{"{^LN-BEG}%Y-%m-%dT%H:%M:%S", "2024-03-04T05:06:07 hello", time.Date(2024, 3, 4, 5, 6, 7, 0, time.Local)},
		{"{^LN-BEG}%b %d %H:%M:%S", "Mar  4 05:06:07 hello", time.Date(2026, 3, 4, 5, 6, 7, 0, time.Local)},
	}
	for _, tc := range cases {
		p, warns, err := newDateParser(tc.pattern)
		if err != nil {
			t.Fatalf("%s: %v (warnings %v)", tc.pattern, err, warns)
		}
		got, ok := parseLogTime(tc.line, p, now)
		if !ok {
			t.Fatalf("no timestamp for %q", tc.line)
		}
		if !got.Equal(tc.want) {
			t.Fatalf("pattern %q: got %v, want %v", tc.pattern, got, tc.want)
		}
	}
}

func TestBuiltinDates(t *testing.T) {
	now := time.Date(2026, 11, 22, 12, 0, 0, 0, time.Local)
	cases := []struct {
		line string
		want time.Time
	}{
		{"2024-03-04T05:06:07Z hello", time.Date(2024, 3, 4, 5, 6, 7, 0, time.UTC)},
		{"2024-03-04 05:06:07.123 hello", time.Date(2024, 3, 4, 5, 6, 7, 123000000, time.Local)},
		{"Mar  4 05:06:07 host app: hello", time.Date(2026, 3, 4, 5, 6, 7, 0, time.Local)},
		{"04/Mar/2024:05:06:07 +0800 hello", time.Date(2024, 3, 4, 5, 6, 7, 0, time.FixedZone("", 8*3600))},
	}
	for _, tc := range cases {
		got, ok := parseLogTime(tc.line, nil, now)
		if !ok {
			t.Fatalf("no timestamp for %q", tc.line)
		}
		if !got.Equal(tc.want) {
			t.Fatalf("line %q: got %v, want %v", tc.line, got, tc.want)
		}
	}
}

func TestBuiltinISOOFFSET(t *testing.T) {
	got, ok := parseLogTime("2024-03-04T05:06:07+0800 hello", nil, time.Now())
	if !ok {
		t.Fatal("no timestamp")
	}
	want := time.Date(2024, 3, 4, 5, 6, 7, 0, time.FixedZone("", 8*3600))
	if !got.Equal(want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestUsedNSHostnamePolicy(t *testing.T) {
	line := "bad evil.example.com"
	yes, err := Compile(Options{Name: "dns", FailRegex: []string{`^bad <HOST>$`}, UsedNS: "yes"})
	if err != nil {
		t.Fatal(err)
	}
	if m, ok := yes.Match(line, time.Now()); !ok || m.Host != "evil.example.com" {
		t.Fatalf("yes: %#v %v", m, ok)
	}
	no, err := Compile(Options{Name: "nodns", FailRegex: []string{`^bad <HOST>$`}, UsedNS: "no"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := no.Match(line, time.Now()); ok {
		t.Fatal("usedns=no should not match a hostname")
	}
}
