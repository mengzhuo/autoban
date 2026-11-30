package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestINIParsingInterpolationAndIncludes(t *testing.T) {
	dir := t.TempDir()
	inc := filepath.Join(dir, "inc.conf")
	if err := os.WriteFile(inc, []byte("[DEFAULT]\nbase = included\nfoo = from-include\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(dir, "jail.local")
	text := `[INCLUDES]
before = inc.conf

[DEFAULT]
foo = bar
list = one
       two
       three
quote = a%%b

[demo]
enabled = true
name = %(__name__)s
value = %(foo)s/%(base)s
`
	if err := os.WriteFile(main, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	c := New()
	if err := c.LoadFile(main); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Resolve("demo", "name", map[string]string{"__name__": "demo"}); err != nil || v != "demo" {
		t.Fatalf("name = %q, %v", v, err)
	}
	if v, err := c.Resolve("demo", "value", map[string]string{"__name__": "demo"}); err != nil || v != "bar/included" {
		t.Fatalf("value = %q, %v", v, err)
	}
	if v, ok := c.Raw("DEFAULT", "list"); !ok || v != "one\ntwo\nthree" {
		t.Fatalf("list = %q", v)
	}
	if v, err := c.Resolve("DEFAULT", "quote", nil); err != nil || v != "a%b" {
		t.Fatalf("quote = %q, %v", v, err)
	}
}

func TestInterpolationCycle(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.conf")
	if err := os.WriteFile(p, []byte("[DEFAULT]\na = %(b)s\nb = %(a)s\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := New()
	if err := c.LoadFile(p); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Resolve("DEFAULT", "a", nil); err == nil {
		t.Fatal("expected cycle error")
	}
}

func TestParseDuration(t *testing.T) {
	cases := map[string]time.Duration{
		"10":    10 * time.Second,
		"-1":    -time.Second,
		"30s":   30 * time.Second,
		"10m":   10 * time.Minute,
		"1h30m": 90 * time.Minute,
		"2d":    48 * time.Hour,
		"1w":    7 * 24 * time.Hour,
		"1mo":   30 * 24 * time.Hour,
		"1y":    365 * 24 * time.Hour,
		"1.5h":  90 * time.Minute,
	}
	for in, want := range cases {
		got, err := ParseDuration(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if got != want {
			t.Fatalf("%q = %v, want %v", in, got, want)
		}
	}
	if _, err := ParseDuration("nope"); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseActionRefs(t *testing.T) {
	refs, err := ParseActionRefs(`iptables-multiport[name=sshd, port="ssh,http"]` + "\n" + `sendmail[name=sshd, dest=admin@example.com]`)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 2 {
		t.Fatalf("got %d refs", len(refs))
	}
	if refs[0].Name != "iptables-multiport" || refs[0].Params["port"] != "ssh,http" || refs[0].Params["name"] != "sshd" {
		t.Fatalf("ref0 = %#v", refs[0])
	}
	if refs[1].Params["dest"] != "admin@example.com" {
		t.Fatalf("ref1 = %#v", refs[1])
	}
}

func TestParseDurationValues(t *testing.T) {
	cases := map[string]time.Duration{
		"600":   600 * time.Second,
		"1h30m": 90 * time.Minute,
		"2d":    48 * time.Hour,
		"1w":    7 * 24 * time.Hour,
		"1mo":   30 * 24 * time.Hour,
		"1y":    365 * 24 * time.Hour,
		"-1":    -time.Second,
		"+2m":   2 * time.Minute,
		"1.5s":  1500 * time.Millisecond,
	}
	for in, want := range cases {
		got, err := ParseDuration(in)
		if err != nil || got != want {
			t.Fatalf("%q = %s, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"", "x", "1x", "1h30"} {
		if _, err := ParseDuration(in); err == nil {
			t.Fatalf("%q should be invalid", in)
		}
	}
	if got, err := ParseDurationSeconds("1h30m"); err != nil || got != 5400 {
		t.Fatalf("seconds = %d, %v", got, err)
	}
	if got := FormatDuration(90 * time.Minute); got != "1h30m0s" {
		t.Fatalf("format = %q", got)
	}
	if got := FormatDuration(-time.Minute); got != "-1m0s" {
		t.Fatalf("negative format = %q", got)
	}
	if got := FormatDuration(0); got != "0s" {
		t.Fatalf("zero format = %q", got)
	}
	for _, tc := range []struct {
		in   string
		want time.Duration
	}{
		{"1.5d", 36 * time.Hour},
		{"1mo2d", 32 * 24 * time.Hour},
		{"1.5s2m", 121500 * time.Millisecond},
		{"0", 0},
		{"-0", 0},
	} {
		got, err := ParseDuration(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("%q = %s, %v; want %s", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{"1.2.3d", "9" + strings.Repeat("9", 307) + "y"} {
		if _, err := ParseDuration(in); err == nil {
			t.Fatalf("%q should fail", in)
		}
	}
	if _, err := ParseDuration("1e999"); err == nil {
		t.Fatal("expected overflow error")
	}
	if _, err := ParseDurationSeconds("bad"); err == nil {
		t.Fatal("expected duration seconds error")
	}
	for _, tc := range []struct {
		in   string
		want int
	}{
		{`a="x,y"`, 1},
		{`a\=b`, -1},
		{`a'x=y'=z`, 6},
		{`"a=b`, -1},
	} {
		if got := indexUnquoted(tc.in, '='); got != tc.want {
			t.Fatalf("indexUnquoted(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
	if got, err := unquoteValue(`"unterminated`); err != nil || got != `"unterminated` {
		t.Fatalf("unterminated = %q, %v", got, err)
	}
	if got, err := unquoteValue(`'trailing\\'`); err != nil || got != `trailing\` {
		t.Fatalf("trailing slash = %q, %v", got, err)
	}
}

func TestINIErrorsAndSyntax(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name string
		text string
	}{
		{"bad-section", "[x\n"},
		{"missing-sep", "[x]\nkey\n"},
		{"empty-key", "[x]\n=value\n"},
		{"empty-section", "[]\n"},
	} {
		path := filepath.Join(dir, tc.name+".conf")
		if err := os.WriteFile(path, []byte(tc.text), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := New().LoadFile(path); err == nil {
			t.Fatalf("%s: expected parse error", tc.name)
		}
	}

	path := filepath.Join(dir, "ok.conf")
	if err := os.WriteFile(path, []byte("\ufeff[x]\nkey: value\n; comment\n# comment\n  more\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := New()
	if err := c.LoadFile(path); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Resolve("x", "key", nil); err != nil || v != "value\nmore" {
		t.Fatalf("value = %q, %v", v, err)
	}
}

func TestInterpolationAndIncludeCycles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cycle.conf")
	if err := os.WriteFile(path, []byte("[x]\na = %(b)s\nb = %(a)s\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := New()
	if err := c.LoadFile(path); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Resolve("x", "a", nil); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("interpolation cycle error = %v", err)
	}

	a := filepath.Join(dir, "a.conf")
	b := filepath.Join(dir, "b.conf")
	if err := os.WriteFile(a, []byte("[INCLUDES]\nbefore = b.conf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("[INCLUDES]\nbefore = a.conf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := New().LoadFile(a); err == nil || !strings.Contains(err.Error(), "include cycle") {
		t.Fatalf("include cycle error = %v", err)
	}
}

func TestLoadFilterAndActionSpecs(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "filter.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "action.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	filterText := `[Definition]
failregex = ^bad <HOST>$
ignoreregex = ^ignore
prefregex = ^PREFIX <F-CONTENT>.+</F-CONTENT>$
datepattern = %Y-%m-%d %H:%M:%S
maxlines = 3
usedns = no
ignorecommand = exit 1

[Init]
suffix = [a-z]+
`
	if err := os.WriteFile(filepath.Join(dir, "filter.d", "demo.conf"), []byte(filterText), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, err := LoadFilter("demo", []string{dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs.FailRegex) != 1 || len(fs.IgnoreRegex) != 1 || fs.MaxLines != 3 || fs.UsedNS != "no" || fs.IgnoreCommand != "exit 1" || fs.DatePattern == "" {
		t.Fatalf("filter = %#v", fs)
	}
	actionText := `[Definition]
actioncheck = true
actionstart = true
actionstop = true
actionban = echo <ip>
actionunban = true
actionflush = true
actionreload = true
timeout = 5s

[Init]
name = demo
`
	if err := os.WriteFile(filepath.Join(dir, "action.d", "demo.conf"), []byte(actionText), 0o644); err != nil {
		t.Fatal(err)
	}
	as, err := LoadAction(ActionRef{Name: "demo", Params: map[string]string{"name": "override"}}, []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if as.Timeout != 5*time.Second || as.Params["name"] != "override" || as.Ban == "" || as.Flush == "" || as.Reload == "" {
		t.Fatalf("action = %#v", as)
	}
}

func TestLoadGlobalFallback(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "fail2ban.conf"), []byte("[Definition]\nsocket = /tmp/fallback.sock\nloglevel = DEBUG\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	g, err := LoadGlobal([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if g.Socket != "/tmp/fallback.sock" || g.LogLevel != "DEBUG" {
		t.Fatalf("global = %#v", g)
	}
	empty := t.TempDir()
	g, err = LoadGlobal([]string{empty})
	if err != nil {
		t.Fatal(err)
	}
	if g.Socket == "" || g.DBFile == "" || g.MetricsAddr != "" {
		t.Fatalf("defaults = %#v", g)
	}
}

func TestConfigInterpolationErrors(t *testing.T) {
	for _, key := range []string{
		"loglevel", "logtarget", "socket", "pidfile", "dbfile", "metrics",
		"socketmode", "dbpurgeage", "pollinterval",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "autoban.conf"), []byte("[Definition]\n"+key+" = %(missing)s\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadGlobal([]string{dir}); err == nil {
			t.Fatalf("%s should fail", key)
		}
	}
	for _, key := range []string{
		"enabled", "filter", "logpath", "backend", "maxretry", "findtime", "bantime",
		"ignoreip", "usedns", "ignorecommand", "maxlines", "bantime.increment",
		"bantime.factor", "bantime.multiplier", "bantime.maxtime", "bantime.rndtime",
		"pollinterval", "datepattern", "action",
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "jail.local"), []byte("[x]\n"+key+" = %(missing)s\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadJails([]string{dir}, time.Second); err == nil {
			t.Fatalf("%s should fail", key)
		}
	}
}

func TestLoadGlobalFileErrors(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "autoban.conf"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadGlobal([]string{dir}); err == nil {
		t.Fatal("expected autoban.conf read error")
	}
	dir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "fail2ban.conf"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadGlobal([]string{dir}); err == nil {
		t.Fatal("expected fail2ban.conf read error")
	}
	dir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "jail.local"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadJails([]string{dir}, time.Second); err == nil {
		t.Fatal("expected jail.local read error")
	}
}

func TestLoadFilterAndActionInterpolationErrors(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "filter.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "action.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	filterKeys := []string{"failregex", "ignoreregex", "prefregex", "datepattern", "maxlines", "usedns", "ignorecommand"}
	for _, key := range filterKeys {
		text := "[Definition]\nfailregex = ^x <HOST>$\n" + key + " = %(missing)s\n"
		if err := os.WriteFile(filepath.Join(dir, "filter.d", "demo.conf"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadFilter("demo", []string{dir}, nil); err == nil {
			t.Fatalf("filter %s should fail", key)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "filter.d", "demo.conf"), []byte("[Definition]\nfailregex = ^x <HOST>$\n[Init]\na = %(missing)s\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFilter("demo", []string{dir}, nil); err == nil {
		t.Fatal("filter Init should fail")
	}
	if err := os.WriteFile(filepath.Join(dir, "filter.d", "demo.conf"), []byte("[Definition]\nmode = %(missing)s\nfailregex = ^x <HOST>$\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFilter("demo", []string{dir}, nil); err == nil {
		t.Fatal("filter mode should fail")
	}

	actionKeys := []string{"actioncheck", "actionstart", "actionstop", "actionban", "actionunban", "actionflush", "actionreload", "timeout"}
	for _, key := range actionKeys {
		text := "[Definition]\nactionban = true\n" + key + " = %(missing)s\n"
		if err := os.WriteFile(filepath.Join(dir, "action.d", "demo.conf"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadAction(ActionRef{Name: "demo"}, []string{dir}); err == nil {
			t.Fatalf("action %s should fail", key)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "action.d", "demo.conf"), []byte("[Definition]\nactionban = true\n[Init]\na = %(missing)s\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAction(ActionRef{Name: "demo"}, []string{dir}); err == nil {
		t.Fatal("action Init should fail")
	}
}

func TestConfigINIMethodEdges(t *testing.T) {
	dir := t.TempDir()
	c := New()
	if _, ok := c.RawSection("missing"); ok {
		t.Fatal("RawSection missing should report false")
	}
	if got := c.RawKeys("missing"); got != nil {
		t.Fatalf("RawKeys = %#v", got)
	}
	if _, err := c.Resolve("missing", "x", nil); err == nil {
		t.Fatal("expected missing section resolve error")
	}
	if m, err := c.SectionMap("missing", nil); err != nil || len(m) != 0 {
		t.Fatalf("SectionMap = %#v, %v", m, err)
	}
	if _, err := c.LoadOptional(dir); err == nil {
		t.Fatal("LoadOptional directory should fail")
	}
	include := filepath.Join(dir, "include.conf")
	if err := os.WriteFile(include, []byte("[INCLUDES]\nbefore = missing-*.conf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := New().LoadFile(include); err == nil {
		t.Fatal("expected include no-match error")
	}
	if err := os.WriteFile(include, []byte("[INCLUDES]\nbefore = [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := New().LoadFile(include); err == nil {
		t.Fatal("expected invalid include glob error")
	}
}

func TestConfigCollectionMethods(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.conf")
	b := filepath.Join(dir, "b.conf")
	if err := os.WriteFile(a, []byte("[x]\na = 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("[y]\nb = 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := New()
	if ok, err := c.LoadOptional(a); !ok || err != nil {
		t.Fatalf("LoadOptional = %v, %v", ok, err)
	}
	if !c.HasSection("x") || c.HasSection("missing") {
		t.Fatal("HasSection mismatch")
	}
	if files := c.Files(); len(files) != 1 || files[0] != a {
		t.Fatalf("files = %#v", files)
	}
	if keys := c.RawKeys("x"); len(keys) != 1 || keys[0] != "a" {
		t.Fatalf("keys = %#v", keys)
	}
	if m, err := c.SectionMap("x", nil); err != nil || m["a"] != "1" {
		t.Fatalf("map = %#v, %v", m, err)
	}
	other := New()
	if err := other.LoadFile(b); err != nil {
		t.Fatal(err)
	}
	c.Merge(other)
	if !c.HasSection("y") || len(c.Files()) != 2 {
		t.Fatalf("merged = %#v", c.Files())
	}
	if ok, err := c.LoadOptional(filepath.Join(dir, "missing")); ok || err != nil {
		t.Fatalf("missing optional = %v, %v", ok, err)
	}
}

func TestDefaultConfigDirs(t *testing.T) {
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "autoban.conf"), []byte("[Definition]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(old) }()
	if got := DefaultConfigDirs(); len(got) != 1 || got[0] != "config" {
		t.Fatalf("dirs = %#v", got)
	}
}

func TestHelperFunctions(t *testing.T) {
	if got := splitList("a b\nc\r\nd"); len(got) != 4 || got[3] != "d" {
		t.Fatalf("splitList = %#v", got)
	}
	if got := splitIgnoreIPs("1.2.3.4, 5.6.7.8\n::1"); len(got) != 3 {
		t.Fatalf("splitIgnoreIPs = %#v", got)
	}
	if got := splitNonEmptyLines("a\n\n b \r\n"); len(got) != 2 || got[1] != "b" {
		t.Fatalf("splitNonEmptyLines = %#v", got)
	}
	if !parseBool("yes", false) || parseBool("no", true) || !parseBool("junk", true) {
		t.Fatal("parseBool mismatch")
	}
	if got := splitTopLevelActions(`a[x="1,2"], b`); len(got) != 2 || got[1] != " b" {
		t.Fatalf("actions = %#v", got)
	}
	if got := splitTopLevel("a,b(c,d)", ','); len(got) != 2 {
		t.Fatalf("splitTopLevel = %#v", got)
	}
	if got := indexUnquoted(`a="x,y"`, '='); got != 1 {
		t.Fatalf("indexUnquoted = %d", got)
	}
	if got, err := unquoteValue(`"a\"b"`); err != nil || got != `a"b` {
		t.Fatalf("unquote = %q, %v", got, err)
	}
	if got, err := unquoteValue(`'a\\b'`); err != nil || got != `a\b` {
		t.Fatalf("unquote slash = %q, %v", got, err)
	}
	if got, err := unquoteValue("plain"); err != nil || got != "plain" {
		t.Fatalf("unquote plain = %q, %v", got, err)
	}
}

func TestResolveJailAllOptions(t *testing.T) {
	dir := t.TempDir()
	text := `[DEFAULT]
ignoreip = 127.0.0.1/8 ::1
maxretry = 5
findtime = 10m
bantime = 10m
backend = polling
usedns = no
maxlines = 1
bantime.increment = true
bantime.factor = 2
bantime.multiplier = 0
bantime.maxtime = 0
bantime.rndtime = 0
pollinterval = 1s

[demo]
enabled = true
filter = demo[mode=aggressive, x=1]
logpath = /tmp/a.log /tmp/b.log
backend = polling
maxretry = 4
findtime = 2m
bantime = 3m
ignoreip = 192.0.2.1, 10.0.0.0/8
usedns = warn
ignorecommand = exit 0
maxlines = 3
bantime.increment = true
bantime.factor = 1.5
bantime.multiplier = 10s
bantime.maxtime = 2h
bantime.rndtime = 5s
pollinterval = 2s
datepattern = %Y-%m-%d
action = dummy[name=demo]
`
	if err := os.WriteFile(filepath.Join(dir, "jail.local"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	specs, err := LoadJails([]string{dir}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 1 {
		t.Fatalf("specs = %#v", specs)
	}
	s := specs[0]
	if !s.Enabled || s.Filter != "demo" || s.FilterMode != "aggressive" || s.FilterParams["x"] != "1" ||
		len(s.LogPaths) != 2 || s.Backend != "polling" || s.MaxRetry != 4 || s.FindTime != 2*time.Minute ||
		s.BanTime != 3*time.Minute || s.UsedNS != "warn" || !s.UsedNSExplicit ||
		s.IgnoreCommand != "exit 0" || s.MaxLines != 3 || !s.BanTimeIncrement ||
		s.BanTimeFactor != 1.5 || s.BanTimeMultiplier != 10*time.Second ||
		s.BanTimeMax != 2*time.Hour || s.BanTimeRnd != 5*time.Second ||
		s.PollInterval != 2*time.Second || s.DatePattern != "%Y-%m-%d" ||
		len(s.ActionRefs) != 1 || s.ActionRefs[0].Name != "dummy" {
		t.Fatalf("spec = %#v", s)
	}
}

func TestLoadGlobalErrors(t *testing.T) {
	cases := []string{
		"socket = %(missing)s\n",
		"socketmode = not-octal\n",
		"dbpurgeage = bad\n",
		"pollinterval = bad\n",
		"pollinterval = 0\n",
	}
	for i, body := range cases {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "autoban.conf"), []byte("[Definition]\n"+body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadGlobal([]string{dir}); err == nil {
			t.Fatalf("case %d should fail", i)
		}
	}
}

func TestResolveJailErrors(t *testing.T) {
	cases := []string{
		"enabled = true\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nmaxretry = 0\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nmaxretry = bad\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nmaxlines = bad\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nbantime.factor = bad\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nbantime.multiplier = bad\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nfindtime = 0\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nfindtime = bad\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nbantime = 0\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nbantime = bad\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nusedns = bogus\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nmaxlines = 0\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nbantime.factor = 0\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nbantime.multiplier = -1\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nbantime.maxtime = -1\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nbantime.maxtime = bad\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nbantime.rndtime = -1\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\nbantime.rndtime = bad\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\npollinterval = 0\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = x\npollinterval = bad\n",
		"enabled = true\nfilter = [x]\nlogpath = /tmp/x\naction = x\n",
		"enabled = true\nfilter = x\nlogpath = /tmp/x\naction = [x]\n",
	}
	for i, body := range cases {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "jail.local"), []byte("[x]\n"+body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadJails([]string{dir}, time.Second); err == nil {
			t.Fatalf("case %d should fail", i)
		}
	}
}

func TestLoadFilterAndActionLocalOverrides(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "filter.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "action.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "filter.d", "demo.conf"), []byte("[Definition]\nfailregex = ^a <HOST>$\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "filter.d", "demo.local"), []byte("[Definition]\nfailregex = ^b <HOST>$\nmaxlines = 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, err := LoadFilter("demo", []string{dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs.FailRegex) != 1 || fs.FailRegex[0] != `^b <HOST>$` || fs.MaxLines != 2 {
		t.Fatalf("filter = %#v", fs)
	}
	if err := os.WriteFile(filepath.Join(dir, "action.d", "demo.conf"), []byte("[Definition]\nactionban = echo base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "action.d", "demo.local"), []byte("[Definition]\nactionban = echo local\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	as, err := LoadAction(ActionRef{Name: "demo"}, []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if as.Ban != "echo local" {
		t.Fatalf("action = %#v", as)
	}
	if _, err := LoadFilter(filepath.Join(dir, "missing.conf"), nil, nil); err == nil {
		t.Fatal("expected missing explicit filter error")
	}
	if _, err := LoadAction(ActionRef{Name: filepath.Join(dir, "missing.conf")}, nil); err == nil {
		t.Fatal("expected missing explicit action error")
	}
}

func TestLoadFilterAndActionExplicitPaths(t *testing.T) {
	dir := t.TempDir()
	filterPath := filepath.Join(dir, "custom-filter.conf")
	if err := os.WriteFile(filterPath, []byte("[Definition]\nfailregex = ^x <HOST>$\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fs, err := LoadFilter(filterPath, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs.FailRegex) != 1 {
		t.Fatalf("filter = %#v", fs)
	}

	actionPath := filepath.Join(dir, "custom-action.conf")
	if err := os.WriteFile(actionPath, []byte("[Definition]\nactionban = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	as, err := LoadAction(ActionRef{Name: actionPath}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if as.Ban != "true" {
		t.Fatalf("action = %#v", as)
	}

	if err := os.WriteFile(actionPath, []byte("[Definition]\nactionstart = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAction(ActionRef{Name: actionPath}, nil); err == nil {
		t.Fatal("expected actionban error")
	}
	if err := os.WriteFile(filterPath, []byte("[Definition]\nignoreregex = x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFilter(filterPath, nil, nil); err == nil {
		t.Fatal("expected failregex error")
	}
	if err := os.WriteFile(filterPath, []byte("[Definition]\nfailregex = ^x <HOST>$\nmaxlines = 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFilter(filterPath, nil, nil); err == nil {
		t.Fatal("expected maxlines error")
	}
	if err := os.WriteFile(actionPath, []byte("[Definition]\nactionban = true\ntimeout = 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAction(ActionRef{Name: actionPath}, nil); err == nil {
		t.Fatal("expected timeout error")
	}
	if err := os.WriteFile(actionPath, []byte("[Definition]\nactionban = %(missing)s\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAction(ActionRef{Name: actionPath}, nil); err == nil {
		t.Fatal("expected interpolation error")
	}
}

func TestLoadFilterAndActionErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadFilter("missing", []string{dir}, nil); err == nil {
		t.Fatal("expected missing filter error")
	}
	if _, err := LoadAction(ActionRef{Name: "missing"}, []string{dir}); err == nil {
		t.Fatal("expected missing action error")
	}
	if _, err := LoadFilter("", []string{dir}, nil); err == nil {
		t.Fatal("expected empty filter error")
	}
	if _, err := LoadAction(ActionRef{}, []string{dir}); err == nil {
		t.Fatal("expected empty action error")
	}
}

func TestLoadJailsValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "jail.local")
	text := `[bad-maxretry]
enabled = true
filter = x
logpath = /tmp/x
action = dummy
maxretry = 0

[bad-usedns]
enabled = true
filter = x
logpath = /tmp/x
action = dummy
usedns = bogus
`
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadJails([]string{dir}, time.Second); err == nil {
		t.Fatal("expected validation error")
	}

	if err := os.WriteFile(path, []byte("[missing-filter]\nenabled = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadJails([]string{dir}, time.Second); err == nil {
		t.Fatal("expected missing filter logpath error")
	}
}

func TestParseActionRefErrors(t *testing.T) {
	for _, in := range []string{"x[a]", "x[a=b] trailing", "[a=b]", "x[a=b", "x[=b]"} {
		if _, err := ParseActionRefs(in); err == nil {
			t.Fatalf("%q should be invalid", in)
		}
	}
	refs, err := ParseActionRefs(`x[name="a,b", note='it\'s']`)
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0].Params["name"] != "a,b" || refs[0].Params["note"] != "it's" {
		t.Fatalf("refs = %#v", refs)
	}
}

func TestBanTimeMultiplier(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "jail.local")
	if err := os.WriteFile(path, []byte(`[DEFAULT]
bantime = 60s
bantime.multiplier = 10s

[demo]
enabled = false
`), 0o644); err != nil {
		t.Fatal(err)
	}
	specs, err := LoadJails([]string{dir}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 1 || specs[0].BanTime != 60*time.Second || specs[0].BanTimeMultiplier != 10*time.Second {
		t.Fatalf("specs = %#v", specs)
	}
}

func TestLoadSampleConfig(t *testing.T) {
	dir := filepath.Join("..", "..", "config")
	g, err := LoadGlobal([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(g.Socket, "autoban.sock") {
		t.Fatalf("socket = %q", g.Socket)
	}
	if g.MetricsAddr != "127.0.0.1:9191" {
		t.Fatalf("metrics = %q", g.MetricsAddr)
	}
	specs, err := LoadJails([]string{dir}, g.PollInterval)
	if err != nil {
		t.Fatal(err)
	}
	if len(specs) != 5 {
		t.Fatalf("got %d jails", len(specs))
	}
	var sshd *JailSpec
	var wordpress *JailSpec
	for i := range specs {
		switch specs[i].Name {
		case "sshd":
			sshd = &specs[i]
		case "wordpress":
			wordpress = &specs[i]
		}
	}
	if sshd == nil {
		t.Fatal("sshd jail not found")
		return
	}
	if wordpress == nil || wordpress.Enabled || wordpress.Filter != "wordpress" {
		t.Fatalf("wordpress = %#v", wordpress)
	}
	if !sshd.Enabled || sshd.MaxRetry != 3 || sshd.BanTime != time.Hour {
		t.Fatalf("sshd = %#v", sshd)
	}
	if !sshd.BanTimeIncrement || sshd.BanTimeFactor != 2 {
		t.Fatalf("increment = %#v", sshd)
	}
	if len(sshd.ActionRefs) != 1 || sshd.ActionRefs[0].Name != "dummy" || sshd.ActionRefs[0].Params["name"] != "sshd" {
		t.Fatalf("actions = %#v", sshd.ActionRefs)
	}
	fs, err := LoadFilter("sshd", []string{dir}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs.FailRegex) < 5 {
		t.Fatalf("failregex count = %d", len(fs.FailRegex))
	}
	as, err := LoadAction(sshd.ActionRefs[0], []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if as.Params["logpath"] != "/tmp/autoban/actions.log" {
		t.Fatalf("action params = %#v", as.Params)
	}
	if !strings.Contains(as.Ban, "<ip>") {
		t.Fatalf("actionban = %q", as.Ban)
	}
}

func TestRawSectionDoesNotInheritDefault(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.conf")
	if err := os.WriteFile(p, []byte("[DEFAULT]\na=1\n[x]\nb=2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := New()
	if err := c.LoadFile(p); err != nil {
		t.Fatal(err)
	}
	m, _ := c.RawSection("x")
	if _, ok := m["a"]; ok {
		t.Fatalf("RawSection inherited DEFAULT: %#v", m)
	}
	if v, err := c.Resolve("x", "a", nil); err != nil || v != "1" {
		t.Fatalf("resolve fallback = %q, %v", v, err)
	}
}
