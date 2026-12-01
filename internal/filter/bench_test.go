package filter_test

import (
	"bufio"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mengzhuo/autoban/internal/config"
	"github.com/mengzhuo/autoban/internal/filter"
)

var benchMatch filter.Match

func loadBenchFilter(b *testing.B, name string) *filter.Filter {
	b.Helper()
	spec, err := config.LoadFilter(name, []string{filepath.Join("..", "..", "config")}, nil)
	if err != nil {
		b.Fatal(err)
	}
	f, err := filter.Compile(filter.Options{
		Name:        spec.Name,
		FailRegex:   spec.FailRegex,
		IgnoreRegex: spec.IgnoreRegex,
		PreRegex:    spec.PreRegex,
		DatePattern: spec.DatePattern,
		MaxLines:    spec.MaxLines,
		UsedNS:      spec.UsedNS,
	})
	if err != nil {
		b.Fatal(err)
	}
	return f
}

func loadBenchLines(b *testing.B, path string) []string {
	b.Helper()
	file, err := os.Open(path)
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	var lines []string
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		b.Fatal(err)
	}
	if len(lines) == 0 {
		b.Fatal("fixture is empty")
	}
	return lines
}

func benchmarkFilter(b *testing.B, name, fixture string) {
	f := loadBenchFilter(b, name)
	lines := loadBenchLines(b, fixture)
	now := time.Date(2026, 1, 15, 3, 14, 5, 0, time.Local)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m, _ := f.Match(lines[i%len(lines)], now)
		benchMatch = m
	}
}

func BenchmarkFilterSSHD(b *testing.B) {
	benchmarkFilter(b, "sshd", filepath.Join("testdata", "ssh", "auth.log"))
}

func BenchmarkFilterCaddy(b *testing.B) {
	benchmarkFilter(b, "caddy-auth", filepath.Join("testdata", "caddy", "access.log"))
}

func BenchmarkFilterWordPress(b *testing.B) {
	benchmarkFilter(b, "wordpress", filepath.Join("testdata", "webapps", "wordpress.log"))
}

func benchmarkFilterLine(b *testing.B, name, line string) {
	f := loadBenchFilter(b, name)
	now := time.Date(2026, 1, 15, 3, 14, 5, 0, time.Local)
	if _, ok := f.Match(line, now); ok {
		b.Fatal("benchmark line unexpectedly matched")
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m, _ := f.Match(line, now)
		benchMatch = m
	}
}

// These benchmarks cover the common path: a line that the filter must reject.

func BenchmarkFilterCaddyNoMatch(b *testing.B) {
	benchmarkFilterLine(b, "caddy-auth", `{"level":"info","ts":1705304704.345678,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"203.0.113.62","remote_port":"54323","proto":"HTTP/1.1","method":"GET","host":"example.com","uri":"/","remote_addr":"203.0.113.62:54323"},"bytes_read":0,"user_id":"","duration":0.0001,"size":1234,"status":200}`)
}

func BenchmarkFilterWordPressNoMatch(b *testing.B) {
	benchmarkFilterLine(b, "wordpress", `{"level":"info","ts":1705305006.700000,"logger":"http.log.access.log0","msg":"handled request","request":{"remote_ip":"104.22.233.12","remote_port":"55007","proto":"HTTP/2.0","method":"POST","host":"example.com","uri":"/xmlrpc.php","headers":{"User-Agent":["Jetpack by WordPress.com"],"X-Forwarded-For":["198.51.100.216"]}},"bytes_read":689,"user_id":"","duration":0.016,"size":402,"status":200}`)
}

func BenchmarkFilterSSHDNoMatch(b *testing.B) {
	benchmarkFilterLine(b, "sshd", "Jan 15 03:14:02 web01 sshd[12356]: Accepted publickey for deploy from 203.0.113.10 port 43000 ssh2")
}
