package filter_test

import (
	"os"
	"testing"
	"time"
)

// Real-log benchmarks are opt-in because the log files are not part of the
// repository. Example:
//
//	AUTOBAN_BENCH_CADDY_LOG=/var/log/caddy/access.log \
//	AUTOBAN_BENCH_AUTH_LOG=/var/log/auth.log \
//	go test ./internal/filter -run '^$' -bench BenchmarkReal -benchmem
func benchmarkRealFilter(b *testing.B, name, env string) {
	b.Helper()
	path := os.Getenv(env)
	if path == "" {
		b.Skip(env + " is not set")
	}
	f := loadBenchFilter(b, name)
	lines := loadBenchLines(b, path)
	now := time.Date(2026, 1, 15, 3, 14, 5, 0, time.Local)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m, _ := f.Match(lines[i%len(lines)], now)
		benchMatch = m
	}
}

func BenchmarkRealCaddy(b *testing.B) {
	benchmarkRealFilter(b, "caddy-auth", "AUTOBAN_BENCH_CADDY_LOG")
}

func BenchmarkRealWordPress(b *testing.B) {
	benchmarkRealFilter(b, "wordpress", "AUTOBAN_BENCH_CADDY_LOG")
}

func BenchmarkRealSSHD(b *testing.B) {
	benchmarkRealFilter(b, "sshd", "AUTOBAN_BENCH_AUTH_LOG")
}
