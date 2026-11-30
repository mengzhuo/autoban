// autoban-regex is an offline filter tester, modelled after fail2ban-regex.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/mengzhuo/autoban/internal/config"
	"github.com/mengzhuo/autoban/internal/filter"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("autoban-regex", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configFlag := fs.String("config", "", "comma-separated configuration directories")
	usedns := fs.String("usedns", "", "override usedns: yes, no, warn or raw")
	datepat := fs.String("datepattern", "", "override datepattern")
	mode := fs.String("mode", "", "filter mode (normal, aggressive, ddos, extra, ...)")
	verbose := fs.Bool("v", false, "print every matched line")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(stderr, "Usage: autoban-regex [options] <logfile|-> <filter|failregex>")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() < 2 {
		fs.Usage()
		return 2
	}
	logPath, filterArg := fs.Arg(0), fs.Arg(1)
	dirs := config.DefaultConfigDirs()
	if strings.TrimSpace(*configFlag) != "" {
		dirs = nil
		for _, p := range strings.Split(*configFlag, ",") {
			if p = strings.TrimSpace(p); p != "" {
				dirs = append(dirs, p)
			}
		}
	}

	filterExtra := map[string]string{}
	if *mode != "" {
		filterExtra["mode"] = *mode
	}
	fspec, err := config.LoadFilter(filterArg, dirs, filterExtra)
	if err != nil {
		if !looksLikeRegex(filterArg) {
			return fail(stderr, err)
		}
		fspec = &config.FilterSpec{Name: "inline", FailRegex: []string{filterArg}, MaxLines: 1}
	}
	policy := fspec.UsedNS
	if *usedns != "" {
		policy = *usedns
	}
	if policy == "" {
		policy = "no"
	}
	pattern := fspec.DatePattern
	if *datepat != "" {
		pattern = *datepat
	}
	f, err := filter.Compile(filter.Options{
		Name:        fspec.Name,
		FailRegex:   fspec.FailRegex,
		IgnoreRegex: fspec.IgnoreRegex,
		PreRegex:    fspec.PreRegex,
		DatePattern: pattern,
		MaxLines:    fspec.MaxLines,
		UsedNS:      policy,
	})
	if err != nil {
		return fail(stderr, err)
	}

	in := stdin
	if logPath != "-" {
		file, err := os.Open(logPath)
		if err != nil {
			return fail(stderr, err)
		}
		defer func() { _ = file.Close() }()
		in = file
	}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	total, matched := 0, 0
	hosts := make(map[string]int)
	now := time.Now()
	for scanner.Scan() {
		total++
		line := scanner.Text()
		m, ok := f.Match(line, now)
		if !ok {
			continue
		}
		matched++
		hosts[m.Host]++
		if *verbose {
			_, _ = fmt.Fprintf(stdout, "%s\t%s\t%s\n", m.Time.Local().Format("2006-01-02 15:04:05"), m.Host, line)
		}
	}
	if err := scanner.Err(); err != nil {
		return fail(stderr, err)
	}
	_, ignored := f.Stats()

	_, _ = fmt.Fprintf(stdout, "Lines: %d\n", total)
	_, _ = fmt.Fprintf(stdout, "Matched: %d\n", matched)
	_, _ = fmt.Fprintf(stdout, "Ignored (ignoreregex): %d\n", ignored)
	_, _ = fmt.Fprintf(stdout, "Unmatched: %d\n", int64(total)-int64(matched)-ignored)
	_, _ = fmt.Fprintf(stdout, "Hosts: %d\n", len(hosts))
	ips := make([]string, 0, len(hosts))
	for ip := range hosts {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool {
		if hosts[ips[i]] == hosts[ips[j]] {
			return ips[i] < ips[j]
		}
		return hosts[ips[i]] > hosts[ips[j]]
	})
	for _, ip := range ips {
		_, _ = fmt.Fprintf(stdout, "  %-40s %d\n", ip, hosts[ip])
	}
	for _, warning := range f.Warnings() {
		_, _ = fmt.Fprintf(stderr, "warning: %s\n", warning)
	}
	if matched == 0 {
		return 1
	}
	return 0
}

func looksLikeRegex(s string) bool {
	return strings.Contains(s, "<HOST>") || strings.ContainsAny(s, "^$[]()+*?\\|")
}

func fail(stderr io.Writer, err error) int {
	_, _ = fmt.Fprintf(stderr, "autoban-regex: %v\n", err)
	return 1
}
