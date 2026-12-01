# Changelog

All notable changes to autoban are documented in this file.

## v0.3.1 - 2026-12-01

### Performance

- Strip redundant leading `^.*` and trailing `.*$` from failregex and ignoreregex at compile time, allowing Go's regexp literal-prefix acceleration to reject non-matching lines.
- Add necessary-condition prefilters to the Caddy and WordPress JSON filters so ordinary access-log traffic is rejected before the full regex runs.
- Add bundled-filter benchmarks plus opt-in real-log benchmarks (`AUTOBAN_BENCH_CADDY_LOG`, `AUTOBAN_BENCH_AUTH_LOG`).

## v0.3.0 - 2026-12-01

### Added

- Native systemd support: `READY=1` and `STOPPING=1` notifications plus `WATCHDOG=1` keepalives. The unit files now use `Type=notify` with `WatchdogSec=30s`, so systemd restarts the daemon if it hangs.
- The watchdog only sends keepalives while all enabled jails report healthy, so a stopped or wedged jail also triggers a restart.

## v0.2.0 - 2026-11-30

### Changed

- Refactored the daemon and CLI entry points into testable `run` functions without changing command-line behavior.
- CI now runs the full test suite, including `cmd/...`, with atomic coverage and uploads the result to Codecov.
- Tightened assertions for engine build failures, jail action failures, status output and configuration parsing.

### Fixed

- Fixed unchecked CLI output errors reported by `errcheck`.
- Fixed a `staticcheck` nil-check warning in the configuration tests.

### Testing

- Added end-to-end tests for `autoban`: flag handling, configuration validation, startup errors and version output.
- Added command coverage for `autoban-ctl`: status, bans, failures, start/stop/restart, ban/unban, flush, get/set, reload, JSON output, exit codes and formatting helpers.
- Added tests for `autoban-regex`: inline and named filters, stdin, verbose output, `usedns`, `datepattern`, filter modes and error paths.
- Internal runtime packages report 90.39% line coverage on Codecov.

## v0.1.0 - 2026-11-30

First tagged release.

- Renamed the project from gojail to autoban.
- fail2ban-style `autoban.conf`, `jail.conf` / `.local`, `filter.d` and `action.d` configuration.
- 104 bundled filters, including Caddy and WordPress jails.
- nftables actions with the `autoban-*` table prefix, persistence, Unix control socket and runtime option changes.
- Prometheus `/metrics` and `/healthz` endpoints.
- Linear `bantime.multiplier` based on ban count, capped by `bantime.maxtime`.
- Debian and Alpine packages, systemd unit and OpenRC service.
