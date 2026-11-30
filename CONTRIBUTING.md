# Contributing

Thanks for helping improve autoban.

## Development

Requirements:

- Go 1.22 or newer
- Linux for the daemon, file backend and nftables actions

Build and test:

```bash
make build
make test
make race
make cover
make vet
```

The end-to-end demo uses the `dummy` action and `/tmp/autoban*` paths:

```bash
make demo
```

## Code style

- Run `gofmt` before committing.
- Keep packages under `internal/` focused on one responsibility.
- Add package comments and Go-style doc comments for exported identifiers.
- Prefer the standard library; the daemon intentionally has no third-party runtime dependencies.

## Tests

- Unit tests should be deterministic and must not touch the host firewall.
- Use `dummy` actions and temporary directories in integration tests.
- Filter changes should include a sanitized fixture under `internal/filter/testdata/`.
- Coverage is measured for `./internal/...` and uploaded to Codecov in CI.

## Pull requests

- Keep each pull request focused on one change.
- Describe user-visible behavior, configuration changes and migration steps.
- Update `README.md`, `README_zh.md` and `docs/` when behavior or options change.
- Do not include generated binaries, packages or local databases.

## Releases

Release versions use semantic versioning tags in the form `vX.Y.Z`:

```bash
git tag -a v0.1.0 -m "autoban v0.1.0"
git push origin v0.1.0
```

## Security

Do not report security-sensitive issues in a public issue. Contact the maintainer privately instead.
