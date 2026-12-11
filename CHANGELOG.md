# Changelog

All notable changes to ARGUS are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-11

### Added

- Non-interactive CLI: `--scan`, `--target`, `--json`, `--quiet`, `--output`,
  `--yes`, `--dry-run`, `--verbose`, `--no-animation`, `--threads`, `--timeout`.
- Real SOCKS4/SOCKS5 transport without third-party dependencies, including
  username/password authentication and proxy health checks.
- Central rotating logger (`~/.argus/argus.log`) with credential redaction.
- `arguskit.runtime.AppContext` for isolated profiles in one process.
- Scoped, TTL-limited DNS and per-host rate-limit caches.
- Typed package marker (`py.typed`), CI matrix for Linux, Windows and macOS,
  ruff, mypy, bandit, coverage gate and wheel/sdist builds.
- License, security policy, contributing guide and changelog.

### Changed

- Default proxy mode is fail-closed: when proxies are enabled and the pool is
  empty, requests are skipped with a clear error instead of leaking direct.
- HTTP requests honour `Retry-After`, add jittered backoff and share a per-thread
  cookie jar.
- Settings, proxies and config files are written atomically; credential files use
  owner-only permissions on POSIX.
- `ui.clear()` uses ANSI escapes instead of spawning `cls`/`clear`.
- Tests are split by topic under `tests/` and no longer write to the real home.

### Fixed

- `DEFAULT_CONFIG["history"]` was shared between loads.
- `KeyError: 'proto'` when loading legacy proxy entries.
- Phone numbers with a `+90` prefix were reported as unknown.
- HTML entities were escaped instead of unescaped in the utilities menu.
- Colour could not be re-enabled after being disabled.
- Workspace names could escape the workspace root with `..`.
- `is_domain("john.doe")` returned `True`; TLD validation now requires a known
  suffix.
- crt.sh results matched look-alike suffixes such as `evil-example.com`.
- EXIF rational values were reported as tuples instead of numbers.
- Hung external tools could freeze the console; `stream()` now kills on timeout.
- Unexpected module exceptions no longer tear down the interactive menu.
