# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/); versioning: [SemVer](https://semver.org/).

## [Unreleased]

### Added
- **Native Linux edition** — a scriptable CLI (`sentinel_linux.py`) with the same five
  checks as the Windows GUI, built on a tested detector core (`sentinel_linux_core.py`)
  using `/proc`, `systemd`, `cron`, `journalctl`/`auth.log`, and `ip`.
- Linux packaging: `sentinel` launcher, `.desktop` entry, `install.sh`/`uninstall.sh`,
  and a `.deb` builder.
- Unit tests for the pure Linux parsers (`tests/test_linux_parsers.py`, 19 checks).
- First-ever README + SECURITY.md for the project (previously the only docs were an
  in-file docstring).

### Security
- **Fail-closed tool resolution.** On both platforms, system tools now resolve to an
  absolute path in a trusted directory and never fall back to a bare-name `PATH` lookup
  (defense-in-depth against `PATH` hijacking). See `SECURITY.md`.
