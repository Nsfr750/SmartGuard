# Changelog

All notable changes to SmartGuard are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [1.4.0] - 2027-01-02

### Added

- SMART history export: `GET /api/history?serial=&format=csv|json&days=`
  and an "Export CSV" button in the UI
- Scheduled automatic self-tests per disk (`SG_SELFTEST_DAYS`,
  `SG_SELFTEST_KIND`; skipped while a test is running), tracked in the `t` table
- Expandable full SMART attribute table inside each disk card
  (attributes failing now are highlighted)
- Optional `config.json` in the data dir (or `SG_CONFIG`) to override score
  weights, level thresholds, temperature limits and wear points
- Auth rate limiting: IP lockout after `SG_MAXFAILS` failed logins
  for `SG_LOCKOUT` seconds (HTTP 429)
- 9 additional UI languages: de, fr, es, pt, ru, zh, ja, ar, he
  (with RTL support)
- Built-in help dialog explaining SMART data, score and levels
- Adaptive UI refresh (15 s after a change, backs off to 2 min when idle)
- Version number shown in the footer

## [1.3.0] - 2027-01-02

### Added

- Parallel disk scanning via `ThreadPoolExecutor` (`SG_WORKERS`, default 8)
- Recovery notification when a disk's level returns to good
- Alerts forwarded to syslog via `logger` (visible in ADM event log;
  ADM 4.2.7+ custom rules can match the `smartguard` keyword)
  and to a custom command (`SG_NOTIFY_CMD`)
- Optional HTTPS: `SG_CERT` + `SG_KEY` wrap the server socket in TLS

## [1.2.0] - 2027-01-02

### Added

- Alert notifications via webhook (`SG_WEBHOOK`) and/or SMTP (`SG_SMTP*`)
  when a disk's risk level worsens
- Environment variables: `SG_INTERVAL`, `SG_TEMP_HDD`, `SG_TEMP_SSD`
- Risk-score history sparkline and self-test progress percentage in the UI
- `unsafe_shutdowns` and `num_err_log_entries` (NVMe)
  in growing-counter detection
- Rotating log file `smartguard.log` in the data directory
- Security headers (`X-Content-Type-Options`, `X-Frame-Options`)
- SQLite index and WAL journal mode
- `version.py` as the SemVer source of truth, checked by `build.py`
- pytest test suite (`tests/`)

### Fixed

- Negative end-of-life estimate when wear is at or above 100%
- `/api/test` crashing when smartctl is missing or times out
- `/api/scan` blocking the HTTP request for the whole scan duration
- `/` returning 404 when called with a query string
- History mixing for disks sharing the same serial number (USB enclosures)
- "0.00 TB" and "n/d °C" shown for standby placeholders

## [1.1.0] - 2027-01-01

### Added

- Web UI language selector (Italian/English)
- Disk-type color badges (HDD/SSD/NVMe)
- Copyright footer

### Fixed

- Disk detection: more than 26 disks, standby placeholders,
  USB SAT bridges, duplicate serials

## [1.0.0] - 2026-12-30

- First release
