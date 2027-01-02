# SmartGuard

SMART monitoring and failure-risk estimation for HDD, SSD and NVMe
drives on **ASUSTOR NAS** (ADM / App Central package).

Pure Python standard library — no external dependencies on the target
besides `smartmontools`.

## Features

- Hourly background scan of all disks via `smartctl` (JSON output)
- Heuristic risk score (0–100) with human-readable reasons —
  not a probability
- Risk levels with color coding: good / warning / critical
- Disk-type badges: HDD (blue), SSD (purple), NVMe (magenta)
- SMART history in SQLite for trend detection (growing counters)
  and SSD wear-based end-of-life estimate
- Temperature and risk-score history sparklines (last 48 readings)
- Alert notifications via webhook and/or SMTP when a disk's risk level worsens
- Rotating log file in the data directory
- Short / extended SMART self-tests startable from the UI
- Standby-aware: sleeping disks are never woken up and stay visible
  as placeholders
- USB bridges handled via automatic `-d sat` retry; duplicate serials
  and >26 disks supported
- Web UI in 11 languages (it/en/de/fr/es/pt/ru/zh/ja/ar/he,
  auto-detected from the browser, persisted; RTL supported),
  with built-in help dialog
- HTTP Basic authentication; read-only CSRF-protected API

## Requirements

- ASUSTOR ADM ≥ 4.0
- Python 3
- smartmontools ≥ 7.0 (`smartctl` with `-j` JSON support)

## Build

```sh
python build.py
```

Produces `smartguard_<version>_any.apk` (APKG 2.0), installable
from App Central → Manage → Manual install.
The version lives in `version.py` and must match `CONTROL/config.json`.

## Tests

```sh
pytest tests/
```

## Usage

Open `http://<nas-ip>:8787/` (or the app icon in ADM).

- **User:** `admin`
- **Password:** generated at first start, stored in
  `/usr/local/etc/smartguard/password`

Data (password + `history.db`) lives in `/usr/local/etc/smartguard/`.

### Environment variables

| Variable           | Default                     | Description                                             |
|--------------------|-----------------------------|---------------------------------------------------------|
| `SG_DATA`          | `/usr/local/etc/smartguard` | Data directory                                          |
| `SG_PORT`          | `8787`                      | HTTP listen port                                        |
| `SG_INTERVAL`      | `3600`                      | Scan interval in seconds                                |
| `SG_TEMP_HDD`      | `50`                        | HDD high-temperature warning (°C)                       |
| `SG_TEMP_SSD`      | `70`                        | SSD/NVMe high-temperature warning (°C)                  |
| `SG_WEBHOOK`       | —                           | URL that receives a JSON POST on alerts                 |
| `SG_SMTP`          | —                           | SMTP server `host[:port]` for alerts                    |
| `SG_SMTP_TO`       | —                           | Alert recipient address                                 |
| `SG_SMTP_FROM`     | `smartguard@localhost`      | Alert sender address                                    |
| `SG_SMTP_USER`     | —                           | SMTP login user                                         |
| `SG_SMTP_PASS`     | —                           | SMTP login password                                     |
| `SG_SMTP_TLS`      | —                           | Set to `1` to enable STARTTLS                           |
| `SG_NOTIFY_CMD`    | —                           | Custom command; alert text is appended as last argument |
| `SG_WORKERS`       | `8`                         | Max disks queried in parallel                           |
| `SG_CERT`          | —                           | TLS certificate file (enables HTTPS)                    |
| `SG_KEY`           | —                           | TLS private key file (enables HTTPS)                    |
| `SG_SELFTEST_DAYS` | `0` (disabled)              | Automatic self-test every N days                        |
| `SG_SELFTEST_KIND` | `short`                     | Self-test type: `short` or `long`                       |
| `SG_MAXFAILS`      | `5`                         | Failed logins before IP lockout                         |
| `SG_LOCKOUT`       | `300`                       | Lockout duration in seconds                             |
| `SG_CONFIG`        | `$SG_DATA/config.json`      | Optional config file (see below)                        |

An optional `config.json` in the data directory overrides scoring defaults:

```json
{
  "weights": {"197": 35, "media_errors": 35, "growing": 20},
  "levels":  {"attenzione": 20, "critico": 60},
  "temp":    {"hdd": 50, "ssd": 70},
  "wear":    {"warn": 80, "crit": 100, "warn_pts": 20, "crit_pts": 40}
}
```

Alerts are sent once per disk when its risk level worsens
(e.g. good → warning → critical) and once when it returns to good.
On ADM they are also forwarded to syslog via `logger` (tag `smartguard`):
they appear in the system event log and can be matched by
ADM 4.2.7+ notification custom rules.

## Project structure

```text
smartguard/
├── build.py              # APKG 2.0 package builder (generates icon.png too)
├── version.py            # Package version (SemVer)
├── app/
│   ├── server.py         # HTTP server, SMART scan loop, risk assessment, SQLite history
│   └── index.html        # Single-file web UI (IT/EN)
├── tests/
│   └── test_server.py    # pytest unit tests with smartctl fixtures
└── CONTROL/
    ├── config.json       # App Central manifest
    ├── start-stop.sh     # Service start/stop script
    ├── description.txt   # Package description
    ├── changelog.txt     # Package changelog
    └── icon.png          # Generated at build time
```

## API

| Method | Path           | Description                                           |
|--------|----------------|-------------------------------------------------------|
| GET    | `/api/disks`   | Disk states, scores and last scan time                |
| GET    | `/api/history` | History export (`serial`, `format=json\|csv`, `days`) |
| POST   | `/api/scan`    | Force a rescan (header `X-SG: 1` needed)              |
| POST   | `/api/test`    | `?kind=short\|long&serial=<s>` self-test              |

## License

GPLv3 — © Copyright 2024-2027 [Nsfr750](https://www.tuxxle.org) -
All rights reserved.
