# SmartGuard

SMART monitoring and failure-risk estimation for HDD, SSD and NVMe drives on **ASUSTOR NAS** (ADM / App Central package).

Pure Python standard library — no external dependencies on the target besides `smartmontools`.

## Features

- Hourly background scan of all disks via `smartctl` (JSON output)
- Heuristic risk score (0–100) with human-readable reasons — not a probability
- Risk levels with color coding: good / warning / critical
- Disk-type badges: HDD (blue), SSD (purple), NVMe (magenta)
- SMART history in SQLite for trend detection (growing counters) and SSD wear-based end-of-life estimate
- Temperature history sparkline (last 48 readings)
- Short / extended SMART self-tests startable from the UI
- Standby-aware: sleeping disks are never woken up and stay visible as placeholders
- USB bridges handled via automatic `-d sat` retry; duplicate serials and >26 disks supported
- Bilingual web UI (Italian / English, auto-detected from the browser, persisted)
- HTTP Basic authentication; read-only CSRF-protected API

## Requirements

- ASUSTOR ADM ≥ 4.0
- Python 3
- smartmontools ≥ 7.0 (`smartctl` with `-j` JSON support)

## Build

```sh
python build.py
```

Produces `smartguard_<version>_any.apk` (APKG 2.0), installable from App Central → Manage → Manual install.

## Usage

Open `http://<nas-ip>:8787/` (or the app icon in ADM).

- **User:** `admin`
- **Password:** generated at first start, stored in `/usr/local/etc/smartguard/password`

Data (password + `history.db`) lives in `/usr/local/etc/smartguard/`.

### Environment variables

| Variable   | Default                      | Description           |
|------------|------------------------------|-----------------------|
| `SG_DATA`  | `/usr/local/etc/smartguard`  | Data directory        |
| `SG_PORT`  | `8787`                       | HTTP listen port      |

## Project structure

```text
smartguard/
├── build.py              # APKG 2.0 package builder (generates icon.png too)
├── app/
│   ├── server.py         # HTTP server, SMART scan loop, risk assessment, SQLite history
│   └── index.html        # Single-file web UI (IT/EN)
└── CONTROL/
    ├── config.json       # App Central manifest
    ├── start-stop.sh     # Service start/stop script
    ├── description.txt   # Package description
    ├── changelog.txt     # Package changelog
    └── icon.png          # Generated at build time
```

## API

| Method | Path         | Description                              |
|--------|--------------|------------------------------------------|
| GET    | `/api/disks` | Disk states, scores and last scan time   |
| POST   | `/api/scan`  | Force a rescan (header `X-SG: 1` needed) |
| POST   | `/api/test`  | `?kind=short\|long&serial=<s>` self-test |

## License

GPLv3 — © Copyright 2024-2027 [Nsfr750](https://www.tuxxle.org) - All rights reserved.
