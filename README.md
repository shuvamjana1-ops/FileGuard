<div align="center">

# FileGuard — File Integrity Monitor

**Read-only SHA-256 file integrity monitoring built with Python 3.11+, SQLite, Streamlit, and a React + Express web console.**

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Cloudflare%20Workers-F38020?style=for-the-badge&logo=cloudflare&logoColor=white)](https://fileguard.shuvamjana1.workers.dev)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![React 19](https://img.shields.io/badge/React-19-087EA4?style=for-the-badge&logo=react&logoColor=white)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-Strict-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![SQLite](https://img.shields.io/badge/SQLite-Parameterized-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![SHA-256](https://img.shields.io/badge/Integrity-SHA--256%20Streaming-00B4D8?style=for-the-badge)](#security-architecture--honest-threat-model)

[Live Demo](#live-demo) · [Overview](#overview) · [How It Works](#how-it-works) · [Architecture](#architecture) · [Core Modules](#core-modules) · [Security](#security-architecture--honest-threat-model) · [API Reference](#web-api-reference) · [Project Structure](#project-structure) · [Quick Start](#quick-start)

</div>

---

## Live Demo

> [!IMPORTANT]
> **Try FileGuard online:** **[https://fileguard.shuvamjana1.workers.dev](https://fileguard.shuvamjana1.workers.dev)**

---

## Overview

**FileGuard** monitors authorized directories strictly **read-only** to detect unauthorized or unexpected file changes using cryptographic **SHA-256** hashes. It generates validated baseline manifests stored outside monitored folders, compares live directory states against trusted baselines, records scan metadata in an external **SQLite** audit log, and exports structured **JSON** and spreadsheet-safe **CSV** reports.

Both interfaces run directly against the same verified Python 3.11+ engine:

| Interface | Entry Point | Stack | Best For |
|---|---|---|---|
| **Interactive Web Console** | `server.ts` + `src/` | React 19, TypeScript, Tailwind CSS v4, Express, Vite | Real-time interactive monitoring, visual analytics, single-file hash inspection, and JSON/CSV export on port `3000` |
| **Streamlit Dashboard** | `app.py` | Streamlit, Plotly | Standalone pure-Python 9-page cybersecurity dashboard |

---

## How It Works

FileGuard follows a deterministic, four-stage defensive integrity workflow:

```text
  [1. Create Baseline]          [2. Run Read-Only Scan]          [3. Inspect Findings]          [4. Audit & Export]
  ────────────────────          ───────────────────────          ─────────────────────          ───────────────────
  Walk authorized dir  ──────▶  Re-hash live files in   ──────▶  Classify differences:  ──────▶ Persist metadata in
  in 64 KiB chunks &            64 KiB read-only chunks          • Modified (hash diff)         external SQLite DB &
  write atomic JSON             and compare against              • Added / Deleted              export JSON or safe
  manifest externally           validated baseline               • Unreadable / Symlink         CSV reports
```

### Change Classification

| Category | Meaning |
|---|---|
| **Unchanged** | File exists in both the baseline and current directory with an identical SHA-256 digest. |
| **Modified** | File path matches the baseline, but its SHA-256 hash has changed. |
| **Added** | File is present in the directory now, but was not recorded in the trusted baseline. |
| **Deleted** | File was recorded in the trusted baseline, but no longer exists in the directory. |
| **Unreadable** | Entry could not be opened/read (e.g., permission denied, I/O error, or non-regular file like a FIFO). Tracked separately so unreadable baseline files are never misreported as deleted. |
| **Skipped Symlink** | Symbolic link skipped by default (`FOLLOW_SYMLINKS_DEFAULT = False`) to prevent directory-escape or loop attacks. |

---

## Architecture

```mermaid
flowchart TB
    subgraph UI["User Interfaces"]
        WEB["React + TypeScript Web Console<br/>Top Utility Bar · Bottom Navigation Dock · Hash Routing"]
        ST["Streamlit + Plotly Dashboard<br/>app.py (9 Modular Pages)"]
    end

    subgraph API["Node.js / Express Layer (server.ts · Port 3000)"]
        SEC["Security Middleware<br/>Same-Origin Guard · Security Headers · 3 MiB JSON Cap · Concurrency Caps"]
        BRIDGE_CALL["Subprocess Bridge (shell: false)<br/>JSON over stdin / stdout"]
    end

    subgraph CORE["Python 3.11+ Core Engine (fileguard/)"]
        BRIDGE["bridge.py<br/>Structured JSON CLI Dispatcher"]
        HASH["hashing.py<br/>Chunked 64 KiB SHA-256 · O_RDONLY | O_NONBLOCK | O_NOFOLLOW"]
        BASE["baseline.py<br/>Atomic Manifests · Schema Validation · Overwrite Guard"]
        SCAN["scanner.py<br/>Read-Only Directory Diff Engine"]
        DB["database.py<br/>Parameterized SQLite Audit History"]
        REP["reporting.py<br/>JSON & Formula-Safe CSV Exporter"]
    end

    subgraph STORAGE["Strict Storage Isolation"]
        MON["Monitored Directory (Read-Only)<br/>Never modified, renamed, or executed"]
        EXT["External App Data (~/.fileguard · 0o600)<br/>baselines/ · reports/ · fileguard.db"]
    end

    WEB --> SEC --> BRIDGE_CALL --> BRIDGE
    ST --> BASE & SCAN & DB & REP
    BRIDGE --> HASH & BASE & SCAN & DB & REP
    HASH -. "Read-only stream" .-> MON
    BASE & SCAN --> HASH
    BASE & DB & REP --> EXT
```

### Web Console Interface

- **Focused Navigation & Hash Routing**: Slim top utility bar (`FileGuard`, `Baselines`, `Hash Inspector`, `About`) paired with a responsive controlled **Bottom Workflow Navigation Dock** (`Overview`, `Create Baseline`, `Run Integrity Scan`, `Scan Results`, `Scan History`, `Settings`) synced to `window.location.hash`, with error boundaries around the shell and views.
- **Built-In Safe Sandbox**: Initializes an isolated demo folder (`fileguard_demo_workspace` inside the OS temporary directory via `tempfile.gettempdir()`) containing sample configs, an empty log, and a sample symbolic link (when permitted by the OS) so you can test hashing, baselines, scans, and path-confinement checks without touching system files.

---

## Core Modules

| Module | Purpose |
|---|---|
| `fileguard/config.py` | Centralized constants (`SHA-256`, `64 KiB` chunk size, `FOLLOW_SYMLINKS_DEFAULT = False`), external path resolution (`FILEGUARD_DATA_DIR` / `~/.fileguard`), and strict path-confinement helpers (`is_path_within`, `ensure_external_data_dir`). |
| `fileguard/hashing.py` | Memory-safe streaming SHA-256 hashing using low-level `os.open` (`O_RDONLY \| O_NONBLOCK \| O_NOFOLLOW` where available), `os.fstat` regular-file verification, null-byte rejection, and structured `FileHashResult` outcomes. |
| `fileguard/baseline.py` | Creates, validates, and atomically persists JSON baseline manifests (`mkstemp` + `fsync` + `os.replace`, `0o600` permissions), blocks silent overwrites, enforces strict filename allowlists (`resolve_baseline_path`), rejects symlinked manifests, and caps manifest size at `20 MiB`. |
| `fileguard/scanner.py` | Performs read-only directory comparison against a validated baseline, separating `added`, `modified`, `deleted`, `unreadable`, and `skipped_symlink` entries while preserving unreadable parent directory awareness. |
| `fileguard/database.py` | Manages external SQLite scan history (`scans` and `scan_findings` tables with `ON DELETE CASCADE`) using parameterized queries, escaped `LIKE` wildcards (`ESCAPE '\'`), and metadata-only storage (zero file contents stored). |
| `fileguard/reporting.py` | Builds formatted JSON and CSV reports, neutralizes spreadsheet formula injection (including leading whitespace/control-character bypasses), confines saved files inside `reports_dir`, and writes atomically with `0o600` permissions. |
| `fileguard/bridge.py` | JSON stdin/stdout bridge connecting Express to the Python core with bounded non-following directory listing (`os.walk(..., followlinks=False)`), authoritative SQLite lookup on report export, and input size limits. |
| `fileguard/dashboard/` | Modular 9-page Streamlit views (`views.py`) and Ink-themed Plotly charts (`charts.py`) powering `app.py`. |

---

## Security Architecture & Honest Threat Model

FileGuard is engineered with defense-in-depth across its Python core, Express API, and browser UI:

| Safeguard | Implementation |
|---|---|
| **Strictly Read-Only Scanning** | Opens monitored targets with `O_RDONLY \| O_NONBLOCK \| O_NOFOLLOW` (on POSIX), verifies `stat.S_ISREG` via `fstat`, and never writes, renames, or executes monitored files. Named pipes (FIFOs) fail immediately as `NOT_A_FILE` instead of hanging scans. |
| **External Storage Isolation** | Baselines, SQLite history, and exported reports are stored outside monitored directories (`~/.fileguard` by default) and rejected if targeted inside a monitored tree. Persisted artifacts receive owner-only (`0o600`) permissions on POSIX systems. |
| **Path & Filename Confinement** | Both the Web API and Streamlit UI enforce `resolve_baseline_path()` and `resolve_report_path()` allowlists plus `Path.is_relative_to()` checks to block `../`, absolute path, null-byte, and symlink escapes. |
| **API & Subprocess Hardening** | Express spawns Python with `shell: false`, strips `X-Powered-By`, sets defensive headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cache-Control: no-store`, `Cross-Origin-Resource-Policy: same-origin` on `/api/*`), enforces same-origin + `application/json` checks on mutating routes, caps JSON request bodies at `3 MiB` with structured JSON errors, bounds concurrent subprocesses (`6` max) and output buffers (`10 MiB` stdout / `64 KiB` stderr), and sanitizes 500 error responses. |
| **SQL & CSV Injection Protection** | Every SQLite query uses `?` bindings with escaped `LIKE` wildcards (`ESCAPE '\'`). CSV exports quote formula-leading cells (`=`, `+`, `-`, `@`, control chars) even when preceded by whitespace or newlines. |

> **Honest Threat-Model Limitations**
> 1. **Local Baseline Tampering**: A baseline stored on the same host as the monitored directory can be altered by an attacker who obtains local write privileges. For higher assurance, back up or cryptographically sign baselines offline or on a separate trusted host.
> 2. **Change != Malware**: A detected SHA-256 difference proves file content changed relative to the baseline—not automatically that an intrusion occurred. Legitimate updates, deployments, and configuration edits also modify file hashes.

---

## Web API Reference

All `/api/*` state-changing endpoints require same-origin requests and `Content-Type: application/json`.

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/workspace` | Returns app metadata, isolated paths, demo workspace entries, saved baselines, and recent SQLite history stats. |
| `POST` | `/api/baselines/create` | Creates and atomically saves a new SHA-256 baseline manifest (`overwrite: true` required to replace existing). |
| `GET` | `/api/baselines/:name` | Loads and validates a saved baseline manifest by safe name. |
| `POST` | `/api/baselines/validate` | Validates a pasted JSON baseline manifest string against FileGuard's strict schema rules. |
| `POST` | `/api/hash` | Computes the SHA-256 digest of a single file inside an authorized root with traversal and symlink checks. |
| `POST` | `/api/scan` | Runs a read-only integrity scan against a saved baseline and persists metadata to SQLite. |
| `GET` | `/api/history` | Lists persisted scan summaries with optional `status`, escaped `search`, and bounded `limit` (`1..500`, default `100`) plus `total_matching` and `has_more` metadata. |
| `GET` | `/api/history/:id` | Retrieves a full persisted scan record and its structured findings. |
| `DELETE` | `/api/history/:id` | Deletes a single scan record and its cascading finding rows. |
| `POST` | `/api/history/clear` | Clears all persisted SQLite scan history (`confirm: true` required). |
| `POST` | `/api/reports/export` | Generates JSON or CSV reports (using authoritative SQLite data when `scanId` is provided) with optional external disk save. |

---

## Project Structure

```text
.
├── app.py                              # Streamlit + Plotly 9-page dashboard entry point
├── server.ts                           # Hardened Express + Vite server (port 3000)
├── index.html                          # Web console HTML entry point
├── fileguard/                          # Core Python 3.11+ package
│   ├── __init__.py                     # Package version & metadata
│   ├── config.py                       # Constants, external storage paths, confinement helpers
│   ├── hashing.py                      # Chunked read-only SHA-256 engine (O_NONBLOCK / O_NOFOLLOW)
│   ├── baseline.py                     # Manifest creation, validation, safe resolution, overwrite guard
│   ├── scanner.py                      # Read-only directory integrity diff engine
│   ├── database.py                     # Parameterized SQLite scan history manager
│   ├── reporting.py                    # JSON & formula-safe CSV report exporter
│   ├── bridge.py                       # Structured JSON stdin/stdout CLI bridge
│   └── dashboard/
│       ├── charts.py                   # Ink-themed Plotly chart builders
│       └── views.py                    # Modular 9-page Streamlit dashboard views
├── src/                                # React 19 + TypeScript + Tailwind CSS v4 web console
│   ├── main.tsx                        # Client bootstrap & RootErrorBoundary
│   ├── App.tsx                         # Top utility bar, hash router, bottom dock, ViewErrorBoundary
│   ├── index.css                       # Ink color tokens & button primitives
│   ├── components/                     # Overview, CreateBaseline, RunScan, ScanResults,
│   │   │                               # ScanHistory, Baselines, HashInspector, Settings, About,
│   │   │                               # IntegrityCharts, HashCell, ScanFindingsPanel
│   │   └── ui/
│   │       └── crest-liquid-tab-bar.tsx # Controlled bottom workflow dock
│   ├── types/
│   │   └── fileguard.ts                # TypeScript domain models
│   └── utils/
│       ├── format.ts                   # Formatting & response utilities
│       └── format.test.ts              # Node.js unit tests
├── tests/                              # Pytest suite (core, bridge, dashboard, security)
├── docs/
│   └── architecture.md                 # Architectural design notes & threat model
├── .streamlit/
│   └── config.toml                     # Streamlit Ink dark theme & telemetry opt-out
├── .env.example                        # Safe non-secret configuration template
├── package.json                        # Node.js / Vite / React dependencies & scripts
├── requirements.txt                    # Python runtime & test dependencies
├── pyproject.toml                      # Pytest configuration
├── tsconfig.json                       # TypeScript configuration
└── vite.config.ts                      # Vite configuration
```

---

## Quick Start

### Prerequisites

- **Python 3.11+**
- **Node.js 20+** (for the interactive web console)

### 1. Set Up the Python Environment

**Linux / macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**Windows (PowerShell):**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Run the Interactive Web Console (Port 3000)

```bash
npm install
npm run dev
```

Open **`http://localhost:3000`** in your browser. `server.ts` automatically resolves `.venv\Scripts\python.exe` (Windows), `.venv/bin/python` (Linux/macOS), or `FILEGUARD_PYTHON` when set.

### 3. Run the Streamlit + Plotly Dashboard (Optional)

```bash
streamlit run app.py
```

### Configuration

Copy `.env.example` if you want to customize where FileGuard stores baselines, reports, and the SQLite history database (or override the Python executable used by `server.ts`):

```bash
# Must always point outside any monitored directory (defaults to ~/.fileguard)
export FILEGUARD_DATA_DIR="$HOME/.fileguard"
```

---

## Testing & Verification

Run the full Python test suite (isolated temporary directories only; 1 `chmod` test is skipped automatically when running as `root` or on platforms without POSIX permission bits):

```bash
pytest -v
```

Run the TypeScript utility tests, typecheck, and production build:

```bash
node --experimental-strip-types --test src/utils/format.test.ts
npm run lint
npm run build
```

---

<div align="center">

Built for transparent, read-only file integrity verification with zero file modification and zero file-content storage.

</div>
