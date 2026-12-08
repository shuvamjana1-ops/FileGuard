# FileGuard — System Architecture

## Overview

**FileGuard — File Integrity Monitor** is a read-only directory integrity monitoring tool written in Python 3.11+. It computes SHA-256 cryptographic hashes of files inside a user-authorized directory, saves trusted baseline manifests outside the monitored folder, detects subsequent additions, modifications, deletions, unreadable entries, and skipped symlinks, logs scan metadata in SQLite, exports JSON/CSV reports, and exposes both a React + Express web console and a 9-page Streamlit + Plotly dashboard.

## Repository Structure

```text
.
├── app.py                              # Streamlit + Plotly 9-page dashboard entry point
├── server.ts                           # Express + Vite server (port 3000) and Python bridge API
├── index.html                          # Web console HTML entry point
├── package.json                        # Node.js / Vite / React dependencies and scripts
├── tsconfig.json                       # TypeScript configuration
├── vite.config.ts                      # Vite + Tailwind CSS v4 configuration
├── pyproject.toml                      # Pytest configuration
├── requirements.txt                    # Python runtime & test dependencies
├── .env.example                        # Optional non-secret configuration template
├── .streamlit/
│   └── config.toml                     # Streamlit Ink dark theme & telemetry opt-out
├── docs/
│   └── architecture.md                 # Architecture overview & threat model
├── fileguard/                          # Core Python 3.11+ package
│   ├── __init__.py                     # Package version & metadata
│   ├── config.py                       # Constants, external data paths, path-confinement helpers
│   ├── hashing.py                      # Chunked SHA-256 hashing engine & safe error handling
│   ├── baseline.py                     # Baseline creation, JSON validation, overwrite guard
│   ├── scanner.py                      # Integrity scanner (added/modified/deleted/unreadable/symlinks)
│   ├── database.py                     # Parameterized SQLite scan history manager
│   ├── reporting.py                    # JSON & formula-safe CSV report exporter
│   ├── bridge.py                       # JSON stdin/stdout bridge for Express -> Python core
│   └── dashboard/
│       ├── __init__.py
│       ├── charts.py                   # Plotly dark Ink chart builders
│       └── views.py                    # Modular 9-page Streamlit dashboard views
├── src/                                # React 19 + TypeScript + Tailwind CSS v4 web console
│   ├── main.tsx                        # Client bootstrap with RootErrorBoundary
│   ├── App.tsx                         # Top utility bar, hash router, bottom dock, ViewErrorBoundary
│   ├── index.css                       # Ink color tokens, button primitives, reduced-motion rules
│   ├── components/
│   │   ├── AboutView.tsx               # Architecture & threat-model documentation view
│   │   ├── BaselinesView.tsx           # Saved baseline inspector & JSON manifest validator
│   │   ├── CreateBaselineView.tsx      # Baseline creation workflow
│   │   ├── HashCell.tsx                # Expandable/copyable SHA-256 digest cell
│   │   ├── HashInspectorView.tsx       # Single-file read-only SHA-256 inspector
│   │   ├── IntegrityCharts.tsx         # Breakdown & history trend visualizations
│   │   ├── OverviewView.tsx            # Workspace summary, metrics, and recent baselines
│   │   ├── RunScanView.tsx             # Live integrity scan workflow
│   │   ├── ScanFindingsPanel.tsx       # Shared status banner, KPI cards, and findings table
│   │   ├── ScanHistoryView.tsx         # Persisted scan audit log with pagination & delete confirm
│   │   ├── ScanResultsView.tsx         # Detailed finding explorer & JSON/CSV export
│   │   ├── SettingsView.tsx            # Storage diagnostics & confirmed history reset
│   │   └── ui/
│   │       └── crest-liquid-tab-bar.tsx # Controlled bottom workflow navigation dock
│   ├── types/
│   │   └── fileguard.ts                # Shared TypeScript API and domain types
│   └── utils/
│       ├── format.ts                   # Timestamp, size, status, and download helpers
│       └── format.test.ts              # Node.js unit tests for formatting & response helpers
└── tests/                              # Pytest suite using isolated temporary directories only
    ├── __init__.py
    ├── test_baseline.py
    ├── test_bridge.py
    ├── test_dashboard.py
    ├── test_database.py
    ├── test_environment.py
    ├── test_hashing.py
    ├── test_reporting.py
    ├── test_scanner.py
    └── test_security_audit.py
```

## Architecture Diagram

```text
+-----------------------------------+     +-----------------------------------+
|  React 19 + TypeScript Web Console |     |  Streamlit + Plotly Dashboard     |
|  server.ts (Express, Port 3000)   |     |  app.py (9 Modular Pages)         |
+-----------------+-----------------+     +-----------------+-----------------+
                  |                                         |
                  v (JSON stdin/stdout, shell: false)       |
        +-------------------+                               |
        |   bridge.py       |                               |
        +---------+---------+                               |
                  |                                         |
                  +--------------------+--------------------+
                                       |
          +----------------------------+----------------------------+
          |                            |                            |
          v                            v                            v
+-------------------+        +-------------------+        +-------------------+
|  Baseline Manager |        | Integrity Scanner |        |  Reporting Engine |
|   (baseline.py)   |        |   (scanner.py)    |        |  (reporting.py)   |
| - Create manifest |        | - Compare vs base |        | - Export JSON     |
| - Validate schema |        | - Added/Mod/Del   |        | - Export CSV      |
| - Overwrite guard |        | - Unreadable/Link |        +---------+---------+
+---------+---------+        +---------+---------+                  |
          |                            |                            |
          +-------------+--------------+                            |
                        |                                           |
                        v                                           v
              +-------------------+                       +-------------------+
              |  Hashing Engine   |                       | Database Manager  |
              |   (hashing.py)    |                       |   (database.py)   |
              | - Chunked SHA-256 |                       | - SQLite3         |
              | - Safe I/O errors |                       | - Parameterized   |
              +---------+---------+                       | - Metadata only   |
                        |                                 +---------+---------+
                        | Read-Only (No symlinks by default,        |
                        | strict root path confinement)             | External App Data
                        v                                           v
            +-----------------------+                   +-----------------------+
            |  Monitored Directory  |  <-- Isolated --> |   ~/.fileguard/       |
            |  (User-selected only) |                   |  - baselines/*.json   |
            |  NEVER modified       |                   |  - fileguard.db       |
            +-----------------------+                   |  - reports/*.json,csv |
                                                        +-----------------------+
```

## Security Design Principles

1. **Read-Only Monitoring**: FileGuard never modifies, deletes, renames, or executes files inside the monitored directory. Monitored files are opened read-only (`O_RDONLY | O_NONBLOCK | O_NOFOLLOW` where supported) and verified as regular files via `stat.S_ISREG`.
2. **External Application Storage**: Baselines, the SQLite database, and exported reports are stored outside the monitored directory (`~/.fileguard` by default, or `FILEGUARD_DATA_DIR`, enforced via `ensure_external_data_dir`). Persisted files are written atomically with `0o600` owner-only permissions on POSIX systems.
3. **Path Confinement & Symlink Safety**: Symbolic links are skipped by default (`FOLLOW_SYMLINKS_DEFAULT = False`), and resolved paths are verified to stay within the selected root using `Path.is_relative_to`. Baseline and report filenames are validated against strict allowlists.
4. **No Silent Baseline Overwrite**: Replacing an existing baseline requires explicit confirmation (`overwrite=True`).
5. **Parameterized SQLite & Formula-Safe Exports**: Scan history uses parameterized SQL queries with escaped `LIKE` wildcards (`ESCAPE '\'`) and stores only metadata and summary counts—never file contents. CSV exports neutralize formula-leading cells (`=`, `+`, `-`, `@`, control chars) even when preceded by whitespace.
6. **Hardened Express Bridge**: `server.ts` disables `X-Powered-By`, sets defensive security headers, enforces same-origin + `application/json` checks on mutating `/api/*` routes, caps JSON bodies at `3 MiB` with structured JSON error responses, spawns Python with `shell: false`, and bounds concurrent bridge calls (`6`) and output buffers (`10 MiB` stdout / `64 KiB` stderr).
7. **Honest Threat Model**:
   - A local baseline stored on the same machine can itself be tampered with by an attacker who gains local write privileges; high-assurance deployments should store or sign baselines offline or on a separate trusted host.
   - A detected file change is an *integrity event*, not automatic proof of malware (legitimate software updates, edits, and configuration changes also alter hashes).
