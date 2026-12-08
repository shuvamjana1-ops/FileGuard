"""Centralized configuration and path-safety helpers for FileGuard."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

APP_NAME = "FileGuard"
APP_SUBTITLE = "File Integrity Monitor"
APP_VERSION = "0.1.0"

HASH_ALGORITHM = "sha256"
DEFAULT_CHUNK_SIZE = 65_536  # 64 KiB for memory-safe streaming of large files
BASELINE_SCHEMA_VERSION = 1
FOLLOW_SYMLINKS_DEFAULT = False

ENV_DATA_DIR = "FILEGUARD_DATA_DIR"
DEFAULT_APP_DATA_DIR = Path.home() / ".fileguard"


@dataclass(frozen=True)
class AppPaths:
    """Resolved application storage locations kept outside monitored directories."""

    data_dir: Path
    baselines_dir: Path
    reports_dir: Path
    database_path: Path


def get_app_data_dir(override: Path | str | None = None) -> Path:
    """Return the resolved directory used for FileGuard's own data.

    Precedence: explicit ``override`` -> ``FILEGUARD_DATA_DIR`` env var -> ``~/.fileguard``.
    """
    if override is not None:
        raw = Path(override).expanduser()
    elif env_value := os.environ.get(ENV_DATA_DIR):
        raw = Path(env_value).expanduser()
    else:
        raw = DEFAULT_APP_DATA_DIR
    return raw.resolve()


def get_app_paths(override: Path | str | None = None) -> AppPaths:
    """Build standard paths for baselines, reports, and the SQLite history database."""
    base = get_app_data_dir(override)
    return AppPaths(
        data_dir=base,
        baselines_dir=base / "baselines",
        reports_dir=base / "reports",
        database_path=base / "fileguard.db",
    )


def is_path_within(candidate: Path, root: Path) -> bool:
    """Return True if ``candidate`` resolves to ``root`` or a descendant of ``root``.

    Uses ``Path.resolve()`` and ``Path.is_relative_to()`` to prevent prefix-matching
    bugs (e.g., ``/tmp/dir2`` matching ``/tmp/dir``) and ``..`` path traversal.
    """
    resolved_root = root.resolve()
    resolved_candidate = candidate.resolve()
    return resolved_candidate.is_relative_to(resolved_root)


def ensure_external_data_dir(data_dir: Path, monitored_dir: Path) -> Path:
    """Validate that FileGuard's data directory is strictly outside ``monitored_dir``.

    Storing baselines, databases, or reports inside the monitored tree would cause
    self-induced integrity alerts and weaken isolation.
    """
    resolved_data = data_dir.resolve()
    resolved_monitored = monitored_dir.resolve()
    if resolved_data.is_relative_to(resolved_monitored):
        raise ValueError(
            "FileGuard application data directory must be located outside "
            f"the monitored directory ({resolved_monitored})."
        )
    return resolved_data
