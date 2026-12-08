"""Baseline manifest creation, validation, and safe persistence for FileGuard.

Security Notice:
    A local baseline manifest stored on the same host as the monitored directory
    can itself be tampered with by an attacker who obtains local write access.
    For stronger tamper resistance, store or cryptographically sign baselines
    offline or on a separate trusted system.
"""

from __future__ import annotations

import json
import math
import os
import re
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from fileguard.config import (
    BASELINE_SCHEMA_VERSION,
    DEFAULT_CHUNK_SIZE,
    FOLLOW_SYMLINKS_DEFAULT,
    HASH_ALGORITHM,
    ensure_external_data_dir,
    is_path_within,
)
from fileguard.hashing import HashStatus, hash_file

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_BASELINE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_MANIFEST_SIZE_BYTES = 20 * 1024 * 1024  # 20 MiB upper bound on manifest JSON size

LOCAL_BASELINE_SECURITY_NOTICE = (
    "A local baseline manifest stored on the same machine can itself be tampered "
    "with by an attacker who gains local write access. Store trusted baselines "
    "outside the monitored directory and back up or sign them offline for higher assurance."
)


def sanitize_baseline_filename(name: str) -> str:
    """Validate and normalize a baseline manifest name to a safe ``.json`` filename."""
    if not isinstance(name, str):
        raise ValueError("Baseline name must be a non-empty string.")
    trimmed = name.strip()
    if trimmed.endswith(".json"):
        trimmed = trimmed[:-5]
    if not SAFE_BASELINE_NAME_RE.fullmatch(trimmed) or ".." in trimmed:
        raise ValueError(
            "Baseline name must start with a letter or digit and use only letters, "
            "numbers, hyphens, underscores, or single periods (max 64 characters)."
        )
    return f"{trimmed}.json"


def resolve_baseline_path(baselines_dir: Path | str, name: str) -> Path:
    """Resolve a baseline filename strictly inside ``baselines_dir`` with traversal protection."""
    filename = sanitize_baseline_filename(name)
    resolved_dir = Path(baselines_dir).expanduser().resolve()
    candidate = (resolved_dir / filename).resolve()
    if not candidate.is_relative_to(resolved_dir):
        raise ValueError("Baseline path must remain inside the FileGuard baselines directory.")
    return candidate


class BaselineExistsError(FileExistsError):
    """Raised when attempting to overwrite an existing baseline without explicit approval."""


class InvalidBaselineError(ValueError):
    """Raised when a baseline manifest file is malformed or fails schema validation."""


@dataclass(frozen=True)
class BaselineFileEntry:
    """Integrity metadata captured for a single hashed file in a baseline manifest."""

    relative_path: str
    sha256: str
    size_bytes: int
    modified_time: float
    modified_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "modified_time": self.modified_time,
            "modified_at": self.modified_at,
        }


@dataclass(frozen=True)
class SkippedFileEntry:
    """Record of an entry that could not be hashed or was intentionally skipped."""

    relative_path: str
    status: str
    error: str

    def to_dict(self) -> dict[str, str]:
        return {
            "relative_path": self.relative_path,
            "status": self.status,
            "error": self.error,
        }


@dataclass(frozen=True)
class BaselineManifest:
    """Complete validated baseline manifest for an authorized directory."""

    schema_version: int
    created_at: str
    hash_algorithm: str
    root_directory: str
    follow_symlinks: bool
    file_count: int
    skipped_count: int
    total_size_bytes: int
    security_notice: str
    files: dict[str, BaselineFileEntry]
    skipped_files: tuple[SkippedFileEntry, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "created_at": self.created_at,
            "hash_algorithm": self.hash_algorithm,
            "root_directory": self.root_directory,
            "follow_symlinks": self.follow_symlinks,
            "file_count": self.file_count,
            "skipped_count": self.skipped_count,
            "total_size_bytes": self.total_size_bytes,
            "security_notice": self.security_notice,
            "files": {
                rel_path: entry.to_dict()
                for rel_path, entry in sorted(self.files.items())
            },
            "skipped_files": [entry.to_dict() for entry in self.skipped_files],
        }


def _utc_iso_from_timestamp(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _utc_now_iso() -> str:
    return datetime.now(tz=timezone.utc).isoformat()


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_relative_posix_path(rel_path: object) -> str:
    """Ensure manifest keys are normalized relative POSIX paths with no traversal."""
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise InvalidBaselineError("Manifest file path must be a non-empty string.")
    if "\x00" in rel_path or "\\" in rel_path:
        raise InvalidBaselineError(
            f"Manifest path '{rel_path}' contains forbidden characters."
        )
    if rel_path.startswith("/") or re.match(r"^[a-zA-Z]:", rel_path):
        raise InvalidBaselineError(
            f"Manifest path '{rel_path}' must be relative, not absolute."
        )

    posix = PurePosixPath(rel_path)
    parts = posix.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise InvalidBaselineError(
            f"Manifest path '{rel_path}' contains invalid or traversal segments."
        )
    if posix.as_posix() != rel_path:
        raise InvalidBaselineError(
            f"Manifest path '{rel_path}' must be in normalized POSIX form."
        )
    return rel_path


def validate_manifest_data(data: object) -> BaselineManifest:
    """Validate raw deserialized JSON data and return a typed :class:`BaselineManifest`.

    Raises:
        InvalidBaselineError: If required keys are missing, types are wrong,
            hashes are malformed, or paths attempt traversal.
    """
    if not isinstance(data, dict):
        raise InvalidBaselineError("Baseline manifest root must be a JSON object.")

    schema_version = data.get("schema_version")
    if not _is_strict_int(schema_version) or schema_version != BASELINE_SCHEMA_VERSION:
        raise InvalidBaselineError(
            f"Unsupported or invalid schema_version: {schema_version!r} "
            f"(expected {BASELINE_SCHEMA_VERSION})."
        )

    hash_algorithm = data.get("hash_algorithm")
    if hash_algorithm != HASH_ALGORITHM:
        raise InvalidBaselineError(
            f"Unsupported hash_algorithm: {hash_algorithm!r} (expected '{HASH_ALGORITHM}')."
        )

    created_at = data.get("created_at")
    if not isinstance(created_at, str) or not created_at.strip():
        raise InvalidBaselineError("Manifest 'created_at' must be a non-empty ISO timestamp.")

    root_directory = data.get("root_directory")
    if not isinstance(root_directory, str) or not root_directory.strip():
        raise InvalidBaselineError("Manifest 'root_directory' must be a non-empty string.")

    follow_symlinks = data.get("follow_symlinks")
    if not isinstance(follow_symlinks, bool):
        raise InvalidBaselineError("Manifest 'follow_symlinks' must be a boolean.")

    security_notice = data.get("security_notice", LOCAL_BASELINE_SECURITY_NOTICE)
    if not isinstance(security_notice, str) or not security_notice.strip():
        raise InvalidBaselineError("Manifest 'security_notice' must be a non-empty string.")

    raw_files = data.get("files")
    if not isinstance(raw_files, dict):
        raise InvalidBaselineError("Manifest 'files' must be a JSON object.")

    parsed_files: dict[str, BaselineFileEntry] = {}
    computed_total_size = 0

    for rel_key, raw_entry in raw_files.items():
        clean_path = _validate_relative_posix_path(rel_key)
        if not isinstance(raw_entry, dict):
            raise InvalidBaselineError(
                f"Manifest entry for '{clean_path}' must be a JSON object."
            )

        sha256 = raw_entry.get("sha256")
        if not isinstance(sha256, str) or not SHA256_HEX_RE.fullmatch(sha256):
            raise InvalidBaselineError(
                f"Invalid SHA-256 digest for '{clean_path}'."
            )

        size_bytes = raw_entry.get("size_bytes")
        if not _is_strict_int(size_bytes) or size_bytes < 0:
            raise InvalidBaselineError(
                f"Invalid size_bytes for '{clean_path}': expected non-negative integer."
            )

        modified_time = raw_entry.get("modified_time")
        if (
            isinstance(modified_time, bool)
            or not isinstance(modified_time, (int, float))
            or not math.isfinite(modified_time)
        ):
            raise InvalidBaselineError(
                f"Invalid modified_time for '{clean_path}': expected finite number."
            )

        modified_at = raw_entry.get("modified_at")
        if not isinstance(modified_at, str) or not modified_at.strip():
            raise InvalidBaselineError(
                f"Invalid modified_at timestamp for '{clean_path}'."
            )

        parsed_files[clean_path] = BaselineFileEntry(
            relative_path=clean_path,
            sha256=sha256,
            size_bytes=size_bytes,
            modified_time=float(modified_time),
            modified_at=modified_at,
        )
        computed_total_size += size_bytes

    raw_skipped = data.get("skipped_files", [])
    if not isinstance(raw_skipped, list):
        raise InvalidBaselineError("Manifest 'skipped_files' must be a JSON array.")

    valid_statuses = {status.value for status in HashStatus}
    parsed_skipped: list[SkippedFileEntry] = []
    for item in raw_skipped:
        if not isinstance(item, dict):
            raise InvalidBaselineError("Each entry in 'skipped_files' must be a JSON object.")
        s_path = _validate_relative_posix_path(item.get("relative_path"))
        s_status = item.get("status")
        if not isinstance(s_status, str) or s_status not in valid_statuses:
            raise InvalidBaselineError(
                f"Invalid skipped file status '{s_status}' for '{s_path}'."
            )
        s_error = item.get("error")
        if not isinstance(s_error, str):
            raise InvalidBaselineError(f"Invalid skipped file error for '{s_path}'.")
        parsed_skipped.append(
            SkippedFileEntry(relative_path=s_path, status=s_status, error=s_error)
        )

    file_count = data.get("file_count")
    if not _is_strict_int(file_count) or file_count != len(parsed_files):
        raise InvalidBaselineError(
            f"Manifest 'file_count' ({file_count!r}) does not match actual entries ({len(parsed_files)})."
        )

    skipped_count = data.get("skipped_count", len(parsed_skipped))
    if not _is_strict_int(skipped_count) or skipped_count != len(parsed_skipped):
        raise InvalidBaselineError(
            f"Manifest 'skipped_count' ({skipped_count!r}) does not match skipped entries ({len(parsed_skipped)})."
        )

    total_size_bytes = data.get("total_size_bytes", computed_total_size)
    if not _is_strict_int(total_size_bytes) or total_size_bytes != computed_total_size:
        raise InvalidBaselineError(
            f"Manifest 'total_size_bytes' ({total_size_bytes!r}) does not match sum of file sizes ({computed_total_size})."
        )

    return BaselineManifest(
        schema_version=schema_version,
        created_at=created_at,
        hash_algorithm=hash_algorithm,
        root_directory=root_directory,
        follow_symlinks=follow_symlinks,
        file_count=file_count,
        skipped_count=skipped_count,
        total_size_bytes=total_size_bytes,
        security_notice=security_notice,
        files=parsed_files,
        skipped_files=tuple(sorted(parsed_skipped, key=lambda entry: entry.relative_path)),
    )


def create_baseline(
    directory: Path | str,
    *,
    follow_symlinks: bool = FOLLOW_SYMLINKS_DEFAULT,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> BaselineManifest:
    """Scan an authorized directory read-only and build an in-memory baseline manifest."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")

    raw_root = Path(directory).expanduser()
    if not raw_root.exists():
        raise FileNotFoundError(f"Monitored directory does not exist: {raw_root}")
    if not raw_root.is_dir():
        raise NotADirectoryError(f"Monitored path is not a directory: {raw_root}")
    if not follow_symlinks and raw_root.is_symlink():
        raise ValueError(
            f"Monitored root '{raw_root}' is a symbolic link and symlink following is disabled."
        )

    resolved_root = raw_root.resolve()
    files: dict[str, BaselineFileEntry] = {}
    skipped: list[SkippedFileEntry] = []
    total_size_bytes = 0

    def _on_walk_error(exc: OSError) -> None:
        raw_err_path = Path(exc.filename) if exc.filename else resolved_root
        try:
            rel_str = raw_err_path.relative_to(resolved_root).as_posix()
        except ValueError:
            rel_str = raw_err_path.name or "."
        status = (
            HashStatus.PERMISSION_DENIED.value
            if isinstance(exc, PermissionError)
            else HashStatus.READ_ERROR.value
        )
        skipped.append(
            SkippedFileEntry(
                relative_path=rel_str if rel_str != "." else "__root__",
                status=status,
                error=str(exc),
            )
        )

    for current_dir, dirnames, filenames in os.walk(
        resolved_root,
        topdown=True,
        onerror=_on_walk_error,
        followlinks=follow_symlinks,
    ):
        current_path = Path(current_dir)
        dirnames.sort()
        filenames.sort()

        if not follow_symlinks:
            safe_dirnames: list[str] = []
            for dirname in dirnames:
                subdir_path = current_path / dirname
                if subdir_path.is_symlink():
                    rel_dir = subdir_path.relative_to(resolved_root).as_posix()
                    skipped.append(
                        SkippedFileEntry(
                            relative_path=rel_dir,
                            status=HashStatus.SKIPPED_SYMLINK.value,
                            error="Symbolic link directory skipped by default.",
                        )
                    )
                else:
                    safe_dirnames.append(dirname)
            dirnames[:] = safe_dirnames

        for filename in filenames:
            entry_path = current_path / filename
            rel_path = entry_path.relative_to(resolved_root).as_posix()

            result = hash_file(
                entry_path,
                chunk_size=chunk_size,
                follow_symlinks=follow_symlinks,
                root_dir=resolved_root,
            )
            if result.ok and result.sha256 is not None and result.size_bytes is not None and result.modified_time is not None:
                files[rel_path] = BaselineFileEntry(
                    relative_path=rel_path,
                    sha256=result.sha256,
                    size_bytes=result.size_bytes,
                    modified_time=result.modified_time,
                    modified_at=_utc_iso_from_timestamp(result.modified_time),
                )
                total_size_bytes += result.size_bytes
            else:
                skipped.append(
                    SkippedFileEntry(
                        relative_path=rel_path,
                        status=result.status.value,
                        error=result.error or f"Entry skipped ({result.status.value}).",
                    )
                )

    skipped.sort(key=lambda item: item.relative_path)

    return BaselineManifest(
        schema_version=BASELINE_SCHEMA_VERSION,
        created_at=_utc_now_iso(),
        hash_algorithm=HASH_ALGORITHM,
        root_directory=str(resolved_root),
        follow_symlinks=follow_symlinks,
        file_count=len(files),
        skipped_count=len(skipped),
        total_size_bytes=total_size_bytes,
        security_notice=LOCAL_BASELINE_SECURITY_NOTICE,
        files=files,
        skipped_files=tuple(skipped),
    )


def _validate_baseline_output_path(
    output_path: Path,
    monitored_root: Path,
    *,
    overwrite: bool,
) -> Path:
    """Verify output path is external to ``monitored_root`` and honors overwrite guard."""
    resolved_output = output_path.expanduser().resolve()
    ensure_external_data_dir(resolved_output.parent, monitored_root)
    if is_path_within(resolved_output, monitored_root):
        raise ValueError(
            "Baseline manifest must be stored outside the monitored directory "
            f"({monitored_root.resolve()})."
        )
    if resolved_output.exists() and not overwrite:
        raise BaselineExistsError(
            f"Baseline already exists at '{resolved_output}'. "
            "Refusing to silently overwrite a trusted baseline; pass overwrite=True to replace it."
        )
    return resolved_output


def save_baseline(
    manifest: BaselineManifest,
    output_path: Path | str,
    *,
    overwrite: bool = False,
) -> Path:
    """Persist a baseline manifest atomically as JSON outside the monitored directory."""
    resolved_output = _validate_baseline_output_path(
        Path(output_path),
        Path(manifest.root_directory),
        overwrite=overwrite,
    )
    resolved_output.parent.mkdir(parents=True, exist_ok=True)

    payload = json.dumps(manifest.to_dict(), indent=2, sort_keys=False) + "\n"

    # Write atomically via a temporary file in the same directory so partial writes never corrupt data.
    tmp_fd, tmp_name = tempfile.mkstemp(
        prefix=".fileguard_baseline_",
        suffix=".tmp",
        dir=str(resolved_output.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())

        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass

        if not overwrite and resolved_output.exists():
            raise BaselineExistsError(
                f"Baseline already exists at '{resolved_output}'. Refusing to silently overwrite."
            )
        os.replace(tmp_path, resolved_output)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise

    return resolved_output


def create_and_save_baseline(
    directory: Path | str,
    output_path: Path | str,
    *,
    overwrite: bool = False,
    follow_symlinks: bool = FOLLOW_SYMLINKS_DEFAULT,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> BaselineManifest:
    """Validate destination safety first, then create and atomically save a baseline."""
    monitored_root = Path(directory).expanduser()
    if not monitored_root.exists():
        raise FileNotFoundError(f"Monitored directory does not exist: {monitored_root}")
    if not monitored_root.is_dir():
        raise NotADirectoryError(f"Monitored path is not a directory: {monitored_root}")

    _validate_baseline_output_path(Path(output_path), monitored_root, overwrite=overwrite)
    manifest = create_baseline(
        monitored_root,
        follow_symlinks=follow_symlinks,
        chunk_size=chunk_size,
    )
    save_baseline(manifest, output_path, overwrite=overwrite)
    return manifest


def load_baseline(manifest_path: Path | str) -> BaselineManifest:
    """Load and strictly validate an existing JSON baseline manifest."""
    path = Path(manifest_path).expanduser()
    if path.is_symlink():
        raise InvalidBaselineError(f"Refusing to load baseline manifest through a symbolic link: {path}")
    if not path.exists():
        raise FileNotFoundError(f"Baseline manifest not found: {path}")
    if path.is_dir():
        raise InvalidBaselineError(f"Baseline manifest path is a directory: {path}")
    if not path.is_file():
        raise InvalidBaselineError(f"Baseline manifest path is not a regular file: {path}")

    try:
        file_size = path.stat().st_size
        if file_size > MAX_MANIFEST_SIZE_BYTES:
            raise InvalidBaselineError(
                f"Baseline manifest exceeds maximum allowed size ({MAX_MANIFEST_SIZE_BYTES} bytes)."
            )
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise InvalidBaselineError(f"Unable to read baseline manifest '{path}': {exc}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise InvalidBaselineError(f"Malformed JSON in baseline manifest '{path}': {exc}") from exc

    return validate_manifest_data(data)


def list_baselines(baselines_dir: Path | str) -> list[dict[str, Any]]:
    """Inspect all JSON manifest files inside ``baselines_dir`` without crashing on invalid files."""
    directory = Path(baselines_dir).expanduser()
    if not directory.exists() or not directory.is_dir():
        return []

    summaries: list[dict[str, Any]] = []
    for candidate in sorted(directory.glob("*.json")):
        if candidate.is_symlink() or not candidate.is_file():
            continue
        try:
            manifest = load_baseline(candidate)
            summaries.append(
                {
                    "name": candidate.name,
                    "path": str(candidate.resolve()),
                    "valid": True,
                    "created_at": manifest.created_at,
                    "root_directory": manifest.root_directory,
                    "file_count": manifest.file_count,
                    "skipped_count": manifest.skipped_count,
                    "total_size_bytes": manifest.total_size_bytes,
                    "follow_symlinks": manifest.follow_symlinks,
                    "error": None,
                }
            )
        except (InvalidBaselineError, OSError) as exc:
            summaries.append(
                {
                    "name": candidate.name,
                    "path": str(candidate.resolve()),
                    "valid": False,
                    "created_at": None,
                    "root_directory": None,
                    "file_count": 0,
                    "skipped_count": 0,
                    "total_size_bytes": 0,
                    "follow_symlinks": False,
                    "error": str(exc),
                }
            )
    return summaries
