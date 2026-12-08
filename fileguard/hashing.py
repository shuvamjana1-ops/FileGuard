"""Chunked SHA-256 hashing engine with safe read-only I/O and symlink protection."""

from __future__ import annotations

import errno
import hashlib
import os
import stat
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from fileguard.config import (
    DEFAULT_CHUNK_SIZE,
    FOLLOW_SYMLINKS_DEFAULT,
    HASH_ALGORITHM,
    is_path_within,
)


class SymlinkSkippedError(OSError):
    """Raised when a symbolic link is encountered and symlink following is disabled."""


class PathTraversalError(ValueError):
    """Raised when a target path resolves outside the authorized root directory."""


class HashStatus(str, Enum):
    """Outcome classification for hashing a single filesystem entry."""

    OK = "ok"
    SKIPPED_SYMLINK = "skipped_symlink"
    PERMISSION_DENIED = "permission_denied"
    NOT_FOUND = "not_found"
    NOT_A_FILE = "not_a_file"
    OUTSIDE_ROOT = "outside_root"
    READ_ERROR = "read_error"


@dataclass(frozen=True)
class FileHashResult:
    """Structured result returned by :func:`hash_file` without raising I/O errors."""

    path: Path
    status: HashStatus
    sha256: str | None = None
    size_bytes: int | None = None
    modified_time: float | None = None
    error: str | None = None

    @property
    def ok(self) -> bool:
        """Return True if the file was hashed successfully."""
        return self.status is HashStatus.OK and self.sha256 is not None


def _validate_target_path(
    target: Path,
    *,
    follow_symlinks: bool,
    root_dir: Path | None,
) -> None:
    """Validate symlink policy and optional root-directory confinement."""
    if "\x00" in os.fspath(target):
        raise PathTraversalError("Target path contains an invalid null byte.")

    if not follow_symlinks and target.is_symlink():
        raise SymlinkSkippedError(
            errno.ELOOP,
            "Symbolic links are skipped by default.",
            str(target),
        )

    if root_dir is not None:
        resolved_root = root_dir.resolve()
        if not follow_symlinks:
            # Check lexical/parent path confinement without chasing a final symlink.
            normalized_parent = target.parent.resolve()
            if not normalized_parent.is_relative_to(resolved_root):
                raise PathTraversalError(
                    f"Path '{target}' escapes authorized root '{resolved_root}'."
                )
        if not is_path_within(target, resolved_root):
            raise PathTraversalError(
                f"Path '{target}' resolves outside authorized root '{resolved_root}'."
            )


def _hash_open_file(
    target: Path,
    *,
    chunk_size: int,
    follow_symlinks: bool,
    root_dir: Path | None,
) -> tuple[str, int, float]:
    """Open ``target`` strictly read-only, stream chunks into SHA-256, and return metadata."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")

    _validate_target_path(target, follow_symlinks=follow_symlinks, root_dir=root_dir)

    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    if not follow_symlinks and hasattr(os, "O_NOFOLLOW"):
        open_flags |= os.O_NOFOLLOW

    try:
        fd = os.open(os.fspath(target), open_flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP and not follow_symlinks:
            raise SymlinkSkippedError(
                errno.ELOOP,
                "Symbolic links are skipped by default.",
                str(target),
            ) from exc
        if exc.errno == errno.ENXIO:
            raise OSError(
                errno.EINVAL,
                "Target path is not a regular file.",
                str(target),
            ) from exc
        raise

    hasher = hashlib.new(HASH_ALGORITHM)
    try:
        file_stat = os.fstat(fd)
        if stat.S_ISDIR(file_stat.st_mode):
            raise IsADirectoryError(errno.EISDIR, "Target path is a directory.", str(target))
        if not stat.S_ISREG(file_stat.st_mode):
            raise OSError(
                errno.EINVAL,
                "Target path is not a regular file.",
                str(target),
            )

        with os.fdopen(fd, "rb", closefd=True) as stream:
            fd = -1  # Ownership transferred to stream context manager.
            while chunk := stream.read(chunk_size):
                hasher.update(chunk)

        return hasher.hexdigest(), file_stat.st_size, file_stat.st_mtime
    finally:
        if fd >= 0:
            os.close(fd)


def compute_sha256(
    file_path: Path | str,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    follow_symlinks: bool = FOLLOW_SYMLINKS_DEFAULT,
    root_dir: Path | str | None = None,
) -> str:
    """Calculate the SHA-256 hex digest of a file using chunked read-only streaming.

    Raises:
        ValueError: If ``chunk_size`` is not positive or path escapes ``root_dir``.
        SymlinkSkippedError: If ``file_path`` is a symlink and ``follow_symlinks`` is False.
        FileNotFoundError: If ``file_path`` does not exist.
        PermissionError: If ``file_path`` cannot be read due to permissions.
        IsADirectoryError: If ``file_path`` is a directory.
        OSError: For other filesystem read failures.
    """
    target = Path(file_path)
    root = Path(root_dir) if root_dir is not None else None
    digest, _, _ = _hash_open_file(
        target,
        chunk_size=chunk_size,
        follow_symlinks=follow_symlinks,
        root_dir=root,
    )
    return digest


def hash_file(
    file_path: Path | str,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    follow_symlinks: bool = FOLLOW_SYMLINKS_DEFAULT,
    root_dir: Path | str | None = None,
) -> FileHashResult:
    """Safely hash a file and return a structured :class:`FileHashResult`.

    Expected filesystem and security errors (symlinks, permission errors, missing files,
    directories, path traversal, or I/O errors) are captured in the returned result
    instead of raising unhandled exceptions.
    """
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")

    target = Path(file_path)
    root = Path(root_dir) if root_dir is not None else None

    try:
        digest, size_bytes, modified_time = _hash_open_file(
            target,
            chunk_size=chunk_size,
            follow_symlinks=follow_symlinks,
            root_dir=root,
        )
        return FileHashResult(
            path=target,
            status=HashStatus.OK,
            sha256=digest,
            size_bytes=size_bytes,
            modified_time=modified_time,
        )
    except SymlinkSkippedError as exc:
        return FileHashResult(
            path=target,
            status=HashStatus.SKIPPED_SYMLINK,
            error=str(exc),
        )
    except PathTraversalError as exc:
        return FileHashResult(
            path=target,
            status=HashStatus.OUTSIDE_ROOT,
            error=str(exc),
        )
    except PermissionError as exc:
        return FileHashResult(
            path=target,
            status=HashStatus.PERMISSION_DENIED,
            error=str(exc),
        )
    except FileNotFoundError as exc:
        return FileHashResult(
            path=target,
            status=HashStatus.NOT_FOUND,
            error=str(exc),
        )
    except IsADirectoryError as exc:
        return FileHashResult(
            path=target,
            status=HashStatus.NOT_A_FILE,
            error=str(exc),
        )
    except OSError as exc:
        if exc.errno == errno.EINVAL and "not a regular file" in str(exc).lower():
            return FileHashResult(
                path=target,
                status=HashStatus.NOT_A_FILE,
                error=str(exc),
            )
        return FileHashResult(
            path=target,
            status=HashStatus.READ_ERROR,
            error=str(exc),
        )
