"""Phase 2 pytest suite for the FileGuard SHA-256 hashing engine."""

from __future__ import annotations

import errno
import hashlib
import os
from pathlib import Path

import pytest

from fileguard.hashing import (
    FileHashResult,
    HashStatus,
    PathTraversalError,
    SymlinkSkippedError,
    compute_sha256,
    hash_file,
)

EMPTY_FILE_SHA256 = hashlib.sha256(b"").hexdigest()


def test_sha256_consistency_matches_known_digest(tmp_path: Path) -> None:
    sample = tmp_path / "sample.txt"
    payload = b"FileGuard integrity verification test payload\n"
    sample.write_bytes(payload)
    expected = hashlib.sha256(payload).hexdigest()

    first_digest = compute_sha256(sample)
    second_digest = compute_sha256(sample, chunk_size=7)

    assert first_digest == expected
    assert second_digest == expected
    assert len(first_digest) == 64


def test_hash_empty_file(tmp_path: Path) -> None:
    empty_file = tmp_path / "empty.bin"
    empty_file.write_bytes(b"")

    result = hash_file(empty_file, root_dir=tmp_path)

    assert isinstance(result, FileHashResult)
    assert result.ok is True
    assert result.status is HashStatus.OK
    assert result.sha256 == EMPTY_FILE_SHA256
    assert result.size_bytes == 0
    assert result.modified_time is not None
    assert result.error is None


def test_hash_large_file_with_chunked_streaming(tmp_path: Path) -> None:
    large_file = tmp_path / "large.bin"
    # 5 MiB deterministic payload across many 64 KiB chunks.
    block = bytes(range(256)) * 4096  # 1 MiB
    expected_hasher = hashlib.sha256()

    with large_file.open("wb") as fh:
        for idx in range(5):
            chunk = bytes([(b + idx) % 256 for b in block[:4096]]) * 256
            fh.write(chunk)
            expected_hasher.update(chunk)

    result = hash_file(large_file, chunk_size=65_536, root_dir=tmp_path)

    assert result.ok is True
    assert result.sha256 == expected_hasher.hexdigest()
    assert result.size_bytes == 5 * 1024 * 1024


def test_hash_file_does_not_modify_monitored_file(tmp_path: Path) -> None:
    target = tmp_path / "readonly_check.txt"
    original_bytes = b"immutable content"
    target.write_bytes(original_bytes)
    before_stat = target.stat()

    result = hash_file(target, root_dir=tmp_path)

    after_stat = target.stat()
    assert result.ok is True
    assert target.read_bytes() == original_bytes
    assert after_stat.st_mtime_ns == before_stat.st_mtime_ns
    assert after_stat.st_size == before_stat.st_size


def test_symlink_skipped_by_default(tmp_path: Path) -> None:
    real_file = tmp_path / "real.txt"
    real_file.write_text("target data", encoding="utf-8")
    link_path = tmp_path / "link.txt"
    link_path.symlink_to(real_file)

    with pytest.raises(SymlinkSkippedError):
        compute_sha256(link_path, root_dir=tmp_path)

    result = hash_file(link_path, root_dir=tmp_path)
    assert result.ok is False
    assert result.status is HashStatus.SKIPPED_SYMLINK
    assert result.sha256 is None
    assert result.error is not None


def test_symlink_followed_when_explicitly_enabled_within_root(tmp_path: Path) -> None:
    real_file = tmp_path / "real.txt"
    real_file.write_bytes(b"linked-inside")
    link_path = tmp_path / "link.txt"
    link_path.symlink_to(real_file)

    result = hash_file(link_path, follow_symlinks=True, root_dir=tmp_path)

    assert result.ok is True
    assert result.sha256 == hashlib.sha256(b"linked-inside").hexdigest()


def test_symlink_pointing_outside_root_is_blocked_even_when_following(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    outside = tmp_path / "outside"
    monitored.mkdir()
    outside.mkdir()

    secret = outside / "secret.txt"
    secret.write_bytes(b"outside-root")
    escape_link = monitored / "escape.txt"
    escape_link.symlink_to(secret)

    with pytest.raises(PathTraversalError):
        compute_sha256(escape_link, follow_symlinks=True, root_dir=monitored)

    result = hash_file(escape_link, follow_symlinks=True, root_dir=monitored)
    assert result.ok is False
    assert result.status is HashStatus.OUTSIDE_ROOT


def test_path_traversal_outside_root_is_blocked(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    outside = tmp_path / "outside"
    monitored.mkdir()
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_bytes(b"do not read")

    traversal_path = monitored / ".." / "outside" / "secret.txt"

    with pytest.raises(PathTraversalError):
        compute_sha256(traversal_path, root_dir=monitored)

    result = hash_file(traversal_path, root_dir=monitored)
    assert result.ok is False
    assert result.status is HashStatus.OUTSIDE_ROOT


def test_permission_error_handled_safely(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    restricted = tmp_path / "restricted.txt"
    restricted.write_bytes(b"top secret")

    def deny_open(*_args: object, **_kwargs: object) -> int:
        raise PermissionError(errno.EACCES, "Permission denied", str(restricted))

    monkeypatch.setattr(os, "open", deny_open)

    with pytest.raises(PermissionError):
        compute_sha256(restricted, root_dir=tmp_path)

    result = hash_file(restricted, root_dir=tmp_path)
    assert result.ok is False
    assert result.status is HashStatus.PERMISSION_DENIED
    assert result.sha256 is None
    assert "Permission denied" in (result.error or "")


@pytest.mark.skipif(
    not hasattr(os, "geteuid") or os.geteuid() == 0,
    reason="POSIX chmod 000 is bypassed when running as root (UID 0).",
)
def test_permission_error_with_real_chmod_for_non_root(tmp_path: Path) -> None:
    restricted = tmp_path / "chmod_denied.txt"
    restricted.write_bytes(b"locked")
    restricted.chmod(0o000)
    try:
        result = hash_file(restricted, root_dir=tmp_path)
        assert result.ok is False
        assert result.status is HashStatus.PERMISSION_DENIED
    finally:
        restricted.chmod(0o600)


def test_missing_file_and_directory_handled_safely(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.txt"
    missing_result = hash_file(missing, root_dir=tmp_path)
    assert missing_result.ok is False
    assert missing_result.status is HashStatus.NOT_FOUND

    sub_dir = tmp_path / "subdir"
    sub_dir.mkdir()
    dir_result = hash_file(sub_dir, root_dir=tmp_path)
    assert dir_result.ok is False
    assert dir_result.status is HashStatus.NOT_A_FILE


def test_generic_os_read_error_handled_safely(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = tmp_path / "io_error.txt"
    target.write_bytes(b"data")

    def fail_open(*_args: object, **_kwargs: object) -> int:
        raise OSError(errno.EIO, "Input/output error", str(target))

    monkeypatch.setattr(os, "open", fail_open)

    result = hash_file(target, root_dir=tmp_path)
    assert result.ok is False
    assert result.status is HashStatus.READ_ERROR
    assert result.sha256 is None


def test_invalid_chunk_size_raises_value_error(tmp_path: Path) -> None:
    sample = tmp_path / "sample.txt"
    sample.write_bytes(b"abc")

    with pytest.raises(ValueError, match="chunk_size"):
        compute_sha256(sample, chunk_size=0)

    with pytest.raises(ValueError, match="chunk_size"):
        hash_file(sample, chunk_size=-1024)
