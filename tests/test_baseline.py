"""Phase 3 pytest suite for the FileGuard Baseline Manager."""

from __future__ import annotations

import errno
import hashlib
import json
import os
from pathlib import Path

import pytest

from fileguard.baseline import (
    LOCAL_BASELINE_SECURITY_NOTICE,
    BaselineExistsError,
    BaselineManifest,
    InvalidBaselineError,
    create_and_save_baseline,
    create_baseline,
    list_baselines,
    load_baseline,
    save_baseline,
    validate_manifest_data,
)
from fileguard.hashing import HashStatus


def test_create_and_load_baseline_roundtrip(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    nested = monitored / "configs" / "nested"
    nested.mkdir(parents=True)

    file_a = monitored / "alpha.txt"
    file_b = nested / "app.conf"
    file_a.write_bytes(b"hello world")
    file_b.write_bytes(b"port=8080\n")

    manifest_path = tmp_path / "baselines" / "prod.json"
    created = create_and_save_baseline(monitored, manifest_path)

    assert manifest_path.exists()
    assert created.file_count == 2
    assert created.skipped_count == 0
    assert created.total_size_bytes == len(b"hello world") + len(b"port=8080\n")
    assert created.security_notice == LOCAL_BASELINE_SECURITY_NOTICE
    assert sorted(created.files.keys()) == ["alpha.txt", "configs/nested/app.conf"]
    assert created.files["alpha.txt"].sha256 == hashlib.sha256(b"hello world").hexdigest()
    assert created.files["configs/nested/app.conf"].size_bytes == len(b"port=8080\n")

    loaded = load_baseline(manifest_path)
    assert isinstance(loaded, BaselineManifest)
    assert loaded == created


def test_create_baseline_on_empty_directory(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty_target"
    empty_dir.mkdir()
    manifest_path = tmp_path / "baselines" / "empty.json"

    manifest = create_and_save_baseline(empty_dir, manifest_path)

    assert manifest.file_count == 0
    assert manifest.skipped_count == 0
    assert manifest.total_size_bytes == 0
    assert manifest.files == {}
    assert load_baseline(manifest_path) == manifest


def test_never_silently_overwrite_existing_baseline(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    sample = monitored / "doc.txt"
    sample.write_bytes(b"v1")

    manifest_path = tmp_path / "baselines" / "trusted.json"
    first = create_and_save_baseline(monitored, manifest_path)

    sample.write_bytes(b"v2-modified")
    with pytest.raises(BaselineExistsError, match="silently overwrite"):
        create_and_save_baseline(monitored, manifest_path)

    # Original trusted baseline must remain untouched after failed overwrite attempt.
    still_first = load_baseline(manifest_path)
    assert still_first.files["doc.txt"].sha256 == first.files["doc.txt"].sha256

    # Explicit overwrite=True replaces the baseline intentionally.
    replaced = create_and_save_baseline(monitored, manifest_path, overwrite=True)
    assert replaced.files["doc.txt"].sha256 == hashlib.sha256(b"v2-modified").hexdigest()
    assert load_baseline(manifest_path) == replaced


def test_refuses_saving_baseline_inside_monitored_directory(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "file.txt").write_bytes(b"abc")

    inside_manifest = monitored / "baseline.json"
    nested_manifest = monitored / "sub" / "baseline.json"

    with pytest.raises(ValueError, match="outside the monitored directory"):
        create_and_save_baseline(monitored, inside_manifest)

    manifest = create_baseline(monitored)
    with pytest.raises(ValueError, match="outside the monitored directory"):
        save_baseline(manifest, nested_manifest)


def test_baseline_skips_file_and_directory_symlinks_by_default(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    outside = tmp_path / "outside"
    monitored.mkdir()
    outside.mkdir()

    real_file = monitored / "real.txt"
    real_file.write_bytes(b"real content")
    (monitored / "link_file.txt").symlink_to(real_file)

    outside_dir = outside / "external"
    outside_dir.mkdir()
    (outside_dir / "secret.txt").write_bytes(b"do not scan")
    (monitored / "link_dir").symlink_to(outside_dir)

    manifest = create_baseline(monitored)

    assert list(manifest.files.keys()) == ["real.txt"]
    assert manifest.file_count == 1
    assert manifest.skipped_count == 2
    skipped_map = {item.relative_path: item.status for item in manifest.skipped_files}
    assert skipped_map == {
        "link_dir": HashStatus.SKIPPED_SYMLINK.value,
        "link_file.txt": HashStatus.SKIPPED_SYMLINK.value,
    }


def test_baseline_handles_permission_errors_without_aborting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    good = monitored / "readable.txt"
    blocked = monitored / "locked.txt"
    good.write_bytes(b"ok")
    blocked.write_bytes(b"locked")

    real_open = os.open

    def selective_open(path: object, flags: int, *args: object, **kwargs: object) -> int:
        if os.fspath(path).endswith("locked.txt"):
            raise PermissionError(errno.EACCES, "Permission denied", os.fspath(path))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", selective_open)

    manifest = create_baseline(monitored)

    assert list(manifest.files.keys()) == ["readable.txt"]
    assert manifest.skipped_count == 1
    assert manifest.skipped_files[0].relative_path == "locked.txt"
    assert manifest.skipped_files[0].status == HashStatus.PERMISSION_DENIED.value


def test_invalid_baseline_files_raise_invalid_baseline_error(tmp_path: Path) -> None:
    # 1. Malformed JSON
    malformed = tmp_path / "malformed.json"
    malformed.write_text("{not-json", encoding="utf-8")
    with pytest.raises(InvalidBaselineError, match="Malformed JSON"):
        load_baseline(malformed)

    # 2. Non-object JSON
    array_json = tmp_path / "array.json"
    array_json.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(InvalidBaselineError, match="JSON object"):
        load_baseline(array_json)

    # 3. Missing file raises FileNotFoundError
    with pytest.raises(FileNotFoundError):
        load_baseline(tmp_path / "missing.json")

    # 4. Directory path raises InvalidBaselineError
    sub = tmp_path / "dir_as_file"
    sub.mkdir()
    with pytest.raises(InvalidBaselineError, match="directory"):
        load_baseline(sub)


@pytest.mark.parametrize(
    "mutator,expected_match",
    [
        (lambda d: d.update({"schema_version": 99}), "schema_version"),
        (lambda d: d.update({"schema_version": True}), "schema_version"),
        (lambda d: d.update({"hash_algorithm": "md5"}), "hash_algorithm"),
        (lambda d: d.update({"follow_symlinks": "no"}), "follow_symlinks"),
        (lambda d: d.update({"file_count": 5}), "file_count"),
        (lambda d: d.update({"total_size_bytes": 999}), "total_size_bytes"),
        (
            lambda d: d["files"].update(
                {
                    "../escape.txt": {
                        "sha256": "a" * 64,
                        "size_bytes": 1,
                        "modified_time": 1.0,
                        "modified_at": "2026-01-01T00:00:00+00:00",
                    }
                }
            ),
            "traversal",
        ),
        (
            lambda d: d["files"].update(
                {
                    "/etc/passwd": {
                        "sha256": "a" * 64,
                        "size_bytes": 1,
                        "modified_time": 1.0,
                        "modified_at": "2026-01-01T00:00:00+00:00",
                    }
                }
            ),
            "relative",
        ),
        (
            lambda d: d["files"]["ok.txt"].update({"sha256": "not-a-valid-sha256"}),
            "SHA-256",
        ),
        (
            lambda d: d["files"]["ok.txt"].update({"size_bytes": -10}),
            "size_bytes",
        ),
    ],
)
def test_validate_manifest_data_rejects_corrupted_fields(
    tmp_path: Path,
    mutator: object,
    expected_match: str,
) -> None:
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "ok.txt").write_bytes(b"ok")
    valid_dict = create_baseline(monitored).to_dict()

    mutator(valid_dict)  # type: ignore[operator]

    with pytest.raises(InvalidBaselineError, match=expected_match):
        validate_manifest_data(valid_dict)


def test_list_baselines_reports_valid_and_invalid_manifests(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    baselines_dir = tmp_path / "baselines"
    monitored.mkdir()
    baselines_dir.mkdir()
    (monitored / "readme.txt").write_bytes(b"hi")

    create_and_save_baseline(monitored, baselines_dir / "good.json")
    (baselines_dir / "corrupt.json").write_text(json.dumps({"bad": True}), encoding="utf-8")

    items = list_baselines(baselines_dir)
    assert len(items) == 2

    by_name = {item["name"]: item for item in items}
    assert by_name["good.json"]["valid"] is True
    assert by_name["good.json"]["file_count"] == 1
    assert by_name["corrupt.json"]["valid"] is False
    assert by_name["corrupt.json"]["error"] is not None
