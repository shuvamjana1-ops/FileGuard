"""Smoke tests for the Python environment, dependencies, and config helpers."""

from __future__ import annotations

import hashlib
import importlib
import json
import sqlite3
import sys
from pathlib import Path

import pytest

from fileguard import APP_NAME, APP_VERSION
from fileguard.config import (
    BASELINE_SCHEMA_VERSION,
    DEFAULT_CHUNK_SIZE,
    FOLLOW_SYMLINKS_DEFAULT,
    HASH_ALGORITHM,
    ensure_external_data_dir,
    get_app_paths,
    is_path_within,
)


def test_python_version_is_311_or_higher() -> None:
    assert sys.version_info >= (3, 11)


@pytest.mark.parametrize("module_name", ["streamlit", "plotly", "pytest"])
def test_required_third_party_packages_importable(module_name: str) -> None:
    module = importlib.import_module(module_name)
    assert module is not None


def test_standard_library_capabilities() -> None:
    assert HASH_ALGORITHM in hashlib.algorithms_guaranteed
    assert sqlite3.sqlite_version_info >= (3, 35, 0)
    assert json.loads(json.dumps({"ok": True})) == {"ok": True}


def test_default_security_constants() -> None:
    assert APP_NAME == "FileGuard"
    assert APP_VERSION
    assert DEFAULT_CHUNK_SIZE == 65_536
    assert BASELINE_SCHEMA_VERSION == 1
    assert FOLLOW_SYMLINKS_DEFAULT is False


def test_get_app_paths_uses_override(tmp_path: Path) -> None:
    custom_dir = tmp_path / "fg_data"
    paths = get_app_paths(custom_dir)
    assert paths.data_dir == custom_dir.resolve()
    assert paths.baselines_dir == custom_dir.resolve() / "baselines"
    assert paths.reports_dir == custom_dir.resolve() / "reports"
    assert paths.database_path == custom_dir.resolve() / "fileguard.db"


def test_is_path_within_blocks_traversal_and_sibling_prefixes(tmp_path: Path) -> None:
    monitored = tmp_path / "monitored"
    sibling = tmp_path / "monitored_extra"
    monitored.mkdir()
    sibling.mkdir()

    inside = monitored / "sub" / "file.txt"
    traversal = monitored / ".." / "monitored_extra" / "secret.txt"

    assert is_path_within(inside, monitored) is True
    assert is_path_within(sibling / "file.txt", monitored) is False
    assert is_path_within(traversal, monitored) is False


def test_ensure_external_data_dir_rejects_inside_monitored(tmp_path: Path) -> None:
    monitored = tmp_path / "target"
    nested_data = monitored / ".fileguard"
    external_data = tmp_path / "external_data"
    monitored.mkdir()

    with pytest.raises(ValueError, match="outside the monitored directory"):
        ensure_external_data_dir(nested_data, monitored)

    with pytest.raises(ValueError, match="outside the monitored directory"):
        ensure_external_data_dir(monitored, monitored)

    assert ensure_external_data_dir(external_data, monitored) == external_data.resolve()
