"""Tests for FileGuard's Streamlit dashboard, Plotly charts, and WCAG theme."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

from streamlit.testing.v1 import AppTest

from fileguard.baseline import create_and_save_baseline
from fileguard.dashboard.charts import (
    PANEL_BG,
    SERIES_COLORS,
    build_scan_breakdown_chart,
    build_scan_history_trend_chart,
)
from fileguard.database import DatabaseManager
from fileguard.scanner import scan_against_baseline_file


def _relative_luminance(hex_color: str) -> float:
    raw = hex_color.lstrip("#")
    channels = [int(raw[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
    linear = [
        c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
        for c in channels
    ]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    l1 = _relative_luminance(fg_hex)
    l2 = _relative_luminance(bg_hex)
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def test_streamlit_theme_meets_wcag_aa_contrast() -> None:
    config_path = Path(__file__).resolve().parent.parent / ".streamlit" / "config.toml"
    config = tomllib.loads(config_path.read_text(encoding="utf-8"))
    theme = config["theme"]

    assert theme["base"] == "dark"
    assert theme["backgroundColor"] == "#0B0D14"
    assert theme["secondaryBackgroundColor"] == "#11141C"
    assert config["browser"]["gatherUsageStats"] is False

    # Primary button text (#FFFFFF and theme textColor) against primaryColor must pass WCAG AA (>= 4.5:1)
    assert _contrast_ratio("#FFFFFF", theme["primaryColor"]) >= 4.5
    assert _contrast_ratio(theme["textColor"], theme["primaryColor"]) >= 4.5
    assert _contrast_ratio(theme["textColor"], theme["backgroundColor"]) >= 4.5
    assert _contrast_ratio(theme["textColor"], theme["secondaryBackgroundColor"]) >= 4.5


def test_dashboard_modules_import_and_build_real_plotly_figures(tmp_path: Path) -> None:
    import app as streamlit_app  # noqa: PLC0415

    assert len(streamlit_app.PAGES) == 9
    assert "Baselines" in streamlit_app.PAGES
    assert "Hash inspector" in streamlit_app.PAGES

    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "file_a.txt").write_text("alpha", encoding="utf-8")

    external = tmp_path / "external"
    baseline_path = external / "baselines" / "dash.json"
    create_and_save_baseline(monitored, baseline_path)

    (monitored / "file_a.txt").write_text("beta", encoding="utf-8")
    report = scan_against_baseline_file(monitored, baseline_path)

    db = DatabaseManager(external / "fileguard.db")
    db.record_scan(report)
    scans = db.list_scans()

    breakdown_fig = build_scan_breakdown_chart(report.summary.to_dict())
    assert len(breakdown_fig.data) == 1
    assert breakdown_fig.layout.paper_bgcolor == PANEL_BG
    assert breakdown_fig.layout.plot_bgcolor == PANEL_BG

    trend_fig = build_scan_history_trend_chart(scans)
    assert len(trend_fig.data) == 4
    # No hardcoded dtick=1 on trend y-axis so large change counts scale cleanly.
    assert trend_fig.layout.yaxis.dtick is None
    # Legend placed below plot (y < 0) to prevent colliding with title on narrow screens.
    assert trend_fig.layout.legend.y < 0

    # Semantic color consistency across breakdown and trend charts.
    breakdown_colors = list(breakdown_fig.data[0].marker.color)
    assert breakdown_colors[1] == SERIES_COLORS["added"]
    assert breakdown_colors[2] == SERIES_COLORS["modified"]
    assert breakdown_colors[3] == SERIES_COLORS["deleted"]
    assert breakdown_colors[4] == SERIES_COLORS["unreadable"]
    assert breakdown_colors[5] == SERIES_COLORS["skipped_symlink"]

    trend_colors = {trace.name: trace.marker.color for trace in trend_fig.data}
    assert trend_colors["Modified"] == SERIES_COLORS["modified"]
    assert trend_colors["Added"] == SERIES_COLORS["added"]
    assert trend_colors["Deleted"] == SERIES_COLORS["deleted"]
    assert trend_colors["Unreadable"] == SERIES_COLORS["unreadable"]
    assert trend_colors["Unreadable"] != SERIES_COLORS["skipped_symlink"]
    # Large-count scaling: yaxis must not force dtick=1 when counts scale to hundreds.
    large_scans = [
        {
            "id": 42,
            "scanned_at": "2026-11-28T20:00:00+00:00",
            "summary": {
                "added_count": 120,
                "modified_count": 500,
                "deleted_count": 40,
                "unreadable_count": 10,
            },
        }
    ]
    large_trend_fig = build_scan_history_trend_chart(large_scans)
    assert large_trend_fig.layout.yaxis.dtick is None


def test_create_baseline_and_scan_results_export_error_handling(
    tmp_path: Path, monkeypatch
) -> None:
    data_dir = tmp_path / "fg_data"
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    (monitored / "alpha.txt").write_text("hello", encoding="utf-8")

    app_path = str(Path(__file__).resolve().parent.parent / "app.py")
    monkeypatch.setenv("FILEGUARD_DATA_DIR", str(data_dir))
    at = AppTest.from_file(app_path, default_timeout=15).run()
    assert not at.exception

    # ST-02 Create baseline: explicit form submission creates baseline and expands details.
    at.sidebar.radio[0].set_value("Create baseline").run()
    assert not at.exception
    at.text_input[0].set_value(str(monitored))
    at.text_input[1].set_value("smoke-base")
    at.button[1].click().run()  # form_submit_button "Create SHA-256 baseline"
    assert not at.exception
    assert any("Baseline saved" in s.value for s in at.success)

    # Create a scan so Scan results has active data.
    baseline_path = data_dir / "baselines" / "smoke-base.json"
    (monitored / "alpha.txt").write_text("changed", encoding="utf-8")
    report = scan_against_baseline_file(monitored, baseline_path)
    db = DatabaseManager(data_dir / "fileguard.db")
    db.record_scan(report)

    at.sidebar.radio[0].set_value("Scan results").run()
    assert not at.exception
    # Save JSON & CSV to reports directory succeeds.
    at.button[0].click().run()
    assert not at.exception
    assert any("Saved" in s.value for s in at.success)

    # Error handling when reports_dir cannot be written inside monitored directory.
    nested_data = monitored / ".fileguard"
    monkeypatch.setenv("FILEGUARD_DATA_DIR", str(nested_data))
    at2 = AppTest.from_file(app_path, default_timeout=15).run()
    assert not at2.exception
    at2.session_state["active_scan_report"] = report.to_dict()
    at2.sidebar.radio[0].set_value("Scan results").run()
    at2.button[0].click().run()
    assert not at2.exception
    assert any("Unable to save reports" in e.value for e in at2.error)


def test_run_scan_switches_baseline_keys_cleanly(tmp_path: Path, monkeypatch) -> None:
    data_dir = tmp_path / "fg_data"
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()
    (dir_a / "a.txt").write_text("one", encoding="utf-8")
    (dir_b / "b.txt").write_text("two", encoding="utf-8")

    create_and_save_baseline(dir_a, data_dir / "baselines" / "alpha.json", follow_symlinks=False)
    create_and_save_baseline(dir_b, data_dir / "baselines" / "beta.json", follow_symlinks=True)

    app_path = str(Path(__file__).resolve().parent.parent / "app.py")
    monkeypatch.setenv("FILEGUARD_DATA_DIR", str(data_dir))
    at = AppTest.from_file(app_path, default_timeout=15).run()
    assert not at.exception

    at.sidebar.radio[0].set_value("Run integrity scan").run()
    assert not at.exception
    assert at.selectbox[0].value == "alpha.json"
    assert at.text_input[0].value == str(dir_a.resolve())
    assert at.checkbox[0].value is False

    # Switching baseline manifest must update target directory and symlink checkbox without stale state.
    at.selectbox[0].set_value("beta.json").run()
    assert not at.exception
    assert at.text_input[0].value == str(dir_b.resolve())
    assert at.checkbox[0].value is True

    # Running a scan surfaces inline summary metrics and persists to SQLite.
    at.button[0].click().run()
    assert not at.exception
    assert any(m.label == "Unchanged" and m.value == "1" for m in at.metric)


def test_overview_history_baselines_inspector_settings_and_about(
    tmp_path: Path, monkeypatch
) -> None:
    data_dir = tmp_path / "fg_data"
    monitored = tmp_path / "monitored"
    monitored.mkdir()
    sample_file = monitored / "config.txt"
    sample_file.write_text("v1", encoding="utf-8")

    baseline_path = data_dir / "baselines" / "prod.json"
    create_and_save_baseline(monitored, baseline_path)

    # Create an invalid manifest to verify overview validation note / warning surfacing.
    (data_dir / "baselines" / "broken.json").write_text("{bad json", encoding="utf-8")

    sample_file.write_text("v2", encoding="utf-8")
    report = scan_against_baseline_file(monitored, baseline_path)
    db = DatabaseManager(data_dir / "fileguard.db")
    scan_id = db.record_scan(report)

    app_path = str(Path(__file__).resolve().parent.parent / "app.py")
    monkeypatch.setenv("FILEGUARD_DATA_DIR", str(data_dir))
    at = AppTest.from_file(app_path, default_timeout=15).run()
    assert not at.exception

    # ST-01 Overview: warning for invalid baseline and informational metrics with delta_color="off".
    assert any("broken.json" in w.value for w in at.warning)
    assert len(at.metric) == 4
    assert all(m.proto.color == 2 for m in at.metric)  # 2 == MetricProto.Color.GRAY (delta_color="off")

    # ST-04 Scan results: human-readable filter/search and clean error handling.
    at.sidebar.radio[0].set_value("Scan results").run()
    assert not at.exception
    assert any(m.label == "Unreadable / Symlinks" for m in at.metric)

    # ST-05 Scan history: direct navigation to Scan results & confirmed single-scan delete.
    at.sidebar.radio[0].set_value("Scan history").run()
    assert not at.exception
    at.button[0].click().run()  # "Open in Scan results"
    assert not at.exception
    assert at.sidebar.radio[0].value == "Scan results"
    assert at.session_state["active_scan_id"] == scan_id

    at.sidebar.radio[0].set_value("Scan history").run()
    at.checkbox[0].check().run()
    # Second button is "Delete selected scan".
    at.button[1].click().run()
    assert not at.exception
    assert db.get_scan(scan_id) is None
    assert "active_scan_id" not in at.session_state

    # Baselines page: manifest validator tab.
    at.sidebar.radio[0].set_value("Baselines").run()
    assert not at.exception
    valid_json = json.dumps(json.loads(baseline_path.read_text(encoding="utf-8")))
    at.text_area[0].set_value(valid_json).run()
    at.button[0].click().run()
    assert not at.exception
    assert any("Manifest valid" in s.value for s in at.success)

    # Hash inspector page.
    at.sidebar.radio[0].set_value("Hash inspector").run()
    assert not at.exception
    at.text_input[0].set_value(str(sample_file)).run()
    at.button[0].click().run()
    assert not at.exception
    assert any("SHA-256 digest computed" in s.value for s in at.success)

    # Settings page: table instead of st.code, and clear history pops active_scan_id.
    at.sidebar.radio[0].set_value("Settings").run()
    assert not at.exception
    assert len(at.code) == 0
    assert len(at.table) == 1
    at.session_state["active_scan_id"] = 999
    at.session_state["active_scan_report"] = report.to_dict()
    at.checkbox[0].check().run()
    at.button[0].click().run()
    assert not at.exception
    assert "active_scan_id" not in at.session_state
    assert "active_scan_report" not in at.session_state

    # ST-07 About FileGuard: no dangling empty Threat-model limit bullet or AI cliché title.
    at.sidebar.radio[0].set_value("About FileGuard").run()
    assert not at.exception
    about_md = "\n".join(m.value for m in at.markdown)
    assert "Threat-model limit" not in about_md
    assert "Honest Threat Model" not in about_md
    assert "Security principles and limitations" in about_md
