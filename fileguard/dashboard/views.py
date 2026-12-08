"""Modular Streamlit page renderers for FileGuard — File Integrity Monitor."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import streamlit as st

from fileguard import APP_NAME, APP_SUBTITLE, APP_VERSION
from fileguard.baseline import (
    LOCAL_BASELINE_SECURITY_NOTICE,
    BaselineExistsError,
    InvalidBaselineError,
    create_and_save_baseline,
    list_baselines,
    load_baseline,
    resolve_baseline_path,
    validate_manifest_data,
)
from fileguard.bridge import MAX_VALIDATE_JSON_BYTES, ensure_demo_workspace
from fileguard.config import (
    DEFAULT_CHUNK_SIZE,
    FOLLOW_SYMLINKS_DEFAULT,
    HASH_ALGORITHM,
    AppPaths,
)
from fileguard.dashboard.charts import (
    build_scan_breakdown_chart,
    build_scan_history_trend_chart,
)
from fileguard.database import DatabaseManager
from fileguard.hashing import hash_file
from fileguard.reporting import (
    build_csv_report,
    build_json_report,
    export_report_csv,
    export_report_json,
    make_report_filename,
    resolve_report_path,
)
from fileguard.scanner import CHANGE_ADVISORY_NOTE, scan_against_baseline_file

_CHANGE_TYPE_LABELS: dict[str, str] = {
    "modified": "Modified",
    "added": "Added",
    "deleted": "Deleted",
    "unreadable": "Unreadable",
    "skipped_symlink": "Skipped symlink",
}

_SCAN_STATUS_LABELS: dict[str, str] = {
    "all": "All statuses",
    "clean": "Clean",
    "changes_detected": "Changes detected",
    "completed_with_warnings": "Completed with warnings",
}


def _format_utc_timestamp(raw: str | None) -> str:
    """Format an ISO-8601 timestamp as 'YYYY-MM-DD HH:MM:SS UTC'."""
    if not raw:
        return "-"
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        else:
            parsed = parsed.astimezone(timezone.utc)
        return parsed.strftime("%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        return str(raw)


def _navigate_to(page: str) -> None:
    """Schedule a programmatic sidebar page switch on the next rerun."""
    st.session_state["pending_nav_page"] = page
    st.rerun()


def _flatten_findings(report_dict: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for bucket in ("modified", "added", "deleted", "unreadable_or_skipped"):
        for item in report_dict.get(bucket, []):
            rows.append(item)
    return rows


def _breakdown_table_rows(summary: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {"Category": "Unchanged", "Count": int(summary.get("unchanged_count", 0))},
        {"Category": "Added", "Count": int(summary.get("added_count", 0))},
        {"Category": "Modified", "Count": int(summary.get("modified_count", 0))},
        {"Category": "Deleted", "Count": int(summary.get("deleted_count", 0))},
        {"Category": "Unreadable", "Count": int(summary.get("unreadable_count", 0))},
        {"Category": "Skipped symlinks", "Count": int(summary.get("skipped_symlink_count", 0))},
    ]


def _render_status_banner(
    status_value: str,
    summary: dict[str, Any],
    *,
    scan_id: int | None = None,
) -> None:
    prefix = f"Scan #{scan_id}: " if scan_id is not None else ""
    if status_value == "clean":
        st.success(
            f"{prefix}No changes detected ({summary.get('unchanged_count', 0)} unchanged)"
        )
    elif status_value == "completed_with_warnings":
        st.warning(
            f"{prefix}Completed with warnings "
            f"({summary.get('unreadable_count', 0)} unreadable, "
            f"{summary.get('skipped_symlink_count', 0)} symlinks skipped)"
        )
    else:
        st.error(
            f"{prefix}Integrity changes detected: "
            f"{summary.get('modified_count', 0)} modified, "
            f"{summary.get('added_count', 0)} added, "
            f"{summary.get('deleted_count', 0)} deleted"
        )


def render_overview(paths: AppPaths, db: DatabaseManager) -> None:
    st.title("Integrity monitoring overview")
    st.caption("Read-only SHA-256 baseline creation, integrity scanning, and local scan history")

    baselines = list_baselines(paths.baselines_dir)
    valid_baselines = [b for b in baselines if b["valid"]]
    invalid_baselines = [b for b in baselines if not b["valid"]]
    stats = db.get_stats()
    recent_scans = db.list_scans(limit=15)

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Saved baselines", len(baselines), f"{len(valid_baselines)} valid", delta_color="off")
    c2.metric("Recorded scans", stats["total_scans"], f"{stats['clean_scans']} clean", delta_color="off")
    c3.metric("Alert scans", stats["alert_scans"], f"{stats['total_modified']} modified", delta_color="off")
    c4.metric(
        "Hash engine",
        HASH_ALGORITHM.upper(),
        f"{DEFAULT_CHUNK_SIZE // 1024} KiB chunks",
        delta_color="off",
    )

    if recent_scans:
        latest = db.get_scan(recent_scans[0]["id"])
        col_trend, col_breakdown = st.columns([3, 2])
        with col_trend:
            st.plotly_chart(
                build_scan_history_trend_chart(recent_scans),
                use_container_width=True,
            )
            st.caption("Stacked change counts across up to 15 recent scans")
            with st.expander("View trend data table"):
                st.dataframe(
                    [
                        {
                            "Scan": f"#{s['id']}",
                            "Timestamp (UTC)": _format_utc_timestamp(s["scanned_at"]),
                            "Status": _SCAN_STATUS_LABELS.get(s["status"], s["status"]),
                            "Modified": s["summary"]["modified_count"],
                            "Added": s["summary"]["added_count"],
                            "Deleted": s["summary"]["deleted_count"],
                            "Unreadable": s["summary"]["unreadable_count"],
                            "Skipped symlinks": s["summary"]["skipped_symlink_count"],
                        }
                        for s in recent_scans
                    ],
                    use_container_width=True,
                    hide_index=True,
                )
        with col_breakdown:
            if latest:
                latest_summary = latest["report"]["summary"]
                st.plotly_chart(
                    build_scan_breakdown_chart(
                        latest_summary,
                        title=f"Latest scan #{latest['id']} breakdown",
                    ),
                    use_container_width=True,
                )
                st.caption(
                    f"Category totals for scan #{latest['id']} "
                    f"({_format_utc_timestamp(latest['report'].get('scanned_at'))})"
                )
                with st.expander("View breakdown data table"):
                    st.dataframe(
                        _breakdown_table_rows(latest_summary),
                        use_container_width=True,
                        hide_index=True,
                    )
    else:
        st.info("No integrity scans recorded yet. Create a baseline and run a scan to view trends")

    st.subheader("Saved baseline manifests")
    if invalid_baselines:
        details = "; ".join(f"{b['name']}: {b['error']}" for b in invalid_baselines)
        st.warning(f"Invalid baseline manifest(s) detected: {details}")

    if baselines:
        st.dataframe(
            [
                {
                    "Manifest": b["name"],
                    "Valid": "Yes" if b["valid"] else "No",
                    "Files": b["file_count"],
                    "Target directory": b["root_directory"] or "-",
                    "Created (UTC)": _format_utc_timestamp(b["created_at"]),
                    "Validation note": b.get("error") or "Valid schema",
                }
                for b in baselines
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info(f"No baseline manifests found in `{paths.baselines_dir}`")


def render_create_baseline(paths: AppPaths) -> None:
    st.title("Create baseline")
    st.caption("Hash readable regular files in an authorized directory and store the manifest externally")

    if st.button("Use demo directory"):
        try:
            demo_dir = ensure_demo_workspace()
            st.session_state["create_baseline_dir"] = str(demo_dir)
            st.session_state["create_baseline_name"] = "demo-baseline"
            st.session_state["create_baseline_demo_notice"] = str(demo_dir)
            st.rerun()
        except OSError as exc:
            st.error(f"Unable to prepare demo directory: {exc}")

    demo_notice = st.session_state.get("create_baseline_demo_notice")
    if demo_notice:
        st.info(f"Demo directory loaded: `{demo_notice}`")

    with st.form("create_baseline_form"):
        directory = st.text_input(
            "Authorized target directory",
            placeholder="Path to directory to snapshot",
            key="create_baseline_dir",
        )
        baseline_name = st.text_input(
            "Baseline manifest name",
            placeholder="e.g. prod-config",
            key="create_baseline_name",
        )
        follow_symlinks = st.checkbox(
            "Follow symbolic links (disabled by default for security)",
            value=FOLLOW_SYMLINKS_DEFAULT,
        )
        confirm_overwrite = st.checkbox(
            "Explicitly confirm overwriting an existing baseline with the same name",
            value=False,
        )
        submitted = st.form_submit_button("Create SHA-256 baseline", type="primary")

    if submitted:
        clean_dir = directory.strip()
        clean_name = baseline_name.strip()
        if not clean_dir or not clean_name:
            st.error("Provide both an authorized target directory and a baseline manifest name")
            return
        try:
            with st.spinner("Hashing files and saving baseline..."):
                output_path = resolve_baseline_path(paths.baselines_dir, clean_name)
                manifest = create_and_save_baseline(
                    clean_dir,
                    output_path,
                    overwrite=confirm_overwrite,
                    follow_symlinks=follow_symlinks,
                )
            st.success(
                f"Baseline saved to `{output_path}` ({manifest.file_count} files hashed, "
                f"{manifest.skipped_count} skipped)"
            )
            with st.expander("View hashed and skipped entries"):
                if manifest.files:
                    st.dataframe(
                        [
                            {
                                "Relative path": rel_path,
                                "SHA-256": entry.sha256,
                                "Size (bytes)": entry.size_bytes,
                                "Modified (UTC)": _format_utc_timestamp(entry.modified_at),
                            }
                            for rel_path, entry in sorted(manifest.files.items())
                        ],
                        use_container_width=True,
                        hide_index=True,
                    )
                else:
                    st.info("No regular files hashed in this baseline")
                if manifest.skipped_files:
                    st.dataframe(
                        [
                            {
                                "Skipped path": entry.relative_path,
                                "Status": _CHANGE_TYPE_LABELS.get(entry.status, entry.status),
                                "Detail": entry.error,
                            }
                            for entry in manifest.skipped_files
                        ],
                        use_container_width=True,
                        hide_index=True,
                    )
        except BaselineExistsError as exc:
            st.warning(str(exc))
        except Exception as exc:
            st.error(str(exc))


def render_run_scan(paths: AppPaths, db: DatabaseManager) -> None:
    st.title("Run integrity scan")
    st.caption("Compare an authorized directory against a validated baseline without modifying files")

    baselines = [b for b in list_baselines(paths.baselines_dir) if b["valid"]]
    if not baselines:
        st.warning("No valid baselines available. Create a baseline first")
        return

    baseline_options = {b["name"]: b for b in baselines}
    selected_name = st.selectbox(
        "Select baseline manifest",
        options=list(baseline_options.keys()),
        key="run_scan_baseline",
    )
    selected = baseline_options[selected_name]

    directory = st.text_input(
        "Target directory to scan",
        value=selected["root_directory"] or "",
        key=f"scan_dir_{selected_name}",
    )
    follow_symlinks = st.checkbox(
        "Follow symbolic links during scan",
        value=bool(selected["follow_symlinks"]),
        key=f"scan_follow_{selected_name}",
    )

    if st.button("Start read-only integrity scan", type="primary"):
        clean_dir = directory.strip()
        if not clean_dir:
            st.error("Provide a target directory to scan")
            return
        try:
            with st.spinner("Scanning directory..."):
                report = scan_against_baseline_file(
                    clean_dir,
                    Path(selected["path"]),
                    follow_symlinks=follow_symlinks,
                )
                scan_id = db.record_scan(report)
            report_dict = report.to_dict()
            st.session_state["active_scan_id"] = scan_id
            st.session_state["active_scan_report"] = report_dict
            st.session_state["last_run_scan_id"] = scan_id
        except Exception as exc:
            st.error(str(exc))
            return

    last_scan_id = st.session_state.get("last_run_scan_id")
    active_report = st.session_state.get("active_scan_report")
    if last_scan_id is not None and active_report and st.session_state.get("active_scan_id") == last_scan_id:
        summary = active_report["summary"]
        _render_status_banner(active_report["status"], summary, scan_id=last_scan_id)
        st.caption(CHANGE_ADVISORY_NOTE)

        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Unchanged", summary["unchanged_count"])
        m2.metric("Modified", summary["modified_count"])
        m3.metric("Added", summary["added_count"])
        m4.metric("Deleted", summary["deleted_count"])
        m5.metric(
            "Unreadable / Symlinks",
            summary["unreadable_count"] + summary["skipped_symlink_count"],
        )

        findings = _flatten_findings(active_report)
        if findings:
            with st.expander("Preview detected findings"):
                st.dataframe(
                    [
                        {
                            "Change type": _CHANGE_TYPE_LABELS.get(
                                item["change_type"], item["change_type"]
                            ),
                            "Relative path": item.get("relative_path", ""),
                            "Reason": item.get("reason") or "-",
                        }
                        for item in findings
                    ],
                    use_container_width=True,
                    hide_index=True,
                )

        if st.button("Open full scan results"):
            _navigate_to("Scan results")


def render_scan_results(paths: AppPaths, db: DatabaseManager) -> None:
    st.title("Scan results")
    st.caption("Search, filter, visualize, and export findings from your latest or selected scan")

    scan_id = st.session_state.get("active_scan_id")
    report_dict = st.session_state.get("active_scan_report")
    if not report_dict:
        recent = db.list_scans(limit=1)
        if recent:
            loaded = db.get_scan(recent[0]["id"])
            if loaded:
                scan_id = loaded["id"]
                report_dict = loaded["report"]

    if not report_dict:
        st.info("No scan results loaded yet. Run an integrity scan first")
        return

    summary = report_dict["summary"]
    _render_status_banner(report_dict["status"], summary, scan_id=scan_id)
    st.caption(report_dict.get("advisory_note") or CHANGE_ADVISORY_NOTE)

    meta_rows = [
        {
            "Scan": f"#{scan_id}" if scan_id is not None else "Unsaved",
            "Timestamp (UTC)": _format_utc_timestamp(report_dict.get("scanned_at")),
            "Duration (ms)": f"{float(report_dict.get('duration_ms', 0.0)):.1f}",
            "Target directory": report_dict.get("target_directory") or "-",
            "Baseline path": report_dict.get("baseline_path") or "-",
            "Follow symlinks": "Yes" if report_dict.get("follow_symlinks") else "No",
        }
    ]
    st.dataframe(meta_rows, use_container_width=True, hide_index=True)

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Unchanged", summary["unchanged_count"])
    c2.metric("Modified", summary["modified_count"])
    c3.metric("Added", summary["added_count"])
    c4.metric("Deleted", summary["deleted_count"])
    c5.metric(
        "Unreadable / Symlinks",
        summary["unreadable_count"] + summary["skipped_symlink_count"],
    )

    st.plotly_chart(build_scan_breakdown_chart(summary), use_container_width=True)
    st.caption("Counts of unchanged, added, modified, deleted, unreadable, and skipped symlink entries")
    with st.expander("View breakdown data table"):
        st.dataframe(_breakdown_table_rows(summary), use_container_width=True, hide_index=True)

    search_query = st.text_input(
        "Search path, hash, or reason",
        value="",
        placeholder="Filter by relative path, SHA-256 digest, or reason",
    )
    selected_types = st.multiselect(
        "Filter by change type",
        options=["modified", "added", "deleted", "unreadable", "skipped_symlink"],
        default=["modified", "added", "deleted", "unreadable", "skipped_symlink"],
        format_func=lambda key: _CHANGE_TYPE_LABELS.get(key, key),
    )

    all_findings = _flatten_findings(report_dict)
    query_lower = search_query.strip().lower()
    filtered = [
        f
        for f in all_findings
        if f["change_type"] in selected_types
        and (
            not query_lower
            or query_lower in str(f.get("relative_path", "")).lower()
            or query_lower in str(f.get("reason", "")).lower()
            or query_lower in str(f.get("baseline_sha256") or "").lower()
            or query_lower in str(f.get("current_sha256") or "").lower()
        )
    ]

    if filtered:
        st.dataframe(
            [
                {
                    "Change type": _CHANGE_TYPE_LABELS.get(f["change_type"], f["change_type"]),
                    "Relative path": f.get("relative_path", ""),
                    "Baseline SHA-256": f.get("baseline_sha256") or "-",
                    "Current SHA-256": f.get("current_sha256") or "-",
                    "Baseline size": (
                        f.get("baseline_size_bytes")
                        if f.get("baseline_size_bytes") is not None
                        else "-"
                    ),
                    "Current size": (
                        f.get("current_size_bytes")
                        if f.get("current_size_bytes") is not None
                        else "-"
                    ),
                    "Modified (UTC)": _format_utc_timestamp(
                        f.get("current_modified_at") or f.get("baseline_modified_at")
                    ),
                    "Reason": f.get("reason") or "-",
                }
                for f in filtered
            ],
            use_container_width=True,
            hide_index=True,
        )
    elif not all_findings:
        st.success("No integrity changes detected in this scan")
    else:
        st.info("No findings match the current filter")

    st.subheader("Export scan report")
    json_content = build_json_report(report_dict)
    csv_content = build_csv_report(report_dict)
    json_name = make_report_filename(report_dict, "json")
    csv_name = make_report_filename(report_dict, "csv")

    dl1, dl2, dl3 = st.columns(3)
    dl1.download_button("Download JSON report", data=json_content, file_name=json_name, mime="application/json")
    dl2.download_button("Download CSV report", data=csv_content, file_name=csv_name, mime="text/csv")
    if dl3.button("Save JSON & CSV to reports directory"):
        try:
            saved_json = export_report_json(report_dict, resolve_report_path(paths.reports_dir, json_name))
            saved_csv = export_report_csv(report_dict, resolve_report_path(paths.reports_dir, csv_name))
            st.success(f"Saved `{saved_json.name}` and `{saved_csv.name}` to `{paths.reports_dir}`")
        except (ValueError, OSError) as exc:
            st.error(f"Unable to save reports: {exc}")
    st.caption(f"Reports directory: `{paths.reports_dir}`")


def render_scan_history(paths: AppPaths, db: DatabaseManager) -> None:
    st.title("Scan history")
    st.caption(f"Local scan history persisted at `{paths.database_path}` (metadata only, no file contents)")

    notice = st.session_state.pop("history_delete_notice", None)
    if notice:
        st.success(notice)

    f1, f2 = st.columns([2, 1])
    search = f1.text_input("Search directory or baseline", value="")
    status = f2.selectbox(
        "Filter by status",
        options=["all", "clean", "changes_detected", "completed_with_warnings"],
        format_func=lambda key: _SCAN_STATUS_LABELS.get(key, key),
    )

    scans = db.list_scans(limit=100, status=status, search=search)
    if not scans:
        st.info("No matching scan history records found")
        return

    if len(scans) == 100:
        st.info("Showing the most recent 100 matching scans. Narrow your search or status filter to view older records")

    st.plotly_chart(build_scan_history_trend_chart(scans), use_container_width=True)
    st.caption("Stacked counts of modified, added, deleted, and unreadable files across up to 20 recent scans")

    st.dataframe(
        [
            {
                "Scan": f"#{s['id']}",
                "Timestamp (UTC)": _format_utc_timestamp(s["scanned_at"]),
                "Status": _SCAN_STATUS_LABELS.get(s["status"], s["status"]),
                "Target directory": s["target_directory"],
                "Baseline": s["baseline_name"] or "-",
                "Modified": s["summary"]["modified_count"],
                "Added": s["summary"]["added_count"],
                "Deleted": s["summary"]["deleted_count"],
                "Unreadable": s["summary"]["unreadable_count"],
                "Skipped symlinks": s["summary"]["skipped_symlink_count"],
            }
            for s in scans
        ],
        use_container_width=True,
        hide_index=True,
    )

    selected_id = st.selectbox(
        "Select scan to inspect or remove",
        options=[s["id"] for s in scans],
        format_func=lambda sid: f"Scan #{sid}",
    )

    act_col, del_col = st.columns([1, 2])
    with act_col:
        if st.button("Open in Scan results", type="primary"):
            loaded = db.get_scan(int(selected_id))
            if loaded:
                st.session_state["active_scan_id"] = loaded["id"]
                st.session_state["active_scan_report"] = loaded["report"]
                _navigate_to("Scan results")
            else:
                st.error(f"Scan #{selected_id} was not found")

    with del_col:
        confirm_delete = st.checkbox(
            f"Confirm deleting Scan #{selected_id}",
            key=f"confirm_delete_scan_{selected_id}",
        )
        if st.button("Delete selected scan", disabled=not confirm_delete):
            removed = db.delete_scan(int(selected_id))
            if removed:
                if st.session_state.get("active_scan_id") == int(selected_id):
                    st.session_state.pop("active_scan_id", None)
                    st.session_state.pop("active_scan_report", None)
                st.session_state["history_delete_notice"] = f"Deleted Scan #{selected_id}"
                st.rerun()
            else:
                st.error(f"Scan #{selected_id} was already removed")


def render_baselines(paths: AppPaths) -> None:
    st.title("Baselines")
    st.caption("Inspect saved baseline manifests and validate manifest JSON against the FileGuard schema")

    saved_tab, validator_tab = st.tabs(["Saved baselines", "Validate manifest JSON"])

    with saved_tab:
        baselines = list_baselines(paths.baselines_dir)
        query = st.text_input(
            "Search baselines",
            value="",
            placeholder="Filter by manifest name or target directory",
        ).strip().lower()

        filtered = [
            b
            for b in baselines
            if not query
            or query in str(b.get("name", "")).lower()
            or query in str(b.get("root_directory") or "").lower()
        ]

        if not filtered:
            st.info(f"No matching baseline manifests in `{paths.baselines_dir}`")
        else:
            st.dataframe(
                [
                    {
                        "Manifest": b["name"],
                        "Valid": "Yes" if b["valid"] else "No",
                        "Files": b["file_count"],
                        "Skipped": b["skipped_count"],
                        "Target directory": b["root_directory"] or "-",
                        "Follow symlinks": "Yes" if b["follow_symlinks"] else "No",
                        "Created (UTC)": _format_utc_timestamp(b["created_at"]),
                        "Validation note": b.get("error") or "Valid schema",
                    }
                    for b in filtered
                ],
                use_container_width=True,
                hide_index=True,
            )

            valid_items = {b["name"]: b for b in filtered if b["valid"]}
            if valid_items:
                chosen_name = st.selectbox(
                    "Inspect baseline manifest",
                    options=list(valid_items.keys()),
                )
                chosen = valid_items[chosen_name]
                try:
                    manifest = load_baseline(Path(chosen["path"]))
                    st.caption(manifest.security_notice)
                    entry_query = st.text_input(
                        "Filter manifest entries",
                        value="",
                        placeholder="Search relative path or SHA-256 digest",
                    ).strip().lower()
                    file_rows = [
                        {
                            "Relative path": rel_path,
                            "SHA-256": entry.sha256,
                            "Size (bytes)": entry.size_bytes,
                            "Modified (UTC)": _format_utc_timestamp(entry.modified_at),
                        }
                        for rel_path, entry in sorted(manifest.files.items())
                        if not entry_query
                        or entry_query in rel_path.lower()
                        or entry_query in entry.sha256.lower()
                    ]
                    if file_rows:
                        st.dataframe(file_rows, use_container_width=True, hide_index=True)
                    else:
                        st.info("No manifest entries match the current filter")

                    if manifest.skipped_files:
                        with st.expander(f"Skipped entries ({len(manifest.skipped_files)})"):
                            st.dataframe(
                                [
                                    {
                                        "Relative path": item.relative_path,
                                        "Status": _CHANGE_TYPE_LABELS.get(item.status, item.status),
                                        "Detail": item.error,
                                    }
                                    for item in manifest.skipped_files
                                ],
                                use_container_width=True,
                                hide_index=True,
                            )
                except (InvalidBaselineError, FileNotFoundError, OSError) as exc:
                    st.error(f"Unable to load baseline `{chosen_name}`: {exc}")

    with validator_tab:
        raw_json = st.text_area(
            "Manifest JSON",
            height=240,
            placeholder="Paste a FileGuard JSON baseline manifest to check schema version, hashes, and paths",
        )
        if st.button("Validate manifest", type="primary"):
            if not raw_json.strip():
                st.error("Paste a JSON manifest before validating")
                return
            if len(raw_json.encode("utf-8")) > MAX_VALIDATE_JSON_BYTES:
                st.error(f"Manifest JSON exceeds the {MAX_VALIDATE_JSON_BYTES // (1024 * 1024)} MiB limit")
                return
            try:
                parsed = json.loads(raw_json)
            except json.JSONDecodeError as exc:
                st.error(f"Invalid JSON syntax at line {exc.lineno}, column {exc.colno}: {exc.msg}")
                return
            try:
                manifest = validate_manifest_data(parsed)
                st.success(
                    f"Manifest valid: {manifest.file_count} file(s), "
                    f"{manifest.skipped_count} skipped, root `{manifest.root_directory}`"
                )
                c1, c2, c3 = st.columns(3)
                c1.metric("Schema version", manifest.schema_version)
                c2.metric("Hashed files", manifest.file_count)
                c3.metric("Total size (bytes)", manifest.total_size_bytes)
            except InvalidBaselineError as exc:
                st.error(str(exc))


def render_hash_inspector() -> None:
    st.title("Hash inspector")
    st.caption("Compute a read-only SHA-256 digest for a single file with optional root-directory confinement")

    file_path = st.text_input(
        "Target file path",
        placeholder="Path to file to inspect",
    )
    root_dir = st.text_input(
        "Optional root directory confinement",
        placeholder="Leave blank to allow any readable regular file",
    )
    follow_symlinks = st.checkbox(
        "Follow symbolic links",
        value=FOLLOW_SYMLINKS_DEFAULT,
    )

    if st.button("Compute SHA-256", type="primary"):
        clean_file = file_path.strip()
        if not clean_file:
            st.error("Enter a target file path to hash")
            return
        clean_root = root_dir.strip() or None
        with st.spinner("Computing SHA-256..."):
            result = hash_file(
                clean_file,
                follow_symlinks=follow_symlinks,
                root_dir=clean_root,
            )
        if result.ok and result.sha256 is not None:
            st.success("SHA-256 digest computed")
            m1, m2 = st.columns(2)
            m1.metric("Size (bytes)", result.size_bytes if result.size_bytes is not None else 0)
            m2.metric(
                "Modified (UTC)",
                datetime.fromtimestamp(result.modified_time, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                if result.modified_time is not None
                else "-",
            )
            st.code(result.sha256, language="text")
        else:
            status_label = result.status.value.replace("_", " ").capitalize()
            st.error(f"{status_label}: {result.error or 'Unable to hash target path'}")


def render_settings(paths: AppPaths, db: DatabaseManager) -> None:
    st.title("Settings")
    st.caption("External storage isolation, hashing defaults, and history maintenance")

    st.subheader("Runtime security defaults")
    st.table(
        [
            {"Setting": "Python runtime", "Value": sys.version.split()[0]},
            {"Setting": "Hash algorithm", "Value": HASH_ALGORITHM.upper()},
            {"Setting": "Streaming chunk size", "Value": f"{DEFAULT_CHUNK_SIZE} bytes (64 KiB)"},
            {"Setting": "Follow symlinks", "Value": f"{FOLLOW_SYMLINKS_DEFAULT} (disabled by default)"},
            {"Setting": "App data directory", "Value": str(paths.data_dir)},
            {"Setting": "Baselines directory", "Value": str(paths.baselines_dir)},
            {"Setting": "Reports directory", "Value": str(paths.reports_dir)},
            {"Setting": "SQLite database", "Value": str(paths.database_path)},
        ]
    )

    st.subheader("History maintenance")
    confirm_clear = st.checkbox("Confirm clearing all persisted scan history records")
    if st.button("Clear scan history", disabled=not confirm_clear):
        removed = db.clear_history()
        st.session_state.pop("active_scan_report", None)
        st.session_state.pop("active_scan_id", None)
        st.session_state.pop("last_run_scan_id", None)
        st.success(f"Removed {removed} scan history record(s)")


def render_about() -> None:
    st.title(f"About {APP_NAME}")
    st.caption(f"{APP_NAME} — {APP_SUBTITLE} (v{APP_VERSION})")

    st.markdown(
        """
**FileGuard** is a read-only file integrity monitoring (FIM) application built in Python 3.11+.
It calculates streaming **SHA-256** cryptographic hashes over user-selected directories, saves trusted
baseline manifests outside monitored trees, detects additions, modifications, deletions, and unreadable
entries, records scan summaries locally using parameterized queries, and exports JSON/CSV reports.

### Security principles and limitations
- **Read-only scanning**: FileGuard never modifies, deletes, renames, or executes monitored files.
- **Symlink and traversal safety**: Symbolic links are skipped by default, and paths are confined inside the selected root directory.
- **No silent baseline overwrite**: Replacing an existing baseline requires explicit confirmation.
- **Metadata-only persistence**: Local scan history stores timestamps, paths, hashes, sizes, and summary counts without copying file contents.
        """
    )
    st.warning(f"Local baseline limitation: {LOCAL_BASELINE_SECURITY_NOTICE}")
    st.info(CHANGE_ADVISORY_NOTE)
