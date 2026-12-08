"""Streamlit entry point for FileGuard — File Integrity Monitor.

Run with:
    streamlit run app.py
"""

from __future__ import annotations

import sqlite3

import streamlit as st

from fileguard import APP_NAME, APP_SUBTITLE
from fileguard.config import get_app_paths
from fileguard.dashboard.views import (
    render_about,
    render_baselines,
    render_create_baseline,
    render_hash_inspector,
    render_overview,
    render_run_scan,
    render_scan_history,
    render_scan_results,
    render_settings,
)
from fileguard.database import DatabaseManager

PAGES = [
    "Overview",
    "Create baseline",
    "Run integrity scan",
    "Scan results",
    "Scan history",
    "Baselines",
    "Hash inspector",
    "Settings",
    "About FileGuard",
]


def main() -> None:
    st.set_page_config(
        page_title=f"{APP_NAME} — {APP_SUBTITLE}",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    try:
        paths = get_app_paths()
        db = DatabaseManager(paths.database_path)
    except (ValueError, OSError, sqlite3.Error) as exc:
        st.title(APP_NAME)
        st.error(
            f"Unable to initialize FileGuard storage: {exc}. "
            "Check FILEGUARD_DATA_DIR permissions and ensure the data directory is writable."
        )
        return

    pending_page = st.session_state.pop("pending_nav_page", None)
    if pending_page in PAGES:
        st.session_state["nav_page"] = pending_page
    elif st.session_state.get("nav_page") not in PAGES:
        st.session_state["nav_page"] = PAGES[0]

    with st.sidebar:
        st.markdown(f"### {APP_NAME}")
        st.caption(APP_SUBTITLE)
        selected_page = st.radio(
            "Navigation",
            options=PAGES,
            key="nav_page",
            label_visibility="collapsed",
        )
        st.divider()
        st.caption("Read-only SHA-256 monitoring")

    if selected_page == "Overview":
        render_overview(paths, db)
    elif selected_page == "Create baseline":
        render_create_baseline(paths)
    elif selected_page == "Run integrity scan":
        render_run_scan(paths, db)
    elif selected_page == "Scan results":
        render_scan_results(paths, db)
    elif selected_page == "Scan history":
        render_scan_history(paths, db)
    elif selected_page == "Baselines":
        render_baselines(paths)
    elif selected_page == "Hash inspector":
        render_hash_inspector()
    elif selected_page == "Settings":
        render_settings(paths, db)
    else:
        render_about()


if __name__ == "__main__":
    main()
