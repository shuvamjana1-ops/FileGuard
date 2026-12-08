"""Plotly chart builders for the FileGuard Streamlit dashboard."""

from __future__ import annotations

from typing import Any

import plotly.graph_objects as go

PANEL_BG = "#11141C"
GRID_COLOR = "rgba(238, 240, 245, 0.12)"
TEXT_COLOR = "#EEF0F5"
MUTED_TEXT = "#94A3B8"
FONT_SANS = "Plus Jakarta Sans, Inter, sans-serif"
FONT_MONO = "JetBrains Mono, ui-monospace, monospace"

NEUTRAL_SLATE = "#64748B"
CYAN = "#22D3EE"
AMBER = "#F59E0B"
ROSE = "#F43F5E"
VIOLET = "#A78BFA"
SKY = "#38BDF8"

SERIES_COLORS: dict[str, str] = {
    "unchanged": NEUTRAL_SLATE,
    "added": CYAN,
    "modified": AMBER,
    "deleted": ROSE,
    "unreadable": VIOLET,
    "skipped_symlink": SKY,
}


def build_scan_breakdown_chart(
    summary: dict[str, Any],
    *,
    title: str = "Integrity finding breakdown",
) -> go.Figure:
    """Create a horizontal bar chart showing file integrity categories."""
    categories = ["Unchanged", "Added", "Modified", "Deleted", "Unreadable", "Skipped symlinks"]
    values = [
        int(summary.get("unchanged_count", 0)),
        int(summary.get("added_count", 0)),
        int(summary.get("modified_count", 0)),
        int(summary.get("deleted_count", 0)),
        int(summary.get("unreadable_count", 0)),
        int(summary.get("skipped_symlink_count", 0)),
    ]
    colors = [
        SERIES_COLORS["unchanged"],
        SERIES_COLORS["added"],
        SERIES_COLORS["modified"],
        SERIES_COLORS["deleted"],
        SERIES_COLORS["unreadable"],
        SERIES_COLORS["skipped_symlink"],
    ]

    fig = go.Figure(
        data=[
            go.Bar(
                x=values,
                y=categories,
                orientation="h",
                marker_color=colors,
                text=values,
                textposition="outside",
                textfont={"color": TEXT_COLOR, "family": FONT_MONO},
            )
        ]
    )
    fig.update_layout(
        title={"text": title, "font": {"color": TEXT_COLOR, "size": 15}},
        paper_bgcolor=PANEL_BG,
        plot_bgcolor=PANEL_BG,
        font={"color": TEXT_COLOR, "family": FONT_SANS},
        margin={"l": 20, "r": 32, "t": 48, "b": 28},
        height=300,
        xaxis={
            "gridcolor": GRID_COLOR,
            "zerolinecolor": GRID_COLOR,
            "tickfont": {"color": MUTED_TEXT},
            "rangemode": "tozero",
        },
        yaxis={"autorange": "reversed", "tickfont": {"color": TEXT_COLOR}},
    )
    return fig


def build_scan_history_trend_chart(scans: list[dict[str, Any]]) -> go.Figure:
    """Create a stacked bar chart of detected changes across recent scans."""
    ordered = list(reversed(scans[:20]))
    labels = [f"#{item['id']}" for item in ordered]
    timestamps = [
        f"{str(item['scanned_at'])[:19].replace('T', ' ')} UTC"
        for item in ordered
    ]

    added = [int(item["summary"]["added_count"]) for item in ordered]
    modified = [int(item["summary"]["modified_count"]) for item in ordered]
    deleted = [int(item["summary"]["deleted_count"]) for item in ordered]
    unreadable = [int(item["summary"]["unreadable_count"]) for item in ordered]

    hovertemplate = "<b>Scan %{x}</b><br>%{customdata}<br>%{fullData.name}: %{y}<extra></extra>"

    fig = go.Figure()
    fig.add_trace(
        go.Bar(
            name="Modified",
            x=labels,
            y=modified,
            customdata=timestamps,
            hovertemplate=hovertemplate,
            marker_color=SERIES_COLORS["modified"],
        )
    )
    fig.add_trace(
        go.Bar(
            name="Added",
            x=labels,
            y=added,
            customdata=timestamps,
            hovertemplate=hovertemplate,
            marker_color=SERIES_COLORS["added"],
        )
    )
    fig.add_trace(
        go.Bar(
            name="Deleted",
            x=labels,
            y=deleted,
            customdata=timestamps,
            hovertemplate=hovertemplate,
            marker_color=SERIES_COLORS["deleted"],
        )
    )
    fig.add_trace(
        go.Bar(
            name="Unreadable",
            x=labels,
            y=unreadable,
            customdata=timestamps,
            hovertemplate=hovertemplate,
            marker_color=SERIES_COLORS["unreadable"],
        )
    )

    fig.update_layout(
        title={"text": "Detected changes over recent scans", "font": {"color": TEXT_COLOR, "size": 15}},
        barmode="stack",
        paper_bgcolor=PANEL_BG,
        plot_bgcolor=PANEL_BG,
        font={"color": TEXT_COLOR, "family": FONT_SANS},
        margin={"l": 20, "r": 20, "t": 48, "b": 72},
        height=340,
        legend={"orientation": "h", "yanchor": "top", "y": -0.2, "xanchor": "center", "x": 0.5},
        xaxis={
            "gridcolor": GRID_COLOR,
            "tickfont": {"color": MUTED_TEXT, "size": 11, "family": FONT_MONO},
            "type": "category",
        },
        yaxis={
            "gridcolor": GRID_COLOR,
            "tickfont": {"color": MUTED_TEXT},
            "rangemode": "tozero",
        },
    )
    return fig
