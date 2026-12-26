"""Unified Pandas-backed timeline analytics and Plotly chart builders."""

from __future__ import annotations

import json
import sqlite3
from typing import Any

import pandas as pd
import plotly.graph_objects as go
from plotly.utils import PlotlyJSONEncoder

SOURCE_COLORS = {
    "filesystem": "#64748b",
    "exif": "#0284c7",
    "document": "#7c3aed",
    "archive": "#0d9488",
    "browser_visit": "#2563eb",
    "browser_download": "#dc2626",
    "custody": "#059669",
    "note": "#d97706",
}

SOURCE_LABELS = {
    "filesystem": "Filesystem",
    "exif": "EXIF / Image",
    "document": "Document Meta",
    "archive": "Archive Member",
    "browser_visit": "Browser Visit",
    "browser_download": "Browser Download",
    "custody": "Custody / Hash",
    "note": "Investigator Note",
}


def _to_json(fig: go.Figure) -> str:
    return json.dumps(fig, cls=PlotlyJSONEncoder)


def load_timeline_dataframe(
    conn: sqlite3.Connection,
    case_id: int | None = None,
    source_type: str | None = None,
    severity: str | None = None,
    date_from: str | None = None,
    date_to: str | None = None,
    query: str | None = None,
    limit: int = 2000,
) -> pd.DataFrame:
    """Query timeline events into a typed Pandas DataFrame."""
    clauses = ["1=1"]
    params: list[Any] = []

    if case_id is not None:
        clauses.append("t.case_id = ?")
        params.append(case_id)
    if source_type and source_type != "all":
        clauses.append("t.source_type = ?")
        params.append(source_type)
    if severity and severity != "all":
        clauses.append("t.severity = ?")
        params.append(severity)
    if date_from:
        clauses.append("t.timestamp_utc >= ?")
        params.append(date_from if "T" in date_from else f"{date_from}T00:00:00Z")
    if date_to:
        clauses.append("t.timestamp_utc <= ?")
        params.append(date_to if "T" in date_to else f"{date_to}T23:59:59Z")
    if query:
        like = f"%{query}%"
        clauses.append("(t.summary LIKE ? OR t.details LIKE ? OR t.event_type LIKE ?)")
        params.extend([like, like, like])

    sql = f"""
        SELECT
            t.id,
            t.case_id,
            c.case_number,
            t.evidence_id,
            e.evidence_uid,
            e.original_filename,
            t.timestamp_utc,
            t.source_type,
            t.event_type,
            t.summary,
            t.details,
            t.severity
        FROM timeline_events t
        JOIN cases c ON c.id = t.case_id
        LEFT JOIN evidence e ON e.id = t.evidence_id
        WHERE {' AND '.join(clauses)}
        ORDER BY t.timestamp_utc ASC
        LIMIT ?
    """
    params.append(limit)
    rows = conn.execute(sql, params).fetchall()
    if not rows:
        return pd.DataFrame(
            columns=[
                "id",
                "case_id",
                "case_number",
                "evidence_id",
                "evidence_uid",
                "original_filename",
                "timestamp_utc",
                "source_type",
                "event_type",
                "summary",
                "details",
                "severity",
                "dt",
            ]
        )

    df = pd.DataFrame([dict(r) for r in rows])
    df["dt"] = pd.to_datetime(df["timestamp_utc"], utc=True, errors="coerce")
    df = df.dropna(subset=["dt"]).sort_values("dt", ascending=True).reset_index(drop=True)
    return df


def build_timeline_charts(df: pd.DataFrame) -> dict[str, Any]:
    """Generate Plotly chart JSON payloads from a timeline DataFrame."""
    if df.empty:
        return {"scatter": None, "sources": None, "daily": None, "summary": {"total": 0, "span_days": 0, "high_severity": 0}}

    base_layout = dict(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="#f8fafc",
        font=dict(family="Inter, system-ui, sans-serif", color="#1e293b", size=12),
        margin=dict(l=48, r=20, t=34, b=42),
    )

    # 1. Interactive Timeline Scatter Plot grouped by source_type
    scatter_fig = go.Figure()
    for src in df["source_type"].unique():
        sub = df[df["source_type"] == src]
        label = SOURCE_LABELS.get(src, src)
        color = SOURCE_COLORS.get(src, "#334155")
        marker_sizes = [12 if s == "high" else (9 if s == "medium" else 8) for s in sub["severity"]]
        marker_symbols = ["diamond" if s == "high" else "circle" for s in sub["severity"]]
        scatter_fig.add_trace(
            go.Scatter(
                x=sub["dt"].dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                y=[label] * len(sub),
                mode="markers",
                name=label,
                marker=dict(size=marker_sizes, symbol=marker_symbols, color=color, line=dict(width=1, color="#ffffff")),
                text=sub["summary"],
                customdata=sub[["event_type", "severity", "timestamp_utc"]].values.tolist(),
                hovertemplate=(
                    "<b>%{text}</b><br>"
                    "Type: %{customdata[0]}<br>"
                    "UTC: %{customdata[2]}<br>"
                    "Severity: %{customdata[1]}<extra></extra>"
                ),
            )
        )
    scatter_fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="#f8fafc",
        font=dict(family="Inter, system-ui, sans-serif", color="#1e293b", size=12),
        margin=dict(l=110, r=20, t=68, b=42),
        title=dict(text="Investigation Timeline (UTC)", font=dict(size=14, color="#0f172a"), y=0.96, x=0.02, xanchor="left"),
        xaxis=dict(title="Timestamp (UTC)", gridcolor="#e2e8f0"),
        yaxis=dict(title="", gridcolor="#e2e8f0"),
        height=340,
        legend=dict(orientation="h", yanchor="bottom", y=1.01, xanchor="left", x=0, font=dict(size=11)),
        hovermode="closest",
    )

    # 2. Source Breakdown Bar Chart
    src_counts = df["source_type"].value_counts().reset_index()
    src_counts.columns = ["source_type", "count"]
    src_counts["label"] = src_counts["source_type"].map(lambda s: SOURCE_LABELS.get(s, s))
    src_counts["color"] = src_counts["source_type"].map(lambda s: SOURCE_COLORS.get(s, "#475569"))
    max_src = int(src_counts["count"].max()) if not src_counts.empty else 1

    sources_fig = go.Figure(
        data=[
            go.Bar(
                x=src_counts["label"],
                y=src_counts["count"],
                marker_color=src_counts["color"],
                text=src_counts["count"],
                textposition="outside",
                cliponaxis=False,
            )
        ]
    )
    sources_fig.update_layout(
        **base_layout,
        title=dict(text="Events by Artefact Source", font=dict(size=14, color="#0f172a")),
        xaxis=dict(title="", tickangle=-20),
        yaxis=dict(title="Events", gridcolor="#e2e8f0", range=[0, max_src * 1.2]),
        height=280,
    )

    # 3. Daily Activity Histogram
    daily = df.assign(day=df["dt"].dt.strftime("%Y-%m-%d")).groupby("day").size().reset_index(name="count")
    daily_fig = go.Figure(
        data=[
            go.Bar(
                x=daily["day"],
                y=daily["count"],
                marker_color="#1e40af",
            )
        ]
    )
    daily_fig.update_layout(
        **base_layout,
        title=dict(text="Daily Event Volume", font=dict(size=14, color="#0f172a")),
        xaxis=dict(title="Date (UTC)", type="category"),
        yaxis=dict(title="Events", gridcolor="#e2e8f0"),
        height=270,
    )

    span_days = int((df["dt"].max() - df["dt"].min()).total_seconds() // 86400) if len(df) > 1 else 0
    return {
        "scatter": _to_json(scatter_fig),
        "sources": _to_json(sources_fig),
        "daily": _to_json(daily_fig),
        "summary": {
            "total": int(len(df)),
            "span_days": span_days,
            "first_utc": df["timestamp_utc"].iloc[0],
            "last_utc": df["timestamp_utc"].iloc[-1],
            "high_severity": int((df["severity"] == "high").sum()),
        },
    }


def build_browser_charts(conn: sqlite3.Connection, case_id: int | None = None) -> dict[str, Any]:
    """Generate Pandas-aggregated Plotly charts for browser artefacts."""
    if case_id is not None:
        rows = conn.execute(
            "SELECT browser, artifact_type, domain, url, title, timestamp_utc, flagged FROM browser_artifacts WHERE case_id = ?",
            (case_id,),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT browser, artifact_type, domain, url, title, timestamp_utc, flagged FROM browser_artifacts"
        ).fetchall()

    if not rows:
        return {"domains": None, "hours": None, "stats": {"total": 0, "unique_domains": 0, "flagged": 0, "downloads": 0}}

    df = pd.DataFrame([dict(r) for r in rows])
    df["domain_clean"] = df["domain"].replace("", "(local/other)")

    base_layout = dict(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="#f8fafc",
        font=dict(family="Inter, system-ui, sans-serif", color="#1e293b", size=12),
        margin=dict(l=48, r=20, t=34, b=42),
    )

    top_domains = df["domain_clean"].value_counts().head(10).sort_values(ascending=True)
    domains_fig = go.Figure(
        data=[
            go.Bar(
                x=top_domains.values.tolist(),
                y=top_domains.index.tolist(),
                orientation="h",
                marker_color="#2563eb",
                text=top_domains.values.tolist(),
                textposition="outside",
            )
        ]
    )
    domains_fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="#f8fafc",
        font=dict(family="Inter, system-ui, sans-serif", color="#1e293b", size=12),
        margin=dict(l=160, r=28, t=34, b=36),
        title=dict(text="Top Domains Visited", font=dict(size=14, color="#0f172a")),
        xaxis=dict(title="Records", gridcolor="#e2e8f0"),
        height=290,
    )

    ts = pd.to_datetime(df["timestamp_utc"], utc=True, errors="coerce").dropna()
    if not ts.empty:
        hour_counts = ts.dt.hour.value_counts().reindex(range(24), fill_value=0)
        hours_fig = go.Figure(
            data=[
                go.Bar(
                    x=[f"{h:02d}:00" for h in range(24)],
                    y=hour_counts.values.tolist(),
                    marker_color="#0d9488",
                )
            ]
        )
        hours_fig.update_layout(
            **base_layout,
            title=dict(text="Browser Activity by Hour (UTC)", font=dict(size=14, color="#0f172a")),
            xaxis=dict(title="Hour (UTC)", tickangle=-45),
            yaxis=dict(title="Visits / Events", gridcolor="#e2e8f0"),
            height=290,
        )
        hours_json = _to_json(hours_fig)
    else:
        hours_json = None

    return {
        "domains": _to_json(domains_fig),
        "hours": hours_json,
        "stats": {
            "total": int(len(df)),
            "unique_domains": int(df["domain"].replace("", pd.NA).dropna().nunique()),
            "flagged": int((df["flagged"] == 1).sum()),
            "downloads": int((df["artifact_type"] == "download").sum()),
            "browsers": sorted(df["browser"].unique().tolist()),
        },
    }


def build_dashboard_overview_chart(conn: sqlite3.Connection) -> str | None:
    """Build compact overview chart for the main workbench dashboard."""
    rows = conn.execute("SELECT source_type, severity FROM timeline_events").fetchall()
    if not rows:
        return None
    df = pd.DataFrame([dict(r) for r in rows])
    counts = df["source_type"].value_counts()
    max_val = int(counts.max()) if not counts.empty else 1
    labels = [SOURCE_LABELS.get(k, k) for k in counts.index]
    colors = [SOURCE_COLORS.get(k, "#475569") for k in counts.index]
    fig = go.Figure(
        data=[
            go.Bar(
                x=labels,
                y=counts.values.tolist(),
                marker_color=colors,
                text=counts.values.tolist(),
                textposition="outside",
                cliponaxis=False,
            )
        ]
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="#f8fafc",
        font=dict(family="Inter, system-ui, sans-serif", color="#1e293b", size=12),
        margin=dict(l=44, r=16, t=24, b=52),
        xaxis=dict(title="", tickangle=-20),
        yaxis=dict(title="Events", gridcolor="#e2e8f0", range=[0, max_val * 1.2]),
        height=248,
    )
    return _to_json(fig)
