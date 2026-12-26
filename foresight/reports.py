"""Professional forensic report generator (HTML, PDF via ReportLab, JSON bundle)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reportlab.graphics.charts.barcharts import HorizontalBarChart, VerticalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from .anomalies import list_case_anomalies
from .custody import record_custody_event, verify_custody_chain
from .database import utc_now_iso
from .evidence_hash import format_bytes
from .meta_trace import extract_gps_summary, get_exiftool_version
from .timeline import SOURCE_COLORS, SOURCE_LABELS, load_timeline_dataframe


def collect_report_data(conn: sqlite3.Connection, case_id: int) -> dict[str, Any]:
    """Gather all authoritative case artefacts for forensic reporting."""
    case = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if not case:
        raise ValueError(f"Case ID {case_id} not found")

    evidence_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM evidence WHERE case_id = ? ORDER BY id ASC",
            (case_id,),
        ).fetchall()
    ]

    # Attach curated metadata & GPS summary per evidence item
    for ev in evidence_rows:
        m_rows = conn.execute(
            "SELECT group_name, tag, value, tool FROM metadata_records WHERE evidence_id = ? ORDER BY group_name, tag",
            (ev["id"],),
        ).fetchall()
        ev["metadata_count"] = len(m_rows)
        ev["gps"] = extract_gps_summary(m_rows)
        ev["file_size_human"] = format_bytes(ev["file_size"])
        ev["key_metadata"] = [
            dict(r)
            for r in m_rows
            if r["tag"]
            in {
                "Make",
                "Model",
                "Software",
                "DateTimeOriginal",
                "CreateDate",
                "ModifyDate",
                "Author",
                "author",
                "Creator",
                "Producer",
                "last_modified_by",
                "Title",
                "title",
                "PageCount",
                "WordCount",
                "ImageWidth",
                "ImageHeight",
                "GPSLatitude",
                "GPSLongitude",
                "EntryCount",
                "EncryptedEntries",
            }
        ][:16]

    notes = [
        dict(r)
        for r in conn.execute(
            """
            SELECT n.*, e.evidence_uid, e.original_filename
            FROM investigator_notes n
            LEFT JOIN evidence e ON e.id = n.evidence_id
            WHERE n.case_id = ? AND n.include_in_report = 1
            ORDER BY
                CASE n.severity
                    WHEN 'critical' THEN 0
                    WHEN 'high' THEN 1
                    WHEN 'medium' THEN 2
                    WHEN 'low' THEN 3
                    ELSE 4
                END,
                n.created_at ASC
            """,
            (case_id,),
        ).fetchall()
    ]

    browser_total = conn.execute(
        "SELECT COUNT(*) FROM browser_artifacts WHERE case_id = ?",
        (case_id,),
    ).fetchone()[0]
    browser_flagged = [
        dict(r)
        for r in conn.execute(
            """
            SELECT b.*, e.evidence_uid
            FROM browser_artifacts b
            JOIN evidence e ON e.id = b.evidence_id
            WHERE b.case_id = ? AND b.flagged = 1
            ORDER BY b.timestamp_utc DESC
            LIMIT 40
            """,
            (case_id,),
        ).fetchall()
    ]
    top_domains = [
        dict(r)
        for r in conn.execute(
            """
            SELECT domain, COUNT(*) AS hits, SUM(flagged) AS flagged_hits
            FROM browser_artifacts
            WHERE case_id = ? AND domain != ''
            GROUP BY domain
            ORDER BY hits DESC
            LIMIT 12
            """,
            (case_id,),
        ).fetchall()
    ]

    custody = [
        dict(r)
        for r in conn.execute(
            """
            SELECT c.*, e.evidence_uid
            FROM chain_of_custody c
            LEFT JOIN evidence e ON e.id = c.evidence_id
            WHERE c.case_id = ?
            ORDER BY c.id ASC
            """,
            (case_id,),
        ).fetchall()
    ]
    chain_check = verify_custody_chain(conn, case_id)

    df_tl = load_timeline_dataframe(conn, case_id=case_id, limit=500)
    timeline_records = []
    if not df_tl.empty:
        for rec in df_tl.head(120).to_dict(orient="records"):
            timeline_records.append(
                {
                    "timestamp_utc": rec["timestamp_utc"],
                    "source_type": rec["source_type"],
                    "event_type": rec["event_type"],
                    "summary": rec["summary"],
                    "severity": rec["severity"],
                    "evidence_uid": rec["evidence_uid"],
                }
            )

    anomalies = list_case_anomalies(conn, case_id)
    source_counts: dict[str, int] = {}
    daily_counts: dict[str, int] = {}
    if not df_tl.empty:
        for src, cnt in df_tl["source_type"].value_counts().items():
            source_counts[str(src)] = int(cnt)
        for day, cnt in df_tl["dt"].dt.strftime("%Y-%m-%d").value_counts().sort_index().items():
            daily_counts[str(day)] = int(cnt)

    verified_count = sum(1 for e in evidence_rows if e["integrity_status"] == "Verified")
    mismatch_count = sum(1 for e in evidence_rows if e["integrity_status"] != "Verified")

    return {
        "generated_at": utc_now_iso(),
        "report_uid": f"RPT-{case['case_number']}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6].upper()}",
        "tool_version": "Foresight Digital Forensics Workbench v1.0.0",
        "exiftool_version": get_exiftool_version(),
        "case": dict(case),
        "stats": {
            "evidence_count": len(evidence_rows),
            "verified_count": verified_count,
            "mismatch_count": mismatch_count,
            "total_bytes_human": format_bytes(sum(e["file_size"] for e in evidence_rows)),
            "notes_count": len(notes),
            "anomalies_count": len(anomalies),
            "browser_total": browser_total,
            "browser_flagged_count": len(browser_flagged),
            "timeline_count": len(df_tl),
            "custody_count": len(custody),
            "custody_valid": chain_check["valid"],
            "custody_head_hash": chain_check["cases"][0]["head_hash"] if chain_check["cases"] else "",
        },
        "evidence": evidence_rows,
        "anomalies": anomalies,
        "notes": notes,
        "browser_summary": {
            "total": browser_total,
            "top_domains": top_domains,
            "flagged": browser_flagged,
        },
        "timeline": timeline_records,
        "timeline_agg": {
            "sources": source_counts,
            "daily": daily_counts,
        },
        "custody": custody,
        "chain_check": chain_check,
    }


def _build_source_bar_drawing(source_counts: dict[str, int]) -> Drawing:
    d = Drawing(178 * mm, 58 * mm)
    d.add(String(4 * mm, 53 * mm, "Events by Artefact Source", fontName="Helvetica-Bold", fontSize=9, fillColor=colors.HexColor("#0f172a")))
    items = list(source_counts.items())[:8]
    labels = [SOURCE_LABELS.get(k, k) for k, _ in items]
    values = [v for _, v in items]

    chart = VerticalBarChart()
    chart.x = 14 * mm
    chart.y = 14 * mm
    chart.width = 156 * mm
    chart.height = 35 * mm
    chart.data = [values]
    chart.categoryAxis.categoryNames = [lbl[:13] for lbl in labels]
    chart.categoryAxis.labels.fontSize = 6.5
    chart.categoryAxis.labels.angle = 20
    chart.categoryAxis.labels.dy = -6
    chart.categoryAxis.labels.boxAnchor = "ne"
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(values) * 1.25 if values else 5
    chart.valueAxis.labels.fontSize = 6.5
    chart.barLabelFormat = "%d"
    chart.barLabels.nudge = 5
    chart.barLabels.fontSize = 6.5
    chart.bars[0].strokeColor = None
    for idx, (src_key, _) in enumerate(items):
        chart.bars[(0, idx)].fillColor = colors.HexColor(SOURCE_COLORS.get(src_key, "#334155"))
    d.add(chart)
    return d


def _build_daily_bar_drawing(daily_counts: dict[str, int]) -> Drawing:
    d = Drawing(178 * mm, 48 * mm)
    d.add(String(4 * mm, 43 * mm, "Daily Investigation Activity Volume (UTC)", fontName="Helvetica-Bold", fontSize=9, fillColor=colors.HexColor("#0f172a")))
    items = list(daily_counts.items())[-14:]
    labels = [k[5:] for k, _ in items]
    values = [v for _, v in items]

    chart = VerticalBarChart()
    chart.x = 14 * mm
    chart.y = 10 * mm
    chart.width = 156 * mm
    chart.height = 29 * mm
    chart.data = [values]
    chart.categoryAxis.categoryNames = labels
    chart.categoryAxis.labels.fontSize = 6.5
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(values) * 1.25 if values else 5
    chart.valueAxis.labels.fontSize = 6.5
    chart.barLabelFormat = "%d"
    chart.barLabels.nudge = 5
    chart.barLabels.fontSize = 6.5
    chart.bars[0].fillColor = colors.HexColor("#1e40af")
    chart.bars[0].strokeColor = None
    d.add(chart)
    return d


def _build_domains_bar_drawing(top_domains: list[dict[str, Any]]) -> Drawing:
    rows = list(reversed(top_domains[:8]))
    d = Drawing(178 * mm, 52 * mm)
    d.add(String(4 * mm, 47 * mm, "Top Browser Domains (crimson = contains flagged hits)", fontName="Helvetica-Bold", fontSize=8.5, fillColor=colors.HexColor("#0f172a")))
    labels = [str(r["domain"])[:28] for r in rows]
    values = [int(r["hits"]) for r in rows]

    chart = HorizontalBarChart()
    chart.x = 46 * mm
    chart.y = 8 * mm
    chart.width = 122 * mm
    chart.height = 35 * mm
    chart.data = [values]
    chart.categoryAxis.categoryNames = labels
    chart.categoryAxis.labels.fontSize = 6.5
    chart.valueAxis.valueMin = 0
    chart.valueAxis.valueMax = max(values) * 1.25 if values else 5
    chart.valueAxis.labels.fontSize = 6.5
    chart.barLabelFormat = "%d"
    chart.barLabels.nudge = 6
    chart.barLabels.fontSize = 6.5
    chart.bars[0].strokeColor = None
    for idx, r in enumerate(rows):
        color_hex = "#be123c" if (r.get("flagged_hits") or 0) > 0 else "#2563eb"
        chart.bars[(0, idx)].fillColor = colors.HexColor(color_hex)
    d.add(chart)
    return d


def _safe_text(val: Any, max_len: int = 240) -> str:
    txt = str(val if val is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return txt[:max_len] + ("..." if len(txt) > max_len else "")


def generate_pdf_report(
    conn: sqlite3.Connection,
    reports_dir: Path,
    case_id: int,
    generated_by: str = "Investigator",
) -> dict[str, Any]:
    """Generate a formal multi-section forensic examination PDF using ReportLab."""
    data = collect_report_data(conn, case_id)
    reports_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = reports_dir / f"{data['report_uid']}.pdf"

    navy = colors.HexColor("#0f172a")
    slate = colors.HexColor("#475569")
    border = colors.HexColor("#cbd5e1")
    bg_soft = colors.HexColor("#f8fafc")
    emerald = colors.HexColor("#047857")
    crimson = colors.HexColor("#be123c")
    accent = colors.HexColor("#1e40af")

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("FTitle", parent=styles["Title"], fontSize=22, textColor=navy, spaceAfter=6, alignment=0)
    sub_style = ParagraphStyle("FSub", parent=styles["Normal"], fontSize=11, textColor=slate, spaceAfter=14)
    h1_style = ParagraphStyle("FH1", parent=styles["Heading1"], fontSize=14, textColor=navy, spaceBefore=14, spaceAfter=6)
    h2_style = ParagraphStyle("FH2", parent=styles["Heading2"], fontSize=11, textColor=accent, spaceBefore=10, spaceAfter=4)
    body_style = ParagraphStyle("FBody", parent=styles["Normal"], fontSize=9, textColor=colors.HexColor("#1e293b"), leading=12.5)
    mono_style = ParagraphStyle("FMono", parent=styles["Code"], fontSize=7, textColor=navy, leading=9)
    small_style = ParagraphStyle("FSmall", parent=styles["Normal"], fontSize=7.5, textColor=slate, leading=10)

    def _draw_chrome(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(border)
        canvas.setLineWidth(0.5)
        canvas.line(16 * mm, 14 * mm, A4[0] - 16 * mm, 14 * mm)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(slate)
        canvas.drawString(16 * mm, 9 * mm, f"FORESIGHT FORENSIC REPORT  |  {data['case']['case_number']}  |  {data['report_uid']}")
        canvas.drawRightString(A4[0] - 16 * mm, 9 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=18 * mm,
        bottomMargin=20 * mm,
        title=f"Forensic Examination Report — {data['case']['case_number']}",
        author=generated_by,
    )

    story: list[Any] = []

    # Cover Header
    story.append(Paragraph("DIGITAL FORENSIC EXAMINATION REPORT", small_style))
    story.append(Spacer(1, 3))
    story.append(Paragraph(_safe_text(data["case"]["title"], 140), title_style))
    story.append(Paragraph(f"Case Reference: <b>{_safe_text(data['case']['case_number'])}</b>  |  Report ID: <b>{data['report_uid']}</b>", sub_style))
    story.append(HRFlowable(width="100%", thickness=1.5, color=navy, spaceAfter=12))

    # Case Control Table
    case = data["case"]
    ctrl_data = [
        ["Case Number", _safe_text(case["case_number"]), "Status / Priority", f"{case['status']} / {case['priority']}"],
        ["Lead Investigator", _safe_text(case["lead_investigator"]), "Generated By", _safe_text(generated_by)],
        ["Organisation", _safe_text(case["organization"] or "N/A"), "Authorisation Ref.", _safe_text(case["authorisation_ref"] or "Authorised Analysis")],
        ["Generated (UTC)", data["generated_at"], "Custody Chain", "INTACT (Verified)" if data["stats"]["custody_valid"] else "ALERT (Broken)"],
        ["Tooling", data["tool_version"], "ExifTool Version", data["exiftool_version"]],
    ]
    t_ctrl = Table(ctrl_data, colWidths=[34 * mm, 55 * mm, 34 * mm, 55 * mm])
    t_ctrl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), bg_soft),
                ("BACKGROUND", (2, 0), (2, -1), bg_soft),
                ("TEXTCOLOR", (0, 0), (0, -1), slate),
                ("TEXTCOLOR", (2, 0), (2, -1), slate),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, border),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("TEXTCOLOR", (3, 3), (3, 3), emerald if data["stats"]["custody_valid"] else crimson),
            ]
        )
    )
    story.append(t_ctrl)
    story.append(Spacer(1, 10))

    # Executive Summary
    story.append(Paragraph("1. Executive Summary & Scope", h1_style))
    story.append(Paragraph(_safe_text(case["description"] or "Authorised digital forensic examination performed using Foresight.", 1000), body_style))
    story.append(Spacer(1, 8))

    kpi_rows = [
        ["Evidence Items", "Integrity Verified", "Total Size", "Timeline Events", "Browser Records", "Findings / Notes"],
        [
            str(data["stats"]["evidence_count"]),
            f"{data['stats']['verified_count']} / {data['stats']['evidence_count']}",
            data["stats"]["total_bytes_human"],
            str(data["stats"]["timeline_count"]),
            str(data["stats"]["browser_total"]),
            str(data["stats"]["notes_count"]),
        ],
    ]
    t_kpi = Table(kpi_rows, colWidths=[29.6 * mm] * 6)
    t_kpi.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 7.5),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 1), (-1, 1), 11),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("BACKGROUND", (0, 1), (-1, 1), bg_soft),
                ("GRID", (0, 0), (-1, -1), 0.5, border),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(t_kpi)
    story.append(Spacer(1, 10))

    # Methodology note
    story.append(Paragraph("2. Forensic Methodology", h1_style))
    story.append(
        Paragraph(
            "All authorised evidence files were registered into the Foresight evidence vault and hashed with "
            "cryptographic SHA-256 (with SHA-1 and MD5 recorded for legacy cross-reference). Browser SQLite databases "
            "were opened strictly in read-only immutable mode. Metadata was extracted via ExifTool, pypdf, python-docx, "
            "and Python zipfile without altering source artefacts. All timestamps were normalised to UTC (ISO-8601). "
            "Every custody transition is linked in a SHA-256 hash-chained ledger.",
            body_style,
        )
    )

    # Evidence Register
    story.append(Paragraph("3. Evidence Register & SHA-256 Integrity Matrix", h1_style))
    ev_table_rows = [["UID", "Filename", "Category", "Size", "Status", "SHA-256 Digest"]]
    for ev in data["evidence"]:
        ev_table_rows.append(
            [
                ev["evidence_uid"],
                Paragraph(_safe_text(ev["original_filename"], 60), small_style),
                ev["category"],
                ev["file_size_human"],
                ev["integrity_status"],
                Paragraph(ev["sha256"], mono_style),
            ]
        )
    if len(ev_table_rows) == 1:
        ev_table_rows.append(["—", "No evidence registered", "—", "—", "—", "—"])
    t_ev = Table(ev_table_rows, colWidths=[22 * mm, 38 * mm, 20 * mm, 16 * mm, 17 * mm, 65 * mm], repeatRows=1)
    t_ev.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, 0), 7.5),
                ("FONTSIZE", (0, 1), (-1, -1), 7.2),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.4, border),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, bg_soft]),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(t_ev)

    # Investigator Findings & Notes
    story.append(Paragraph("4. Investigator Findings & Analyst Notes", h1_style))
    if not data["notes"]:
        story.append(Paragraph("No notes marked for inclusion in the report.", body_style))
    else:
        for n in data["notes"]:
            ref = f" [{n['evidence_uid']}]" if n.get("evidence_uid") else ""
            story.append(
                Paragraph(
                    f"<b>[{n['severity'].upper()} / {_safe_text(n['category'])}]</b> {_safe_text(n['title'])}{ref}",
                    h2_style,
                )
            )
            story.append(Paragraph(_safe_text(n["content"], 1800).replace("\n", "<br/>"), body_style))
            story.append(Paragraph(f"Author: {_safe_text(n['author'])}  |  Recorded UTC: {n['created_at']}", small_style))
            story.append(Spacer(1, 4))

    # Metadata Highlights
    story.append(PageBreak())
    story.append(Paragraph("5. Key Extracted Metadata Highlights", h1_style))
    for ev in data["evidence"]:
        if not ev["key_metadata"] and not ev["gps"]:
            continue
        story.append(Paragraph(f"{ev['evidence_uid']} — {_safe_text(ev['original_filename'])}", h2_style))
        if ev["gps"]:
            story.append(
                Paragraph(
                    f"<b>GPS Coordinates:</b> {ev['gps']['lat']}, {ev['gps']['lon']}"
                    + (f" (alt {ev['gps']['alt']} m)" if ev["gps"]["alt"] is not None else ""),
                    small_style,
                )
            )
        m_rows = [["Group", "Tag", "Value"]]
        for mr in ev["key_metadata"]:
            m_rows.append([mr["group_name"], mr["tag"], Paragraph(_safe_text(mr["value"], 160), small_style)])
        tm = Table(m_rows, colWidths=[30 * mm, 42 * mm, 106 * mm], repeatRows=1)
        tm.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), bg_soft),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.2),
                    ("GRID", (0, 0), (-1, -1), 0.4, border),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]
            )
        )
        story.append(tm)

    # Browser Artefacts Summary
    if data["browser_summary"]["total"] > 0:
        story.append(Paragraph("6. Browser Artefacts Summary", h1_style))
        story.append(
            Paragraph(
                f"Total parsed records: <b>{data['browser_summary']['total']}</b> | "
                f"Flagged records: <b>{len(data['browser_summary']['flagged'])}</b>",
                body_style,
            )
        )
        dom_rows = [["Domain", "Records", "Flagged"]]
        for d in data["browser_summary"]["top_domains"]:
            dom_rows.append([_safe_text(d["domain"], 60), str(d["hits"]), str(d["flagged_hits"] or 0)])
        td = Table(dom_rows, colWidths=[118 * mm, 30 * mm, 30 * mm], repeatRows=1)
        td.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), navy),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, border),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, bg_soft]),
                ]
            )
        )
        story.append(Spacer(1, 4))
        if data["browser_summary"]["top_domains"]:
            story.append(_build_domains_bar_drawing(data["browser_summary"]["top_domains"]))
            story.append(Spacer(1, 4))
        story.append(td)

        if data["browser_summary"]["flagged"]:
            story.append(Paragraph("Flagged Browser Records", h2_style))
            fl_rows = [["UTC Time", "Type", "URL / Title", "Reason"]]
            for fb in data["browser_summary"]["flagged"][:20]:
                fl_rows.append(
                    [
                        fb["timestamp_utc"] or "N/A",
                        fb["artifact_type"],
                        Paragraph(_safe_text(fb["title"] or fb["url"], 90), small_style),
                        Paragraph(_safe_text(fb["flag_reason"], 60), small_style),
                    ]
                )
            tfl = Table(fl_rows, colWidths=[34 * mm, 18 * mm, 78 * mm, 48 * mm], repeatRows=1)
            tfl.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#9f1239")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTSIZE", (0, 0), (-1, -1), 7),
                        ("GRID", (0, 0), (-1, -1), 0.4, border),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ]
                )
            )
            story.append(tfl)

    # Automated Forensic Anomalies
    if data["anomalies"]:
        story.append(Paragraph("6b. Automated Forensic Anomalies Detected", h1_style))
        an_rows = [["Severity", "Exhibit", "Rule", "Finding"]]
        for an in data["anomalies"][:30]:
            an_rows.append(
                [
                    an["severity"].upper(),
                    an["evidence_uid"],
                    Paragraph(_safe_text(an["rule_code"], 32), small_style),
                    Paragraph(f"<b>{_safe_text(an['title'], 80)}</b><br/>{_safe_text(an['details'], 140)}", small_style),
                ]
            )
        tan = Table(an_rows, colWidths=[20 * mm, 24 * mm, 36 * mm, 98 * mm], repeatRows=1)
        tan.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#b45309")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 7),
                    ("GRID", (0, 0), (-1, -1), 0.4, border),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fffbeb")]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(tan)

    # Timeline visualisations + table
    story.append(Paragraph("7. Chronological Investigation Timeline (UTC)", h1_style))
    if data["timeline_agg"]["sources"]:
        story.append(_build_source_bar_drawing(data["timeline_agg"]["sources"]))
        story.append(Spacer(1, 3))
    if data["timeline_agg"]["daily"]:
        story.append(_build_daily_bar_drawing(data["timeline_agg"]["daily"]))
        story.append(Spacer(1, 6))
    tl_rows = [["Timestamp (UTC)", "Source", "Event", "Summary"]]
    for tr in data["timeline"][:60]:
        tl_rows.append(
            [
                tr["timestamp_utc"],
                tr["source_type"],
                Paragraph(_safe_text(tr["event_type"], 40), small_style),
                Paragraph(_safe_text(tr["summary"], 100), small_style),
            ]
        )
    if len(tl_rows) == 1:
        tl_rows.append(["—", "—", "—", "No timeline events recorded."])
    ttl = Table(tl_rows, colWidths=[34 * mm, 24 * mm, 32 * mm, 88 * mm], repeatRows=1)
    ttl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 6.8),
                ("GRID", (0, 0), (-1, -1), 0.4, border),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, bg_soft]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(ttl)

    # Chain of Custody
    story.append(PageBreak())
    story.append(Paragraph("8. Chain of Custody Audit Log", h1_style))
    story.append(
        Paragraph(
            f"Hash-Chain Verification Status: <b>{'VALID / INTACT' if data['stats']['custody_valid'] else 'BROKEN'}</b> "
            f"| Head Hash: <font name='Courier' size='7'>{data['stats']['custody_head_hash']}</font>",
            body_style,
        )
    )
    story.append(Spacer(1, 6))
    c_rows = [["#", "UTC Timestamp", "Action", "Actor", "Evidence", "Details / Entry Hash"]]
    for entry in data["custody"][:120]:
        c_rows.append(
            [
                str(entry["id"]),
                entry["timestamp_utc"],
                entry["action"],
                Paragraph(_safe_text(entry["actor"], 28), small_style),
                entry["evidence_uid"] or "CASE",
                Paragraph(
                    f"{_safe_text(entry['details'], 110)}<br/><font name='Courier' size='6'>hash: {entry['entry_hash'][:24]}...</font>",
                    small_style,
                ),
            ]
        )
    tc = Table(c_rows, colWidths=[10 * mm, 31 * mm, 24 * mm, 24 * mm, 20 * mm, 69 * mm], repeatRows=1)
    tc.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 6.8),
                ("GRID", (0, 0), (-1, -1), 0.4, border),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, bg_soft]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(tc)

    # Sign-off block
    story.append(Spacer(1, 16))
    story.append(Paragraph("9. Examiner Attestation & Sign-Off", h1_style))
    story.append(
        Paragraph(
            "I certify that this forensic examination report accurately reflects the authorised evidence registered, "
            "cryptographic integrity verifications performed, and analytical artefacts recovered by Foresight.",
            body_style,
        )
    )
    story.append(Spacer(1, 14))
    sig_table = Table(
        [
            ["Lead Examiner Signature:", "______________________________", "Date (UTC):", data["generated_at"][:10]],
            ["Peer Reviewer Signature:", "______________________________", "Report UID:", data["report_uid"]],
        ],
        colWidths=[42 * mm, 62 * mm, 24 * mm, 50 * mm],
    )
    sig_table.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 8.5), ("TOPPADDING", (0, 0), (-1, -1), 10)]))
    story.append(sig_table)

    doc.build(story, onFirstPage=_draw_chrome, onLaterPages=_draw_chrome)

    pdf_sha256 = hashlib.sha256(pdf_path.read_bytes()).hexdigest()
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO report_exports (case_id, report_uid, format, generated_by, file_path, sha256, generated_at)
        VALUES (?, ?, 'pdf', ?, ?, ?, ?)
        """,
        (case_id, data["report_uid"], generated_by, str(pdf_path), pdf_sha256, now),
    )
    record_custody_event(
        conn=conn,
        case_id=case_id,
        actor=generated_by,
        action="EXPORTED",
        details=f"Generated formal PDF forensic report {data['report_uid']} (SHA-256: {pdf_sha256[:16]}...).",
        evidence_sha256=pdf_sha256,
        timestamp_utc=now,
    )
    return {"report_uid": data["report_uid"], "path": pdf_path, "sha256": pdf_sha256, "format": "pdf"}


def generate_json_report(
    conn: sqlite3.Connection,
    reports_dir: Path,
    case_id: int,
    generated_by: str = "Investigator",
) -> dict[str, Any]:
    """Export machine-readable forensic case bundle as JSON."""
    data = collect_report_data(conn, case_id)
    reports_dir.mkdir(parents=True, exist_ok=True)
    json_path = reports_dir / f"{data['report_uid']}.json"
    content = json.dumps(data, indent=2, ensure_ascii=False)
    json_path.write_text(content, encoding="utf-8")
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO report_exports (case_id, report_uid, format, generated_by, file_path, sha256, generated_at)
        VALUES (?, ?, 'json', ?, ?, ?, ?)
        """,
        (case_id, data["report_uid"], generated_by, str(json_path), digest, now),
    )
    record_custody_event(
        conn=conn,
        case_id=case_id,
        actor=generated_by,
        action="EXPORTED",
        details=f"Exported JSON case bundle {data['report_uid']} (SHA-256: {digest[:16]}...).",
        evidence_sha256=digest,
        timestamp_utc=now,
    )
    return {"report_uid": data["report_uid"], "path": json_path, "sha256": digest, "format": "json", "data": data}
