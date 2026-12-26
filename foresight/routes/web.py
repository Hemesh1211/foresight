"""Server-rendered HTML workbench routes for Foresight."""

from __future__ import annotations

import tempfile
from pathlib import Path

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    flash,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)

from ..anomalies import list_case_anomalies
from ..compare import compare_evidence_items
from ..custody import record_custody_event, verify_custody_chain
from ..database import generate_next_case_number, get_db, utc_now_iso
from ..evidence_hash import format_bytes, verify_evidence_integrity
from ..exports import export_browser_csv, export_metadata_csv, export_timeline_csv
from ..meta_trace import extract_gps_summary, get_exiftool_version
from ..pipeline import (
    analyse_case_evidence,
    find_duplicate_evidence,
    ingest_evidence_file,
    run_evidence_analysis,
    verify_case_evidence,
)
from ..reports import collect_report_data, generate_json_report, generate_pdf_report
from ..sample_generator import seed_demo_case
from ..search import unified_search
from ..watchlist import add_keyword, delete_keyword, list_watchlist, rescan_all_browser_artifacts, toggle_keyword
from ..timeline import (
    SOURCE_COLORS,
    SOURCE_LABELS,
    build_browser_charts,
    build_dashboard_overview_chart,
    build_timeline_charts,
    load_timeline_dataframe,
)

web_bp = Blueprint("web", __name__)


@web_bp.route("/")
def dashboard():
    db = get_db()
    stats = {
        "cases": db.execute("SELECT COUNT(*) FROM cases").fetchone()[0],
        "open_cases": db.execute("SELECT COUNT(*) FROM cases WHERE status IN ('Open', 'In Progress', 'Under Review')").fetchone()[0],
        "evidence": db.execute("SELECT COUNT(*) FROM evidence").fetchone()[0],
        "verified": db.execute("SELECT COUNT(*) FROM evidence WHERE integrity_status = 'Verified'").fetchone()[0],
        "alerts": db.execute("SELECT COUNT(*) FROM evidence WHERE integrity_status != 'Verified'").fetchone()[0],
        "browser_records": db.execute("SELECT COUNT(*) FROM browser_artifacts").fetchone()[0],
        "flagged_browser": db.execute("SELECT COUNT(*) FROM browser_artifacts WHERE flagged = 1").fetchone()[0],
        "notes": db.execute("SELECT COUNT(*) FROM investigator_notes").fetchone()[0],
        "timeline": db.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0],
        "custody": db.execute("SELECT COUNT(*) FROM chain_of_custody").fetchone()[0],
        "total_bytes": format_bytes(db.execute("SELECT COALESCE(SUM(file_size), 0) FROM evidence").fetchone()[0]),
    }

    recent_cases = db.execute(
        """
        SELECT c.*,
               (SELECT COUNT(*) FROM evidence e WHERE e.case_id = c.id) AS evidence_count,
               (SELECT COUNT(*) FROM evidence e WHERE e.case_id = c.id AND e.integrity_status != 'Verified') AS alert_count,
               (SELECT COUNT(*) FROM investigator_notes n WHERE n.case_id = c.id) AS note_count
        FROM cases c
        ORDER BY c.updated_at DESC
        LIMIT 8
        """
    ).fetchall()

    recent_custody = db.execute(
        """
        SELECT cc.*, c.case_number, e.evidence_uid
        FROM chain_of_custody cc
        JOIN cases c ON c.id = cc.case_id
        LEFT JOIN evidence e ON e.id = cc.evidence_id
        ORDER BY cc.id DESC
        LIMIT 10
        """
    ).fetchall()

    chain_status = verify_custody_chain(db)
    overview_chart = build_dashboard_overview_chart(db)

    return render_template(
        "dashboard.html",
        stats=stats,
        recent_cases=recent_cases,
        recent_custody=recent_custody,
        chain_status=chain_status,
        overview_chart=overview_chart,
        exiftool_version=get_exiftool_version(),
    )


@web_bp.route("/cases", methods=["GET", "POST"])
def cases_list():
    db = get_db()
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        lead = request.form.get("lead_investigator", "").strip() or "Lead Examiner"
        org = request.form.get("organization", "").strip()
        auth_ref = request.form.get("authorisation_ref", "").strip()
        priority = request.form.get("priority", "Standard")
        status = request.form.get("status", "Open")
        desc = request.form.get("description", "").strip()
        case_number = request.form.get("case_number", "").strip() or generate_next_case_number(db)

        if not title:
            flash("Case title is required.", "error")
            return redirect(url_for("web.cases_list"))

        now = utc_now_iso()
        try:
            cur = db.execute(
                """
                INSERT INTO cases (case_number, title, description, lead_investigator, organization, authorisation_ref, status, priority, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (case_number, title, desc, lead, org, auth_ref, status, priority, now, now),
            )
            case_id = int(cur.lastrowid)
            record_custody_event(
                db,
                case_id=case_id,
                actor=lead,
                action="CASE_CREATED",
                details=f"Case {case_number} created. Authorisation ref: {auth_ref or 'Not specified'}.",
                timestamp_utc=now,
            )
            db.commit()
            flash(f"Created case {case_number}.", "success")
            return redirect(url_for("web.case_detail", case_id=case_id))
        except Exception as exc:
            db.rollback()
            flash(f"Could not create case: {exc}", "error")

    status_filter = request.args.get("status", "all")
    q = request.args.get("q", "").strip()
    clauses = ["1=1"]
    params = []
    if status_filter != "all":
        clauses.append("c.status = ?")
        params.append(status_filter)
    if q:
        like = f"%{q}%"
        clauses.append("(c.case_number LIKE ? OR c.title LIKE ? OR c.lead_investigator LIKE ? OR c.authorisation_ref LIKE ?)")
        params.extend([like] * 4)

    cases = db.execute(
        f"""
        SELECT c.*,
               (SELECT COUNT(*) FROM evidence e WHERE e.case_id = c.id) AS evidence_count,
               (SELECT COUNT(*) FROM evidence e WHERE e.case_id = c.id AND e.integrity_status != 'Verified') AS alert_count,
               (SELECT COUNT(*) FROM investigator_notes n WHERE n.case_id = c.id) AS note_count,
               (SELECT COUNT(*) FROM browser_artifacts b WHERE b.case_id = c.id) AS browser_count
        FROM cases c
        WHERE {' AND '.join(clauses)}
        ORDER BY c.updated_at DESC
        """,
        params,
    ).fetchall()

    return render_template(
        "cases.html",
        cases=cases,
        status_filter=status_filter,
        q=q,
        next_case_number=generate_next_case_number(db),
    )


@web_bp.route("/cases/<int:case_id>")
def case_detail(case_id: int):
    db = get_db()
    case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if not case:
        abort(404)

    active_tab = request.args.get("tab", "overview")
    evidence_rows = db.execute(
        """
        SELECT e.*,
               (SELECT COUNT(*) FROM metadata_records m WHERE m.evidence_id = e.id) AS metadata_count,
               (SELECT COUNT(*) FROM browser_artifacts b WHERE b.evidence_id = e.id) AS browser_count,
               (SELECT COUNT(*) FROM timeline_events t WHERE t.evidence_id = e.id) AS timeline_count,
               (SELECT COUNT(*) FROM evidence d WHERE lower(d.sha256) = lower(e.sha256) AND d.id != e.id) AS dup_count
        FROM evidence e
        WHERE e.case_id = ?
        ORDER BY e.id ASC
        """,
        (case_id,),
    ).fetchall()

    # Key EXIF/Document metadata preview table
    meta_highlights = db.execute(
        """
        SELECT m.*, e.evidence_uid, e.original_filename, e.category
        FROM metadata_records m
        JOIN evidence e ON e.id = m.evidence_id
        WHERE e.case_id = ?
          AND m.tag IN (
              'Make','Model','Software','DateTimeOriginal','CreateDate','ModifyDate',
              'GPSLatitude','GPSLongitude','Author','author','last_modified_by',
              'Creator','Producer','Title','title','PageCount','WordCount','revision',
              'EntryCount','EncryptedEntries','ImageWidth','ImageHeight','URLCount','IPv4Count'
          )
        ORDER BY e.id ASC, m.group_name ASC, m.tag ASC
        LIMIT 200
        """,
        (case_id,),
    ).fetchall()

    # Browser artefacts
    b_filter = request.args.get("b_filter", "all")
    b_query = request.args.get("b_q", "").strip()
    b_clauses = ["b.case_id = ?"]
    b_params: list = [case_id]
    if b_filter == "flagged":
        b_clauses.append("b.flagged = 1")
    elif b_filter in {"visit", "download", "bookmark", "search_term"}:
        b_clauses.append("b.artifact_type = ?")
        b_params.append(b_filter)
    if b_query:
        like = f"%{b_query}%"
        b_clauses.append("(b.url LIKE ? OR b.title LIKE ? OR b.domain LIKE ?)")
        b_params.extend([like] * 3)

    browser_rows = db.execute(
        f"""
        SELECT b.*, e.evidence_uid
        FROM browser_artifacts b
        JOIN evidence e ON e.id = b.evidence_id
        WHERE {' AND '.join(b_clauses)}
        ORDER BY b.flagged DESC, b.timestamp_utc DESC
        LIMIT 300
        """,
        b_params,
    ).fetchall()
    browser_charts = build_browser_charts(db, case_id=case_id)

    # Timeline
    tl_source = request.args.get("tl_source", "all")
    tl_severity = request.args.get("tl_severity", "all")
    tl_q = request.args.get("tl_q", "").strip()
    tl_df = load_timeline_dataframe(db, case_id=case_id, source_type=tl_source, severity=tl_severity, query=tl_q)
    timeline_charts = build_timeline_charts(tl_df)
    timeline_rows = [] if tl_df.empty else tl_df.drop(columns=["dt"]).to_dict(orient="records")[:300]

    # Notes
    notes = db.execute(
        """
        SELECT n.*, e.evidence_uid, e.original_filename
        FROM investigator_notes n
        LEFT JOIN evidence e ON e.id = n.evidence_id
        WHERE n.case_id = ?
        ORDER BY n.created_at DESC
        """,
        (case_id,),
    ).fetchall()

    # Chain of Custody
    custody = db.execute(
        """
        SELECT cc.*, e.evidence_uid
        FROM chain_of_custody cc
        LEFT JOIN evidence e ON e.id = cc.evidence_id
        WHERE cc.case_id = ?
        ORDER BY cc.id DESC
        """,
        (case_id,),
    ).fetchall()
    chain_check = verify_custody_chain(db, case_id=case_id)

    # Report exports
    exports = db.execute(
        "SELECT * FROM report_exports WHERE case_id = ? ORDER BY id DESC LIMIT 20",
        (case_id,),
    ).fetchall()

    # Quick case stats
    verified_cnt = sum(1 for e in evidence_rows if e["integrity_status"] == "Verified")
    total_size = sum(e["file_size"] for e in evidence_rows)

    anomalies = list_case_anomalies(db, case_id)

    return render_template(
        "case_detail.html",
        case=case,
        active_tab=active_tab,
        evidence=evidence_rows,
        verified_cnt=verified_cnt,
        total_size_human=format_bytes(total_size),
        meta_highlights=meta_highlights,
        browser_rows=browser_rows,
        browser_charts=browser_charts,
        b_filter=b_filter,
        b_query=b_query,
        timeline_rows=timeline_rows,
        timeline_charts=timeline_charts,
        tl_source=tl_source,
        tl_severity=tl_severity,
        tl_q=tl_q,
        notes=notes,
        custody=custody,
        chain_check=chain_check,
        exports=exports,
        anomalies=anomalies,
        source_labels=SOURCE_LABELS,
        source_colors=SOURCE_COLORS,
    )


@web_bp.route("/cases/<int:case_id>/status", methods=["POST"])
def update_case_status(case_id: int):
    db = get_db()
    case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if not case:
        abort(404)
    new_status = request.form.get("status", case["status"])
    new_priority = request.form.get("priority", case["priority"])
    actor = request.form.get("actor", case["lead_investigator"]).strip() or "Investigator"
    now = utc_now_iso()
    db.execute(
        "UPDATE cases SET status = ?, priority = ?, updated_at = ? WHERE id = ?",
        (new_status, new_priority, now, case_id),
    )
    record_custody_event(
        db,
        case_id=case_id,
        actor=actor,
        action="TRANSFERRED",
        details=f"Case status updated to '{new_status}' (priority: {new_priority}).",
        timestamp_utc=now,
    )
    db.commit()
    flash("Case status updated.", "success")
    return redirect(url_for("web.case_detail", case_id=case_id))


@web_bp.route("/cases/<int:case_id>/evidence/upload", methods=["POST"])
def upload_evidence(case_id: int):
    db = get_db()
    case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if not case:
        abort(404)

    # Support both multi-file "files" field and legacy single-file "file" field
    files = [f for f in request.files.getlist("files") if f and f.filename]
    single = request.files.get("file")
    if single and single.filename:
        files.append(single)

    acquired_by = request.form.get("acquired_by", "").strip() or case["lead_investigator"]
    acquisition_source = request.form.get("acquisition_source", "").strip() or "Authorised Upload"
    acquisition_method = request.form.get("acquisition_method", "").strip() or "Logical Upload"
    category_override = request.form.get("category", "auto")
    tags = request.form.get("tags", "").strip()
    description = request.form.get("description", "").strip()

    if not files:
        flash("Please select at least one authorised evidence file to upload.", "error")
        return redirect(url_for("web.case_detail", case_id=case_id, tab="evidence"))

    ingested = []
    dup_messages = []
    with tempfile.TemporaryDirectory() as tmpdir:
        for idx, file in enumerate(files):
            safe_sub = Path(tmpdir) / str(idx)
            safe_sub.mkdir(parents=True, exist_ok=True)
            tmp_path = safe_sub / Path(file.filename).name
            file.save(tmp_path)
            res = ingest_evidence_file(
                conn=db,
                vault_dir=current_app.config["VAULT_DIR"],
                case_id=case_id,
                source_path=tmp_path,
                original_filename=file.filename,
                acquired_by=acquired_by,
                acquisition_source=acquisition_source,
                acquisition_method=acquisition_method,
                tags=tags,
                description=description,
                category_override=category_override if len(files) == 1 else "auto",
                storage_mode="vault",
                run_analysis=True,
            )
            ingested.append(res)
            if res["duplicates"]:
                refs = ", ".join(f"{d['case_number']}/{d['evidence_uid']}" for d in res["duplicates"][:3])
                dup_messages.append(f"{res['evidence_uid']} ({res['filename']}) matches {refs}")
    db.commit()

    if len(ingested) == 1:
        r = ingested[0]
        flash(f"Registered & analysed {r['evidence_uid']} ({r['filename']}) — SHA-256: {r['sha256'][:16]}... (locked read-only).", "success")
    else:
        uids = ", ".join(r["evidence_uid"] for r in ingested[:6])
        more = f" (+{len(ingested) - 6} more)" if len(ingested) > 6 else ""
        flash(f"Batch registered & analysed {len(ingested)} evidence files ({uids}{more}). Vault copies locked read-only.", "success")

    if dup_messages:
        flash(f"Duplicate SHA-256 detected: {'; '.join(dup_messages)}.", "info")

    return redirect(url_for("web.case_detail", case_id=case_id, tab="evidence"))


@web_bp.route("/cases/<int:case_id>/evidence/verify-all", methods=["POST"])
def verify_all_evidence(case_id: int):
    db = get_db()
    case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if not case:
        abort(404)
    actor = request.form.get("actor", case["lead_investigator"]).strip() or "Investigator"
    summary = verify_case_evidence(db, case_id, actor=actor)
    db.commit()
    alerts = summary["mismatched"] + summary["missing"]
    level = "error" if alerts > 0 else "success"
    flash(
        f"Batch SHA-256 verification complete: {summary['verified']}/{summary['total']} verified"
        + (f", {summary['mismatched']} mismatch, {summary['missing']} missing." if alerts else " — all exhibits intact."),
        level,
    )
    return redirect(url_for("web.case_detail", case_id=case_id, tab="evidence"))


@web_bp.route("/cases/<int:case_id>/evidence/analyse-all", methods=["POST"])
def analyse_all_evidence(case_id: int):
    db = get_db()
    case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if not case:
        abort(404)
    actor = request.form.get("actor", case["lead_investigator"]).strip() or "Investigator"
    summary = analyse_case_evidence(db, case_id, actor=actor)
    db.commit()
    flash(
        f"Batch re-analysis complete: {summary['complete']}/{summary['total']} completed"
        + (f" ({summary['errors']} error(s))." if summary["errors"] else "."),
        "success" if not summary["errors"] else "error",
    )
    return redirect(url_for("web.case_detail", case_id=case_id, tab="evidence"))


def _csv_response(data: bytes, filename: str) -> Response:
    return Response(
        data,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@web_bp.route("/cases/<int:case_id>/export/timeline.csv")
def export_case_timeline_csv(case_id: int):
    db = get_db()
    if not db.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone():
        abort(404)
    data, filename = export_timeline_csv(
        db,
        case_id=case_id,
        source_type=request.args.get("tl_source", "all"),
        severity=request.args.get("tl_severity", "all"),
        query=request.args.get("tl_q", "").strip() or None,
    )
    db.commit()
    return _csv_response(data, filename)


@web_bp.route("/timeline/export.csv")
def export_global_timeline_csv():
    db = get_db()
    case_id = request.args.get("case_id", type=int)
    data, filename = export_timeline_csv(
        db,
        case_id=case_id,
        source_type=request.args.get("source_type", "all"),
        severity=request.args.get("severity", "all"),
        date_from=request.args.get("date_from") or None,
        date_to=request.args.get("date_to") or None,
        query=request.args.get("q", "").strip() or None,
    )
    if case_id:
        db.commit()
    return _csv_response(data, filename)


@web_bp.route("/cases/<int:case_id>/export/browser.csv")
def export_case_browser_csv(case_id: int):
    db = get_db()
    if not db.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone():
        abort(404)
    data, filename = export_browser_csv(
        db,
        case_id=case_id,
        b_filter=request.args.get("b_filter", "all"),
        b_query=request.args.get("b_q", "").strip(),
    )
    db.commit()
    return _csv_response(data, filename)


@web_bp.route("/cases/<int:case_id>/export/metadata.csv")
def export_case_metadata_csv(case_id: int):
    db = get_db()
    if not db.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone():
        abort(404)
    data, filename = export_metadata_csv(db, case_id=case_id)
    db.commit()
    return _csv_response(data, filename)


@web_bp.route("/evidence/<int:evidence_id>/export/metadata.csv")
def export_item_metadata_csv(evidence_id: int):
    db = get_db()
    try:
        data, filename = export_metadata_csv(db, evidence_id=evidence_id)
    except ValueError:
        abort(404)
    db.commit()
    return _csv_response(data, filename)


@web_bp.route("/cases/<int:case_id>/notes", methods=["POST"])
def add_note(case_id: int):
    db = get_db()
    case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if not case:
        abort(404)

    title = request.form.get("title", "").strip()
    content = request.form.get("content", "").strip()
    author = request.form.get("author", "").strip() or case["lead_investigator"]
    category = request.form.get("category", "Observation")
    severity = request.form.get("severity", "info")
    evidence_id = request.form.get("evidence_id", type=int) or None
    include_in_report = 1 if request.form.get("include_in_report") == "1" else 0
    next_tab = request.form.get("next_tab", "notes")

    if not title or not content:
        flash("Note title and content are required.", "error")
        return redirect(url_for("web.case_detail", case_id=case_id, tab=next_tab))

    now = utc_now_iso()
    db.execute(
        """
        INSERT INTO investigator_notes (case_id, evidence_id, author, title, content, category, severity, include_in_report, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (case_id, evidence_id, author, title, content, category, severity, include_in_report, now, now),
    )
    db.execute(
        """
        INSERT INTO timeline_events (case_id, evidence_id, timestamp_utc, source_type, event_type, summary, details, severity)
        VALUES (?, ?, ?, 'note', ?, ?, ?, ?)
        """,
        (case_id, evidence_id, now, f"Note: {category}", title, content[:300], "high" if severity in {"high", "critical"} else "info"),
    )
    record_custody_event(
        db,
        case_id=case_id,
        evidence_id=evidence_id,
        actor=author,
        action="NOTE_ADDED",
        details=f"Added {category} note ({severity}): {title}",
        timestamp_utc=now,
    )
    db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now, case_id))
    db.commit()
    flash("Investigator note recorded and added to case timeline.", "success")

    if request.form.get("return_to_evidence") and evidence_id:
        return redirect(url_for("web.evidence_detail", evidence_id=evidence_id))
    return redirect(url_for("web.case_detail", case_id=case_id, tab=next_tab))


@web_bp.route("/cases/<int:case_id>/custody", methods=["POST"])
def add_custody_record(case_id: int):
    db = get_db()
    case = db.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if not case:
        abort(404)
    actor = request.form.get("actor", "").strip() or case["lead_investigator"]
    action = request.form.get("action", "TRANSFERRED")
    location = request.form.get("location", "Foresight Vault").strip() or "Foresight Vault"
    details = request.form.get("details", "").strip()
    evidence_id = request.form.get("evidence_id", type=int) or None
    ev_sha = ""
    if evidence_id:
        row = db.execute("SELECT sha256 FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
        ev_sha = row["sha256"] if row else ""
    record_custody_event(
        db,
        case_id=case_id,
        evidence_id=evidence_id,
        actor=actor,
        action=action,
        location=location,
        details=details or f"Manual custody entry: {action}",
        evidence_sha256=ev_sha,
    )
    db.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (utc_now_iso(), case_id))
    db.commit()
    flash("Chain of custody record appended and hash-chained.", "success")
    return redirect(url_for("web.case_detail", case_id=case_id, tab="custody"))


@web_bp.route("/evidence/<int:evidence_id>")
def evidence_detail(evidence_id: int):
    db = get_db()
    ev = db.execute(
        """
        SELECT e.*, c.case_number, c.title AS case_title, c.lead_investigator
        FROM evidence e
        JOIN cases c ON c.id = e.case_id
        WHERE e.id = ?
        """,
        (evidence_id,),
    ).fetchone()
    if not ev:
        abort(404)

    metadata_rows = db.execute(
        "SELECT * FROM metadata_records WHERE evidence_id = ? ORDER BY group_name ASC, tag ASC",
        (evidence_id,),
    ).fetchall()
    grouped_meta: dict[str, list] = {}
    for m in metadata_rows:
        grouped_meta.setdefault(m["group_name"], []).append(m)

    gps = extract_gps_summary(metadata_rows)

    checks = db.execute(
        "SELECT * FROM integrity_checks WHERE evidence_id = ? ORDER BY id DESC",
        (evidence_id,),
    ).fetchall()

    custody = db.execute(
        "SELECT * FROM chain_of_custody WHERE evidence_id = ? ORDER BY id DESC",
        (evidence_id,),
    ).fetchall()

    browser_rows = db.execute(
        "SELECT * FROM browser_artifacts WHERE evidence_id = ? ORDER BY flagged DESC, timestamp_utc DESC LIMIT 200",
        (evidence_id,),
    ).fetchall()

    notes = db.execute(
        "SELECT * FROM investigator_notes WHERE evidence_id = ? ORDER BY created_at DESC",
        (evidence_id,),
    ).fetchall()

    other_evidence = db.execute(
        "SELECT id, evidence_uid, original_filename FROM evidence WHERE case_id = ? AND id != ? ORDER BY id",
        (ev["case_id"], evidence_id),
    ).fetchall()

    text_preview = None
    if ev["category"] == "log_text":
        p = Path(ev["stored_path"])
        if p.is_file():
            text_preview = p.read_text(encoding="utf-8", errors="replace")[:4000]

    duplicates = find_duplicate_evidence(db, ev["sha256"], exclude_id=ev["id"])
    anomalies = [
        dict(r)
        for r in db.execute(
            """
            SELECT * FROM evidence_anomalies
            WHERE evidence_id = ?
            ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id ASC
            """,
            (evidence_id,),
        ).fetchall()
    ]

    return render_template(
        "evidence_detail.html",
        ev=ev,
        grouped_meta=grouped_meta,
        total_meta=len(metadata_rows),
        gps=gps,
        checks=checks,
        custody=custody,
        browser_rows=browser_rows,
        notes=notes,
        other_evidence=other_evidence,
        text_preview=text_preview,
        duplicates=duplicates,
        anomalies=anomalies,
    )


@web_bp.route("/evidence/<int:evidence_id>/preview")
def evidence_preview(evidence_id: int):
    db = get_db()
    ev = db.execute("SELECT stored_path, category, mime_type FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
    if not ev or ev["category"] != "image":
        abort(404)
    p = Path(ev["stored_path"])
    if not p.is_file():
        abort(404)
    return send_file(p, mimetype=ev["mime_type"] or "image/jpeg")


@web_bp.route("/evidence/<int:evidence_id>/verify", methods=["POST"])
def verify_evidence_action(evidence_id: int):
    db = get_db()
    actor = request.form.get("actor", "Investigator").strip() or "Investigator"
    notes = request.form.get("notes", "").strip()
    res = verify_evidence_integrity(db, evidence_id, actor=actor, notes=notes)
    db.commit()
    level = "success" if res["status"] == "Verified" else "error"
    flash(f"Integrity verification for {res['evidence_uid']}: {res['status']}. {res['details']}", level)
    return redirect(request.referrer or url_for("web.evidence_detail", evidence_id=evidence_id))


@web_bp.route("/evidence/<int:evidence_id>/analyse", methods=["POST"])
def analyse_evidence_action(evidence_id: int):
    db = get_db()
    res = run_evidence_analysis(db, evidence_id, actor="Investigator")
    db.commit()
    flash(f"Re-analysed evidence: {res.get('summary', res.get('status'))}", "success")
    return redirect(request.referrer or url_for("web.evidence_detail", evidence_id=evidence_id))


@web_bp.route("/evidence/<int:evidence_id>/download")
def download_evidence(evidence_id: int):
    db = get_db()
    ev = db.execute("SELECT * FROM evidence WHERE id = ?", (evidence_id,)).fetchone()
    if not ev:
        abort(404)
    p = Path(ev["stored_path"])
    if not p.is_file():
        flash("Evidence file missing from vault.", "error")
        return redirect(url_for("web.evidence_detail", evidence_id=evidence_id))
    record_custody_event(
        db,
        case_id=ev["case_id"],
        evidence_id=ev["id"],
        actor="Investigator",
        action="EXPORTED",
        details=f"Downloaded vault copy of {ev['original_filename']}.",
        evidence_sha256=ev["sha256"],
    )
    db.commit()
    return send_file(p, as_attachment=True, download_name=ev["original_filename"])


@web_bp.route("/timeline")
def timeline_page():
    db = get_db()
    cases = db.execute("SELECT id, case_number, title FROM cases ORDER BY id DESC").fetchall()
    case_id = request.args.get("case_id", type=int)
    source_type = request.args.get("source_type", "all")
    severity = request.args.get("severity", "all")
    date_from = request.args.get("date_from", "")
    date_to = request.args.get("date_to", "")
    q = request.args.get("q", "").strip()

    df = load_timeline_dataframe(
        db,
        case_id=case_id,
        source_type=source_type,
        severity=severity,
        date_from=date_from or None,
        date_to=date_to or None,
        query=q or None,
    )
    charts = build_timeline_charts(df)
    events = [] if df.empty else df.drop(columns=["dt"]).to_dict(orient="records")[:400]

    return render_template(
        "timeline.html",
        cases=cases,
        selected_case_id=case_id,
        source_type=source_type,
        severity=severity,
        date_from=date_from,
        date_to=date_to,
        q=q,
        charts=charts,
        events=events,
        source_labels=SOURCE_LABELS,
        source_colors=SOURCE_COLORS,
    )


@web_bp.route("/compare")
def compare_page():
    db = get_db()
    all_evidence = db.execute(
        """
        SELECT e.id, e.evidence_uid, e.original_filename, e.category, c.case_number
        FROM evidence e
        JOIN cases c ON c.id = e.case_id
        ORDER BY c.id DESC, e.id ASC
        """
    ).fetchall()

    a_id = request.args.get("a", type=int)
    b_id = request.args.get("b", type=int)
    diff_only = request.args.get("diff_only") == "1"

    # Default to first two items in the same case (e.g. whiteboard_original vs whiteboard_edited)
    if not a_id and not b_id and len(all_evidence) >= 2:
        a_id = all_evidence[0]["id"]
        b_id = all_evidence[1]["id"]

    comparison = None
    if a_id and b_id:
        try:
            comparison = compare_evidence_items(db, a_id, b_id)
        except ValueError:
            flash("Unable to compare selected evidence items.", "error")

    return render_template(
        "compare.html",
        all_evidence=all_evidence,
        a_id=a_id,
        b_id=b_id,
        diff_only=diff_only,
        comparison=comparison,
    )


@web_bp.route("/search")
def search_page():
    db = get_db()
    cases = db.execute("SELECT id, case_number, title FROM cases ORDER BY id DESC").fetchall()
    q = request.args.get("q", "").strip()
    case_id = request.args.get("case_id", type=int)
    category = request.args.get("category", "all")
    status = request.args.get("status", "all")
    flagged = request.args.get("flagged") == "1"

    results = unified_search(db, query=q, case_id=case_id, category=category, integrity_status=status, flagged_only=flagged)
    return render_template(
        "search.html",
        cases=cases,
        results=results,
        q=q,
        selected_case_id=case_id,
        category=category,
        status=status,
        flagged=flagged,
    )


@web_bp.route("/custody")
def custody_page():
    db = get_db()
    cases = db.execute("SELECT id, case_number, title FROM cases ORDER BY id DESC").fetchall()
    case_id = request.args.get("case_id", type=int)
    action = request.args.get("action", "all")

    clauses = ["1=1"]
    params: list = []
    if case_id:
        clauses.append("cc.case_id = ?")
        params.append(case_id)
    if action != "all":
        clauses.append("cc.action = ?")
        params.append(action)

    entries = db.execute(
        f"""
        SELECT cc.*, c.case_number, e.evidence_uid
        FROM chain_of_custody cc
        JOIN cases c ON c.id = cc.case_id
        LEFT JOIN evidence e ON e.id = cc.evidence_id
        WHERE {' AND '.join(clauses)}
        ORDER BY cc.id DESC
        LIMIT 300
        """,
        params,
    ).fetchall()

    chain_check = verify_custody_chain(db, case_id=case_id)
    action_types = [r[0] for r in db.execute("SELECT DISTINCT action FROM chain_of_custody ORDER BY action").fetchall()]

    return render_template(
        "custody.html",
        cases=cases,
        selected_case_id=case_id,
        action_filter=action,
        action_types=action_types,
        entries=entries,
        chain_check=chain_check,
    )


@web_bp.route("/cases/<int:case_id>/report")
def report_html(case_id: int):
    db = get_db()
    try:
        data = collect_report_data(db, case_id)
    except ValueError:
        abort(404)
    df_tl = load_timeline_dataframe(db, case_id=case_id, limit=500)
    charts = build_timeline_charts(df_tl)
    return render_template("report_template.html", data=data, charts=charts)


@web_bp.route("/cases/<int:case_id>/report/pdf")
def report_pdf_download(case_id: int):
    db = get_db()
    try:
        res = generate_pdf_report(db, current_app.config["REPORTS_DIR"], case_id, generated_by="Lead Examiner")
        db.commit()
        return send_file(res["path"], as_attachment=True, download_name=f"{res['report_uid']}.pdf", mimetype="application/pdf")
    except ValueError:
        abort(404)


@web_bp.route("/cases/<int:case_id>/report/json")
def report_json_download(case_id: int):
    db = get_db()
    try:
        res = generate_json_report(db, current_app.config["REPORTS_DIR"], case_id, generated_by="Lead Examiner")
        db.commit()
        return send_file(res["path"], as_attachment=True, download_name=f"{res['report_uid']}.json", mimetype="application/json")
    except ValueError:
        abort(404)


@web_bp.route("/demo/seed", methods=["POST"])
def demo_seed():
    db = get_db()
    res = seed_demo_case(db, current_app.config["VAULT_DIR"], current_app.config["SAMPLE_DIR"])
    db.commit()
    if res["created"]:
        flash(f"Loaded synthetic demo case {res['case_number']} with {res['evidence_count']} evidence artefacts.", "success")
    else:
        flash(f"Demo case {res['case_number']} is already loaded.", "info")
    return redirect(url_for("web.case_detail", case_id=res["case_id"]))


@web_bp.route("/watchlist", methods=["GET", "POST"])
def watchlist_page():
    db = get_db()
    if request.method == "POST":
        kw = request.form.get("keyword", "").strip()
        cat = request.form.get("category", "Custom")
        sev = request.form.get("severity", "high")
        notes = request.form.get("notes", "").strip()
        try:
            add_keyword(db, keyword=kw, category=cat, severity=sev, notes=notes)
            db.commit()
            flash(f"Added watchlist keyword '{kw.lower()}'. Click Re-Scan to update browser hits.", "success")
        except Exception as exc:
            db.rollback()
            flash(f"Could not add keyword: {exc}", "error")
        return redirect(url_for("web.watchlist_page"))

    keywords = list_watchlist(db)
    active_count = sum(1 for k in keywords if k["enabled"])
    total_flagged = db.execute("SELECT COUNT(*) FROM browser_artifacts WHERE flagged = 1").fetchone()[0]
    return render_template(
        "watchlist.html",
        keywords=keywords,
        active_count=active_count,
        total_flagged=total_flagged,
    )


@web_bp.route("/watchlist/<int:keyword_id>/toggle", methods=["POST"])
def watchlist_toggle(keyword_id: int):
    db = get_db()
    try:
        res = toggle_keyword(db, keyword_id)
        db.commit()
        state = "enabled" if res["enabled"] else "disabled"
        flash(f"Keyword '{res['keyword']}' {state}. Re-scan to apply changes.", "info")
    except ValueError as exc:
        flash(str(exc), "error")
    return redirect(url_for("web.watchlist_page"))


@web_bp.route("/watchlist/<int:keyword_id>/delete", methods=["POST"])
def watchlist_delete(keyword_id: int):
    db = get_db()
    delete_keyword(db, keyword_id)
    db.commit()
    flash("Watchlist keyword removed. Re-scan to update browser hits.", "info")
    return redirect(url_for("web.watchlist_page"))


@web_bp.route("/watchlist/rescan", methods=["POST"])
def watchlist_rescan():
    db = get_db()
    summary = rescan_all_browser_artifacts(db)
    db.commit()
    flash(
        f"Re-scanned {summary['records_scanned']} browser record(s) against {summary['keywords_active']} active keyword(s) "
        f"— {summary['flagged_total']} flagged across {summary['cases_updated']} case(s). FTS5 index rebuilt.",
        "success",
    )
    return redirect(url_for("web.watchlist_page"))
