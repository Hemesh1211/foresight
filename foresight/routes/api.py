"""REST JSON API routes for Foresight."""

from __future__ import annotations

from pathlib import Path

from flask import Blueprint, current_app, jsonify, request, send_file

from ..anomalies import list_case_anomalies
from ..compare import compare_evidence_items
from ..custody import record_custody_event, verify_custody_chain
from ..database import get_db, utc_now_iso
from ..evidence_hash import verify_evidence_integrity
from ..pipeline import analyse_case_evidence, run_evidence_analysis, verify_case_evidence
from ..reports import collect_report_data, generate_json_report, generate_pdf_report
from ..sample_generator import seed_demo_case
from ..search import unified_search
from ..timeline import build_browser_charts, build_timeline_charts, load_timeline_dataframe
from ..watchlist import add_keyword, list_watchlist, rescan_all_browser_artifacts

api_bp = Blueprint("api", __name__, url_prefix="/api")


@api_bp.route("/health")
def health():
    db = get_db()
    case_count = db.execute("SELECT COUNT(*) FROM cases").fetchone()[0]
    ev_count = db.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
    return jsonify({"status": "ok", "service": "foresight", "cases": case_count, "evidence": ev_count})


@api_bp.route("/cases")
def list_cases():
    db = get_db()
    rows = db.execute(
        """
        SELECT c.*,
               (SELECT COUNT(*) FROM evidence e WHERE e.case_id = c.id) AS evidence_count,
               (SELECT COUNT(*) FROM investigator_notes n WHERE n.case_id = c.id) AS note_count
        FROM cases c
        ORDER BY c.updated_at DESC
        """
    ).fetchall()
    return jsonify([dict(r) for r in rows])


@api_bp.route("/cases/<int:case_id>/verify-all", methods=["POST"])
def api_verify_case(case_id: int):
    db = get_db()
    if not db.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone():
        return jsonify({"error": "Case not found"}), 404
    payload = request.get_json(silent=True) or {}
    actor = str(payload.get("actor") or "Investigator").strip()
    result = verify_case_evidence(db, case_id, actor=actor)
    db.commit()
    return jsonify(result)


@api_bp.route("/cases/<int:case_id>/analyse-all", methods=["POST"])
def api_analyse_case(case_id: int):
    db = get_db()
    if not db.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone():
        return jsonify({"error": "Case not found"}), 404
    payload = request.get_json(silent=True) or {}
    actor = str(payload.get("actor") or "Investigator").strip()
    result = analyse_case_evidence(db, case_id, actor=actor)
    db.commit()
    return jsonify(result)


@api_bp.route("/evidence/<int:evidence_id>/verify", methods=["POST"])
def api_verify_evidence(evidence_id: int):
    db = get_db()
    payload = request.get_json(silent=True) or {}
    actor = str(payload.get("actor") or request.form.get("actor") or "Investigator").strip()
    notes = str(payload.get("notes") or request.form.get("notes") or "").strip()
    try:
        result = verify_evidence_integrity(db, evidence_id, actor=actor, notes=notes)
        db.commit()
        return jsonify(result)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 404


@api_bp.route("/evidence/<int:evidence_id>/analyse", methods=["POST"])
def api_analyse_evidence(evidence_id: int):
    db = get_db()
    payload = request.get_json(silent=True) or {}
    actor = str(payload.get("actor") or "Investigator").strip()
    try:
        result = run_evidence_analysis(db, evidence_id, actor=actor)
        db.commit()
        return jsonify(result)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 404


@api_bp.route("/custody/verify")
def api_verify_custody():
    db = get_db()
    case_id = request.args.get("case_id", type=int)
    return jsonify(verify_custody_chain(db, case_id=case_id))


@api_bp.route("/timeline")
def api_timeline():
    db = get_db()
    case_id = request.args.get("case_id", type=int)
    source_type = request.args.get("source_type", "all")
    severity = request.args.get("severity", "all")
    date_from = request.args.get("date_from")
    date_to = request.args.get("date_to")
    query = request.args.get("q")
    df = load_timeline_dataframe(
        db,
        case_id=case_id,
        source_type=source_type,
        severity=severity,
        date_from=date_from,
        date_to=date_to,
        query=query,
    )
    charts = build_timeline_charts(df)
    events = []
    if not df.empty:
        events = df.drop(columns=["dt"]).to_dict(orient="records")
    return jsonify({"summary": charts["summary"], "charts": charts, "events": events[:500]})


@api_bp.route("/browser/charts")
def api_browser_charts():
    db = get_db()
    case_id = request.args.get("case_id", type=int)
    return jsonify(build_browser_charts(db, case_id=case_id))


@api_bp.route("/compare")
def api_compare():
    db = get_db()
    a = request.args.get("a", type=int)
    b = request.args.get("b", type=int)
    if not a or not b:
        return jsonify({"error": "Parameters 'a' and 'b' (evidence IDs) are required."}), 400
    try:
        return jsonify(compare_evidence_items(db, a, b))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 404


@api_bp.route("/search")
def api_search():
    db = get_db()
    return jsonify(
        unified_search(
            db,
            query=request.args.get("q", ""),
            case_id=request.args.get("case_id", type=int),
            category=request.args.get("category", "all"),
            integrity_status=request.args.get("status", "all"),
            flagged_only=request.args.get("flagged") == "1",
        )
    )


@api_bp.route("/cases/<int:case_id>/report")
def api_report_data(case_id: int):
    db = get_db()
    try:
        return jsonify(collect_report_data(db, case_id))
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 404


@api_bp.route("/cases/<int:case_id>/report/pdf", methods=["GET", "POST"])
def api_report_pdf(case_id: int):
    db = get_db()
    generated_by = request.values.get("by", "Lead Examiner")
    try:
        res = generate_pdf_report(db, current_app.config["REPORTS_DIR"], case_id, generated_by=generated_by)
        db.commit()
        return send_file(res["path"], as_attachment=True, download_name=f"{res['report_uid']}.pdf", mimetype="application/pdf")
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 404


@api_bp.route("/cases/<int:case_id>/report/json", methods=["GET", "POST"])
def api_report_json(case_id: int):
    db = get_db()
    generated_by = request.values.get("by", "Lead Examiner")
    try:
        res = generate_json_report(db, current_app.config["REPORTS_DIR"], case_id, generated_by=generated_by)
        db.commit()
        return send_file(res["path"], as_attachment=True, download_name=f"{res['report_uid']}.json", mimetype="application/json")
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 404


@api_bp.route("/demo/seed", methods=["POST"])
def api_seed_demo():
    db = get_db()
    res = seed_demo_case(db, current_app.config["VAULT_DIR"], current_app.config["SAMPLE_DIR"])
    db.commit()
    return jsonify(res)


@api_bp.route("/notes/<int:note_id>/toggle-report", methods=["POST"])
def api_toggle_note_report(note_id: int):
    db = get_db()
    row = db.execute("SELECT id, include_in_report, case_id, title FROM investigator_notes WHERE id = ?", (note_id,)).fetchone()
    if not row:
        return jsonify({"error": "Note not found"}), 404
    new_val = 0 if row["include_in_report"] else 1
    db.execute(
        "UPDATE investigator_notes SET include_in_report = ?, updated_at = ? WHERE id = ?",
        (new_val, utc_now_iso(), note_id),
    )
    record_custody_event(
        db,
        case_id=row["case_id"],
        actor="Investigator",
        action="NOTE_ADDED",
        details=f"Toggled report inclusion to {bool(new_val)} for note: {row['title']}",
    )
    db.commit()
    return jsonify({"id": note_id, "include_in_report": new_val})


@api_bp.route("/cases/<int:case_id>/anomalies")
def api_case_anomalies(case_id: int):
    db = get_db()
    if not db.execute("SELECT 1 FROM cases WHERE id = ?", (case_id,)).fetchone():
        return jsonify({"error": "Case not found"}), 404
    return jsonify(list_case_anomalies(db, case_id))


@api_bp.route("/watchlist", methods=["GET", "POST"])
def api_watchlist():
    db = get_db()
    if request.method == "POST":
        payload = request.get_json(silent=True) or {}
        try:
            item = add_keyword(
                db,
                keyword=str(payload.get("keyword") or ""),
                category=str(payload.get("category") or "Custom"),
                severity=str(payload.get("severity") or "high"),
                notes=str(payload.get("notes") or ""),
            )
            db.commit()
            return jsonify(item), 201
        except Exception as exc:
            return jsonify({"error": str(exc)}), 400
    return jsonify(list_watchlist(db))


@api_bp.route("/watchlist/rescan", methods=["POST"])
def api_watchlist_rescan():
    db = get_db()
    summary = rescan_all_browser_artifacts(db)
    db.commit()
    return jsonify(summary)
