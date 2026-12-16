"""Automated PDF assessment reports.

Turns a finished scan into a printable PDF that mirrors the dashboard's
Assessment report: scope and authorisation, a summary, and the Confirmed /
Potential / Unverified correlation tiers plus informational observations.

CLI:
    python report.py              # latest scan -> data/reports/scan_<id>_report.pdf
    python report.py 3            # a specific scan
    python report.py 3 -o out.pdf # choose the output file
    python report.py 3 --all      # list every Potential match, not just the top ones

The scoring, tiers and asset-score factor are the same as the dashboard, so the
PDF and the web view always agree. This module only reads the database and never
launches a scan.
"""

import argparse
import io
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle)

import config
import correlate
import db

# Same confidence -> display label and asset-score factor as the dashboard.
TIER_ORDER = ["confirmed", "likely", "possible"]
TIER_LABEL = {"confirmed": "Confirmed", "likely": "Potential", "possible": "Unverified"}
TIER_BLURB = {
    "confirmed": "Actively confirmed on the same host and port.",
    "likely": "Product and exact version mapped to an affected range.",
    "possible": "A weaker signal; the version could not be verified.",
}
FACTOR = {"confirmed": 1.0, "likely": 0.7, "possible": 0.4}

INK = colors.HexColor("#1A1E28")
ACCENT = colors.HexColor("#2F6FEB")
GREY = colors.HexColor("#6B7280")
HEAD_BG = colors.HexColor("#EEF1F6")
LINE = colors.HexColor("#D7DBE2")
ZEBRA = colors.HexColor("#F7F8FB")

DEFAULT_POTENTIAL_LIMIT = 40


def gather(scan_id=None, db_path=None):
    """Collect everything the report needs. Returns a dict, or None if there is
    no such scan. Raises ValueError for an explicit but unknown scan id."""
    conn = db.get_connection(db_path)
    try:
        if scan_id is None:
            scan = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
            if scan is None:
                return None
        else:
            scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if scan is None:
                raise ValueError(f"No scan with id {scan_id}")

        matches = correlate.ranked(scan["id"], db_path)
        tiers = {t: [] for t in TIER_ORDER}
        for m in matches:
            m = dict(m)
            m["asset_score"] = round((m["risk_score"] or 0) * FACTOR[m["confidence"]], 1)
            tiers[m["confidence"]].append(m)
        for t in tiers:
            tiers[t].sort(key=lambda r: -(r["asset_score"]))

        info = conn.execute(
            """SELECT host, port, tool, severity, name FROM findings
               WHERE scan_id = ? AND (cve_ids = '' OR cve_ids IS NULL)
               ORDER BY host, port""", (scan["id"],)).fetchall()
        tools = [r["tool"] for r in conn.execute(
            "SELECT DISTINCT tool FROM findings WHERE scan_id = ?", (scan["id"],))]
    finally:
        conn.close()

    return {
        "scan": dict(scan),
        "tiers": tiers,
        "info": [dict(r) for r in info],
        "tools": tools,
        "counts": {t: len(tiers[t]) for t in TIER_ORDER} | {"info": len(info)},
    }


def _observed(m):
    return " ".join(x for x in (m.get("product"), m.get("version")) if x) or m.get("service") or "-"


def _build_story(data, show_all=False):
    scan = data["scan"]
    styles = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=styles["Normal"], fontName="Helvetica",
                          fontSize=9.5, leading=13, textColor=INK, alignment=TA_LEFT)
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=10, textColor=GREY)
    cellp = ParagraphStyle("cell", parent=body, fontSize=8, leading=10)
    mono = ParagraphStyle("mono", parent=cellp, fontName="Courier", fontSize=8)
    h1 = ParagraphStyle("h1", parent=body, fontSize=20, leading=24, textColor=INK, spaceAfter=2)
    h2 = ParagraphStyle("h2", parent=body, fontSize=13, leading=16, textColor=ACCENT,
                        spaceBefore=12, spaceAfter=4)

    story = []
    story.append(Paragraph("VulnChronix", h1))
    story.append(Paragraph("Assessment report", ParagraphStyle(
        "sub", parent=body, fontSize=13, textColor=ACCENT, spaceAfter=6)))
    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    story.append(Paragraph(
        f"Job #{scan['id']} &middot; {scan.get('target','-')} &middot; generated {when}", small))
    story.append(Spacer(1, 4))
    story.append(HRFlowable(width="100%", thickness=0.8, color=LINE, spaceAfter=8))

    # Scope and authorisation
    story.append(Paragraph("Scope and authorisation", h2))
    scope_rows = [
        ["Target", scan.get("target", "-")],
        ["Type", "Host-only lab network"],
        ["Scope lock", ", ".join(config.LAB_NETWORKS) or "(none)"],
        ["Tools run", ", ".join(data["tools"]) or "-"],
        ["Scan status", scan.get("status", "-")],
    ]
    story.append(_kv_table(scope_rows, cellp))

    # Summary
    story.append(Paragraph("Summary", h2))
    c = data["counts"]
    summ = [["Confirmed", "Potential", "Unverified", "Info"],
            [str(c["confirmed"]), str(c["likely"]), str(c["possible"]), str(c["info"])]]
    st = Table(summ, colWidths=[42 * mm] * 4)
    st.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), HEAD_BG),
        ("TEXTCOLOR", (0, 0), (-1, 0), INK),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 9),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, 1), 16),
        ("TEXTCOLOR", (0, 1), (-1, 1), ACCENT),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("GRID", (0, 0), (-1, -1), 0.5, LINE),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(st)
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        "Asset score is the CVE risk score times match confidence "
        "(Confirmed &times;1.0, Potential &times;0.7, Unverified &times;0.4). A banner match "
        "alone is never proof, so the highest label it can reach is Potential.", small))

    # Tier tables
    for tier in TIER_ORDER:
        rows = data["tiers"][tier]
        if not rows:
            continue
        shown = rows if (show_all or tier != "likely") else rows[:DEFAULT_POTENTIAL_LIMIT]
        story.append(Paragraph(
            f"{TIER_LABEL[tier]} &mdash; {len(rows)} match{'es' if len(rows) != 1 else ''}", h2))
        story.append(Paragraph(TIER_BLURB[tier], small))
        story.append(_tier_table(shown, cellp, mono))
        if len(shown) < len(rows):
            story.append(Paragraph(
                f"&hellip; and {len(rows) - len(shown)} more (run with --all to list every match).", small))

    # Info observations
    if data["info"]:
        story.append(Paragraph(
            f"Informational observations &mdash; {len(data['info'])}", h2))
        story.append(Paragraph("Findings with no CVE link (configuration or disclosure notes).", small))
        story.append(_info_table(data["info"], cellp))

    story.append(Spacer(1, 10))
    story.append(HRFlowable(width="100%", thickness=0.5, color=LINE, spaceAfter=4))
    story.append(Paragraph(
        "Generated by VulnChronix. Scope-locked to the authorised lab; scans run from the CLI only.", small))
    return story


def _kv_table(rows, cellp):
    data = [[Paragraph(f"<b>{k}</b>", cellp), Paragraph(str(v), cellp)] for k, v in rows]
    t = Table(data, colWidths=[40 * mm, 128 * mm])
    t.setStyle(TableStyle([
        ("GRID", (0, 0), (-1, -1), 0.5, LINE),
        ("BACKGROUND", (0, 0), (0, -1), HEAD_BG),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
    ]))
    return t


def _tier_table(rows, cellp, mono):
    head = ["Host:port", "Observed", "CVE", "Risk", "Asset", "Band", "Stage"]
    data = [[Paragraph(f"<b>{h}</b>", cellp) for h in head]]
    for m in rows:
        stage = f"S{m['current_stage']}" if m.get("current_stage") is not None else "-"
        data.append([
            Paragraph(f"{m['host']}:{m['port']}", mono),
            Paragraph(_observed(m), cellp),
            Paragraph(m["cve_id"], mono),
            Paragraph("-" if m.get("risk_score") is None else str(m["risk_score"]), cellp),
            Paragraph(str(m["asset_score"]), cellp),
            Paragraph(m.get("risk_band") or "-", cellp),
            Paragraph(stage, cellp),
        ])
    t = Table(data, colWidths=[28 * mm, 40 * mm, 34 * mm, 15 * mm, 15 * mm, 20 * mm, 16 * mm],
              repeatRows=1)
    t.setStyle(_grid_style(len(data)))
    return t


def _info_table(rows, cellp):
    head = ["Host:port", "Tool", "Severity", "Observation"]
    data = [[Paragraph(f"<b>{h}</b>", cellp) for h in head]]
    for f in rows:
        where = f"{f['host']}:{f['port']}" if f.get("port") else (f.get("host") or "-")
        data.append([
            Paragraph(where, cellp),
            Paragraph(f.get("tool") or "-", cellp),
            Paragraph(f.get("severity") or "-", cellp),
            Paragraph(f.get("name") or "-", cellp),
        ])
    t = Table(data, colWidths=[30 * mm, 24 * mm, 22 * mm, 92 * mm], repeatRows=1)
    t.setStyle(_grid_style(len(data)))
    return t


def _grid_style(nrows):
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), HEAD_BG),
        ("GRID", (0, 0), (-1, -1), 0.4, LINE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]
    for r in range(2, nrows, 2):
        style.append(("BACKGROUND", (0, r), (-1, r), ZEBRA))
    return TableStyle(style)


def render_pdf(data, out, show_all=False):
    """Render the gathered data to `out` (a path, string, or file-like object)."""
    doc = SimpleDocTemplate(
        out, pagesize=A4, title="VulnChronix Assessment Report",
        author="VulnChronix", leftMargin=16 * mm, rightMargin=16 * mm,
        topMargin=16 * mm, bottomMargin=16 * mm)
    doc.build(_build_story(data, show_all=show_all))


def report_bytes(scan_id=None, db_path=None, show_all=False):
    """Build the PDF in memory. Returns (pdf_bytes, summary) or (None, None)
    when there are no scans."""
    data = gather(scan_id, db_path)
    if data is None:
        return None, None
    buf = io.BytesIO()
    render_pdf(data, buf, show_all=show_all)
    return buf.getvalue(), _summary(data)


def build_report(scan_id=None, out_path=None, db_path=None, show_all=False):
    """Build the PDF and write it to a file. Returns a summary dict (with the
    output path), or None when there are no scans."""
    data = gather(scan_id, db_path)
    if data is None:
        return None
    sid = data["scan"]["id"]
    if out_path is None:
        out_dir = config.DATA_DIR / "reports"
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / f"scan_{sid}_report.pdf"
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    render_pdf(data, str(out_path), show_all=show_all)
    summary = _summary(data)
    summary["path"] = str(out_path)
    return summary


def _summary(data):
    c = data["counts"]
    return {"scan_id": data["scan"]["id"], "target": data["scan"].get("target"),
            "confirmed": c["confirmed"], "likely": c["likely"],
            "possible": c["possible"], "info": c["info"],
            "total": c["confirmed"] + c["likely"] + c["possible"]}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Generate a PDF assessment report for a scan.")
    ap.add_argument("scan_id", nargs="?", type=int, default=None,
                    help="scan id (default: the latest scan)")
    ap.add_argument("-o", "--output", default=None, help="output PDF path")
    ap.add_argument("--all", action="store_true", help="list every Potential match")
    args = ap.parse_args(argv)
    try:
        summary = build_report(args.scan_id, args.output, show_all=args.all)
    except ValueError as e:
        raise SystemExit(str(e))
    if summary is None:
        raise SystemExit("No scans found. Run a scan first.")
    print(f"Wrote {summary['path']}")
    print(f"Scan {summary['scan_id']} ({summary['target']}): "
          f"{summary['confirmed']} confirmed, {summary['likely']} potential, "
          f"{summary['possible']} unverified, {summary['info']} info")


if __name__ == "__main__":
    main()
