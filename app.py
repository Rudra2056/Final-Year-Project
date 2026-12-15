"""VulnChronix web interface (read-only).

Run:
    python app.py                          Kali only: http://127.0.0.1:5000
    python app.py --host 192.168.59.200    also reachable from Windows over the
                                           host-only lab network (Kali's lab IP)

Scans are NOT started from the web page; use recon.py / vapt.py / correlate.py,
which go through the lab scope guard.
"""

import argparse
import ipaddress
import json
import math

from flask import Flask, abort, g, render_template, request

import config
import correlate
import db
import nvd_client
import risk
import scope

PAGE_SIZE = 50
BANDS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def create_app(db_path=None):
    app = Flask(__name__)
    app.config["DB_PATH"] = db_path or config.DB_PATH
    db.init_db(app.config["DB_PATH"])

    def get_db():
        if "conn" not in g:
            g.conn = db.get_connection(app.config["DB_PATH"])
        return g.conn

    @app.teardown_appcontext
    def close_db(_exc):
        conn = g.pop("conn", None)
        if conn is not None:
            conn.close()

    # ---------- dashboard ----------
    @app.route("/")
    def dashboard():
        conn = get_db()
        q = lambda sql: conn.execute(sql).fetchone()[0]
        counts = {
            "cves": q("SELECT COUNT(*) FROM cves"),
            "kev": q("SELECT COUNT(*) FROM kev"),
            "epss": q("SELECT COUNT(*) FROM epss"),
            "exploit_cves": q("SELECT COUNT(DISTINCT cve_id) FROM exploits"),
            "scans": q("SELECT COUNT(*) FROM scans"),
        }
        bands = dict(conn.execute("SELECT risk_band, COUNT(*) FROM cve_analysis GROUP BY risk_band").fetchall())
        stages = dict(conn.execute("SELECT current_stage, COUNT(*) FROM cve_analysis GROUP BY current_stage").fetchall())
        top = conn.execute(
            """SELECT a.cve_id, a.risk_score, a.risk_band, a.current_stage, c.cvss_score
               FROM cve_analysis a JOIN cves c USING (cve_id)
               ORDER BY a.risk_score DESC LIMIT 10""").fetchall()
        scans = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 5").fetchall()
        return render_template("dashboard.html", counts=counts, bands=bands, band_names=BANDS,
                               stages=stages, top=top, scans=scans)

    # ---------- CVE list ----------
    @app.route("/cves")
    def cve_list():
        conn = get_db()
        band = request.args.get("band", "").upper()
        search = request.args.get("q", "").strip()
        kev_only = request.args.get("kev") == "1"
        exploit_only = request.args.get("exploit") == "1"
        page = max(request.args.get("page", 1, type=int) or 1, 1)

        where, params = [], []
        if band in BANDS:
            where.append("a.risk_band = ?")
            params.append(band)
        if search:
            where.append("(c.cve_id LIKE ? OR c.description LIKE ?)")
            params += [f"%{search}%", f"%{search}%"]
        if kev_only:
            where.append("a.s2_date IS NOT NULL")
        if exploit_only:
            where.append("a.current_stage >= 1 AND EXISTS (SELECT 1 FROM exploits e WHERE e.cve_id = c.cve_id)")
        where_sql = ("WHERE " + " AND ".join(where)) if where else ""

        total = conn.execute(
            f"SELECT COUNT(*) FROM cve_analysis a JOIN cves c USING (cve_id) {where_sql}", params).fetchone()[0]
        pages = max(math.ceil(total / PAGE_SIZE), 1)
        page = min(page, pages)
        rows = conn.execute(
            f"""SELECT a.cve_id, a.risk_score, a.risk_band, a.current_stage, c.cvss_score,
                       c.published, substr(c.description, 1, 140) AS summary
                FROM cve_analysis a JOIN cves c USING (cve_id) {where_sql}
                ORDER BY a.risk_score DESC, a.cve_id LIMIT ? OFFSET ?""",
            params + [PAGE_SIZE, (page - 1) * PAGE_SIZE]).fetchall()
        return render_template("cves.html", rows=rows, total=total, page=page, pages=pages,
                               band=band, q=search, kev_only=kev_only, exploit_only=exploit_only,
                               band_names=BANDS)

    # ---------- CVE detail ----------
    @app.route("/cve/<cve_id>")
    def cve_detail(cve_id):
        cve_id = cve_id.upper()
        if not nvd_client.is_valid_cve_id(cve_id):
            abort(404)
        conn = get_db()
        cve = conn.execute("SELECT * FROM cves WHERE cve_id = ?", (cve_id,)).fetchone()
        if not cve:
            abort(404)
        facts, tl, score = risk.analyse(conn, cve_id)
        kev = conn.execute("SELECT * FROM kev WHERE cve_id = ?", (cve_id,)).fetchone()
        exploits = conn.execute(
            "SELECT * FROM exploits WHERE cve_id = ? ORDER BY published", (cve_id,)).fetchall()
        seen_in = conn.execute(
            """SELECT DISTINCT scan_id, host, port, confidence FROM correlations
               WHERE cve_id = ? ORDER BY scan_id DESC""", (cve_id,)).fetchall()
        return render_template("cve.html", cve=cve, facts=facts, tl=tl, score=score,
                               kev=kev, exploits=exploits, seen_in=seen_in)

    # ---------- scans ----------
    @app.route("/scans")
    def scan_list():
        conn = get_db()
        scans = conn.execute(
            """SELECT s.*,
                      (SELECT COUNT(*) FROM services v WHERE v.scan_id = s.id) AS services,
                      (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id) AS findings,
                      (SELECT COUNT(DISTINCT cve_id) FROM correlations c WHERE c.scan_id = s.id) AS cves
               FROM scans s ORDER BY s.id DESC""").fetchall()
        return render_template("scans.html", scans=scans, lab=config.LAB_NETWORKS)

    @app.route("/scan/<int:scan_id>")
    def scan_detail(scan_id):
        conn = get_db()
        scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if not scan:
            abort(404)
        services = conn.execute(
            "SELECT * FROM services WHERE scan_id = ? ORDER BY host, port", (scan_id,)).fetchall()
        web = conn.execute(
            "SELECT * FROM web_fingerprints WHERE scan_id = ? ORDER BY url, plugin", (scan_id,)).fetchall()
        findings = sorted(
            conn.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall(),
            key=lambda f: (["critical", "high", "medium", "low", "info"].index(f["severity"])
                           if f["severity"] in ("critical", "high", "medium", "low", "info") else 9,
                           f["port"] or 0))
        matches = correlate.ranked(scan_id, app.config["DB_PATH"])
        return render_template("scan.html", scan=scan, services=services, web=web,
                               findings=findings, matches=matches)

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("404.html"), 404

    @app.template_filter("fromjson")
    def fromjson(text):
        return json.loads(text) if text else []

    return app


def check_bind_host(host):
    """Allow the dashboard to listen only on loopback or on an address inside the lab.

    0.0.0.0 is refused: it would also listen on the NAT adapter, which leads to
    other networks. The lab address keeps the dashboard on the host-only network,
    where only the Windows host and the lab VMs can reach it.
    """
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError(f"--host must be an IP address, not {host!r}")
    if ip.is_loopback:
        return str(ip)
    if ip.is_unspecified:
        raise ValueError("--host 0.0.0.0 is refused: it would expose the dashboard on every "
                         "network, including NAT. Use Kali's host-only lab IP instead.")
    try:
        networks = scope.lab_networks()
    except scope.ScopeError as exc:
        raise ValueError(f"Cannot use --host {host}: {exc}")
    if not any(ip in net for net in networks):
        raise ValueError(f"--host {host} is outside the lab networks "
                         f"({', '.join(config.LAB_NETWORKS)}); refused.")
    return str(ip)


def main():
    parser = argparse.ArgumentParser(description="VulnChronix web dashboard (read-only).")
    parser.add_argument("--host", default="127.0.0.1",
                        help="address to listen on: 127.0.0.1 (default) or Kali's host-only lab IP")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()
    try:
        host = check_bind_host(args.host)
    except ValueError as exc:
        raise SystemExit(str(exc))
    if host != "127.0.0.1":
        print(f"Dashboard on the lab network: open http://{host}:{args.port} from Windows.")
    create_app().run(host=host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
