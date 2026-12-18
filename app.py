"""VulnChronix web interface (read-only data, behind a sign-in).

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

from flask import Flask, Response, abort, g, redirect, render_template, request, url_for

import api
import api_keys
import asset_risk
import assets
import auth_views
import benchmark
import config
import collector
import correlate
import cve_info
import db
import epss_history
import nvd_client
import owasp
import remediation
import report
import risk
import scope
import timeline_analytics

PAGE_SIZE = 50
BANDS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def create_app(db_path=None, users_path=None, secret_path=None):
    app = Flask(__name__)
    app.config["DB_PATH"] = db_path or config.DB_PATH
    db.init_db(app.config["DB_PATH"])
    app.register_blueprint(api.bp)
    # Sign-in, roles and the CSRF check (see auth_views.py). Every page below
    # needs a signed-in user; /users is admin only.
    auth_views.init_app(app, users_path, secret_path)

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
        total = q("SELECT COUNT(*) FROM cve_analysis")
        counts = {
            "cves": total,
            "critical_cvss": q("SELECT COUNT(*) FROM cves WHERE cvss_score >= 9"),
            "kev_exploited": q("SELECT COUNT(*) FROM cve_analysis WHERE s2_date IS NOT NULL"),
            "p1": q("SELECT COUNT(*) FROM cve_analysis WHERE risk_band = 'CRITICAL'"),
        }
        stages = dict(conn.execute(
            "SELECT current_stage, COUNT(*) FROM cve_analysis GROUP BY current_stage").fetchall())
        severity = conn.execute(
            """SELECT
                 SUM(CASE WHEN cvss_score >= 9 THEN 1 ELSE 0 END)                     AS critical,
                 SUM(CASE WHEN cvss_score >= 7 AND cvss_score < 9 THEN 1 ELSE 0 END)  AS high,
                 SUM(CASE WHEN cvss_score >= 4 AND cvss_score < 7 THEN 1 ELSE 0 END)  AS medium,
                 SUM(CASE WHEN cvss_score > 0 AND cvss_score < 4 THEN 1 ELSE 0 END)   AS low,
                 SUM(CASE WHEN cvss_score IS NULL THEN 1 ELSE 0 END)                  AS none
               FROM cves WHERE cve_id IN (SELECT cve_id FROM cve_analysis)""").fetchone()
        top = conn.execute(
            """SELECT a.cve_id, a.risk_score, a.risk_band, a.current_stage,
                      c.cvss_score, a.s2_date, e.epss
               FROM cve_analysis a JOIN cves c USING (cve_id)
               LEFT JOIN epss e USING (cve_id)
               ORDER BY a.risk_score DESC, a.cve_id LIMIT 5""").fetchall()

        latest = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        scan_summary = None
        if latest:
            conf = dict(conn.execute(
                "SELECT confidence, COUNT(DISTINCT cve_id) FROM correlations WHERE scan_id=? GROUP BY confidence",
                (latest["id"],)).fetchall())
            info = conn.execute(
                "SELECT COUNT(*) FROM findings WHERE scan_id=? AND (cve_ids='' OR cve_ids IS NULL)",
                (latest["id"],)).fetchone()[0]
            top_asset = conn.execute(
                """SELECT host, COUNT(*) n FROM correlations
                   WHERE scan_id=? AND confidence='confirmed' GROUP BY host
                   ORDER BY n DESC LIMIT 1""", (latest["id"],)).fetchone()
            scan_summary = {"confirmed": conf.get("confirmed", 0), "potential": conf.get("likely", 0),
                            "unverified": conf.get("possible", 0), "info": info,
                            "top_host": top_asset["host"] if top_asset else None}

        last_sync = q("SELECT MAX(analysed_at) FROM cve_analysis")
        return render_template("dashboard.html", counts=counts, total=total, stages=stages,
                               severity=severity, top=top, latest=latest, scan_summary=scan_summary,
                               last_sync=last_sync)

    # ---------- CVE list ----------
    @app.route("/cves")
    def cve_list():
        conn = get_db()
        band = request.args.get("band", "").upper()
        search = request.args.get("q", "").strip()
        kev_only = request.args.get("kev") == "1"
        exploit_only = request.args.get("exploit") == "1"
        owasp_code = request.args.get("owasp", "").upper()
        owasp_cat = None
        if owasp_code:
            owasp_cat = conn.execute(
                "SELECT code, name, edition FROM owasp_category WHERE edition = ? AND code = ?",
                (config.OWASP_DEFAULT_EDITION, owasp_code)).fetchone()
            if not owasp_cat:
                owasp_code = ""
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
        if owasp_code:
            where.append("""EXISTS (SELECT 1 FROM cve_cwe cc JOIN cwe_owasp co ON co.cwe_id = cc.cwe_id
                            WHERE cc.cve_id = c.cve_id AND co.edition = ? AND co.code = ?)""")
            params += [config.OWASP_DEFAULT_EDITION, owasp_code]
        where_sql = ("WHERE " + " AND ".join(where)) if where else ""

        total = conn.execute(
            f"SELECT COUNT(*) FROM cve_analysis a JOIN cves c USING (cve_id) {where_sql}", params).fetchone()[0]
        pages = max(math.ceil(total / PAGE_SIZE), 1)
        page = min(page, pages)
        rows = conn.execute(
            f"""SELECT a.cve_id, a.risk_score, a.risk_band, a.current_stage, c.cvss_score,
                       a.s2_date, ep.epss, c.published, substr(c.description, 1, 120) AS summary
                FROM cve_analysis a JOIN cves c USING (cve_id)
                LEFT JOIN epss ep USING (cve_id) {where_sql}
                ORDER BY a.risk_score DESC, a.cve_id LIMIT ? OFFSET ?""",
            params + [PAGE_SIZE, (page - 1) * PAGE_SIZE]).fetchall()
        # Reference panels (whole corpus, not the filtered view). One pass over
        # cve_analysis joined to epss instead of a separate full count per panel.
        agg = conn.execute(
            """SELECT COUNT(*) AS all_n,
                      SUM(a.s2_date IS NOT NULL) AS kev,
                      SUM(a.risk_band = 'CRITICAL') AS p1,
                      SUM(ep.epss >= 0.5) AS epss_hi,
                      SUM(ep.epss < 0.01) AS b1,
                      SUM(ep.epss >= 0.01 AND ep.epss < 0.1) AS b2,
                      SUM(ep.epss >= 0.1 AND ep.epss < 0.5) AS b3,
                      SUM(ep.epss >= 0.5 AND ep.epss < 0.9) AS b4,
                      SUM(ep.epss >= 0.9) AS b5
               FROM cve_analysis a LEFT JOIN epss ep USING (cve_id)""").fetchone()
        facets = {
            "all": agg["all_n"],
            "kev": agg["kev"] or 0,
            "p1": agg["p1"] or 0,
            "exploit": conn.execute(
                """SELECT COUNT(*) FROM cve_analysis a
                   WHERE EXISTS (SELECT 1 FROM exploits e WHERE e.cve_id = a.cve_id)""").fetchone()[0],
            "epss": agg["epss_hi"] or 0,
        }
        epss_dist = [{"label": label, "n": agg[key] or 0} for label, key in (
            ("Below 0.01", "b1"), ("0.01 to 0.1", "b2"), ("0.1 to 0.5", "b3"),
            ("0.5 to 0.9", "b4"), ("0.9 and above", "b5"))]
        rules = [
            ("Severity", "CVSS / 10 * 40, default 20 if missing", "0 to 40"),
            ("EPSS", "probability * 20", "0 to 20"),
            ("Exploit", "public exploit 15, reliable +5", "0 to 20"),
            ("KEV", "listed 15, ransomware +5", "0 to 20"),
        ]
        return render_template("cves.html", rows=rows, total=total, page=page, pages=pages,
                               band=band, q=search, kev_only=kev_only, exploit_only=exploit_only,
                               owasp_cat=owasp_cat, band_names=BANDS, facets=facets, epss_dist=epss_dist, rules=rules)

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
        extra = cve_info.everything(conn, cve_id, advisory_limit=25)
        return render_template("cve.html", cve=cve, facts=facts, tl=tl, score=score,
                               kev=kev, exploits=exploits, seen_in=seen_in, extra=extra)

    # ---------- scans: Reconnaissance / VAPT / Assessment report ----------
    def _scan_or_latest(scan_id):
        conn = get_db()
        if scan_id is None:
            scan = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        else:
            scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return conn, scan

    SEV_ORDER = ["critical", "high", "medium", "low", "info"]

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
        if not conn.execute("SELECT 1 FROM scans WHERE id = ?", (scan_id,)).fetchone():
            abort(404)
        return redirect(url_for("report_view", scan_id=scan_id))

    @app.route("/recon")
    @app.route("/scan/<int:scan_id>/recon", endpoint="recon_view")
    def recon_view(scan_id=None):
        conn, scan = _scan_or_latest(scan_id)
        if scan_id is not None and not scan:
            abort(404)
        if not scan:
            return render_template("recon.html", scan=None)
        services = conn.execute(
            "SELECT * FROM services WHERE scan_id = ? ORDER BY host, port", (scan["id"],)).fetchall()
        web = conn.execute(
            "SELECT * FROM web_fingerprints WHERE scan_id = ? ORDER BY url, plugin", (scan["id"],)).fetchall()
        hosts = sorted({s["host"] for s in services})
        tech = {}
        for w in web:
            tech.setdefault(w["url"], []).append(w)
        tiles = {"hosts": len(hosts), "web": len({w["url"] for w in web}),
                 "ports": len(services), "tech": len(web)}
        prev_scan, closed = _closed_since_previous(conn, scan, services)
        return render_template("recon.html", scan=scan, services=services, tech=tech, tiles=tiles,
                               prev_scan=prev_scan, closed=closed)

    def _closed_since_previous(conn, scan, services):
        """Ports open in the previous finished scan of the same target that this
        scan did not see. Worked out on each page load; nothing is stored."""
        prev = conn.execute(
            """SELECT * FROM scans WHERE target = ? AND id < ? AND status = 'done'
               ORDER BY id DESC LIMIT 1""", (scan["target"], scan["id"])).fetchone()
        if not prev:
            return None, []
        seen = {(s["host"], s["port"], s["protocol"]) for s in services}
        earlier = conn.execute(
            "SELECT * FROM services WHERE scan_id = ? ORDER BY host, port", (prev["id"],)).fetchall()
        return prev, [s for s in earlier if (s["host"], s["port"], s["protocol"]) not in seen]

    @app.route("/vapt")
    @app.route("/scan/<int:scan_id>/vapt", endpoint="vapt_view")
    def vapt_view(scan_id=None):
        conn, scan = _scan_or_latest(scan_id)
        if scan_id is not None and not scan:
            abort(404)
        if not scan:
            return render_template("vapt.html", scan=None)
        findings = sorted(
            conn.execute("SELECT * FROM findings WHERE scan_id = ?", (scan["id"],)).fetchall(),
            key=lambda f: (SEV_ORDER.index(f["severity"]) if f["severity"] in SEV_ORDER else 9,
                           f["port"] or 0))
        by_sev = {s: 0 for s in SEV_ORDER}
        by_tool = {}
        for f in findings:
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
            by_tool[f["tool"]] = by_tool.get(f["tool"], 0) + 1
        return render_template("vapt.html", scan=scan, findings=findings,
                               by_sev=by_sev, by_tool=by_tool, total=len(findings))

    @app.route("/report")
    @app.route("/scan/<int:scan_id>/report", endpoint="report_view")
    def report_view(scan_id=None):
        conn, scan = _scan_or_latest(scan_id)
        if scan_id is not None and not scan:
            abort(404)
        if not scan:
            return render_template("report.html", scan=None)
        matches = correlate.ranked(scan["id"], app.config["DB_PATH"])
        tiers = {"confirmed": [], "likely": [], "possible": []}
        factor = {"confirmed": 1.0, "likely": 0.7, "possible": 0.4}
        for m in matches:
            m = dict(m)
            m["asset_score"] = round((m["risk_score"] or 0) * factor[m["confidence"]], 1)
            tiers[m["confidence"]].append(m)
        info = conn.execute(
            """SELECT * FROM findings WHERE scan_id = ? AND (cve_ids = '' OR cve_ids IS NULL)
               ORDER BY host, port""", (scan["id"],)).fetchall()
        tools = conn.execute(
            "SELECT DISTINCT tool FROM findings WHERE scan_id = ?", (scan["id"],)).fetchall()
        return render_template("report.html", scan=scan, tiers=tiers, info=info,
                               tools=[t["tool"] for t in tools], factor=factor)

    @app.route("/report.pdf")
    @app.route("/scan/<int:scan_id>/report.pdf", endpoint="report_pdf")
    def report_pdf(scan_id=None):
        try:
            pdf, summary = report.report_bytes(scan_id, app.config["DB_PATH"])
        except ValueError:
            abort(404)
        if pdf is None:
            abort(404)
        return Response(pdf, mimetype="application/pdf", headers={
            "Content-Disposition":
                f"inline; filename=vulnchronix_scan_{summary['scan_id']}_report.pdf"})

    # ---- Feature 1: exploitation time-gap analytics ----
    @app.route("/analytics/timeline")
    def timeline_analytics_view():
        data = timeline_analytics.summary(app.config["DB_PATH"])
        return render_template("timeline_analytics.html", data=data)

    # ---- Feature 2: historical EPSS trends ----
    @app.route("/analytics/epss")
    def epss_trends_view():
        db_path = app.config["DB_PATH"]
        conn = get_db()
        points = conn.execute("SELECT COUNT(*) FROM epss_history").fetchone()[0]
        dates = conn.execute(
            "SELECT DISTINCT score_date FROM epss_history ORDER BY score_date DESC LIMIT 2").fetchall()
        try:
            window = int(request.args.get("window", config.EPSS_RISING_DEFAULT))
        except (TypeError, ValueError):
            window = config.EPSS_RISING_DEFAULT
        if window not in config.EPSS_RISING_WINDOWS:
            window = config.EPSS_RISING_DEFAULT
        rising = epss_history.rising(db_path, window=window) if points else []
        cve = (request.args.get("cve") or "").strip().upper()
        trend = epss_history.trend(cve, db_path) if cve else None
        return render_template("epss_trends.html", points=points, days=len(dates),
                               window=window, windows=config.EPSS_RISING_WINDOWS,
                               rising=rising, cve=cve, trend=trend)

    # ---- Feature 4: asset inventory and contextual risk (read-only) ----
    @app.route("/assets")
    def assets_view():
        inv = assets.list_assets(app.config["DB_PATH"])
        return render_template("assets.html", assets=inv)

    @app.route("/assets/<ip>")
    def asset_detail(ip):
        db_path = app.config["DB_PATH"]
        asset = assets.get(ip, db_path)
        if not asset:
            abort(404)
        services = assets.services_for(ip, db_path)
        conn = get_db()
        scan = conn.execute(
            "SELECT scan_id FROM services WHERE host = ? ORDER BY scan_id DESC LIMIT 1",
            (ip,)).fetchone()
        risks = []
        if scan:
            risks = [r for r in asset_risk.for_scan(scan["scan_id"], db_path) if r["host"] == ip]
        return render_template("asset_detail.html", asset=asset, services=services,
                               risks=risks, weights=config.CONTEXTUAL_RISK_WEIGHTS)

    # ---- Feature 3: remediation (read-only display; writes via the CLI) ----
    @app.route("/remediation")
    def remediation_view():
        db_path = app.config["DB_PATH"]
        status = request.args.get("status") or None
        if status not in (None, *config.REMEDIATION_STATUSES):
            status = None
        items = remediation.list_items(status, db_path)
        return render_template("remediation.html", items=items,
                               summary=remediation.summary(db_path), active=status,
                               statuses=config.REMEDIATION_STATUSES)

    # ---- Academic benchmark: CVSS vs VulnChronix vs asset-aware ----
    @app.route("/benchmark")
    @app.route("/scan/<int:scan_id>/benchmark", endpoint="benchmark_scan")
    def benchmark_view(scan_id=None):
        conn, scan = _scan_or_latest(scan_id)
        if scan_id is not None and not scan:
            abort(404)
        if not scan:
            return render_template("benchmark.html", result=None)
        result = benchmark.compare(scan["id"], app.config["DB_PATH"], top_n=10)
        return render_template("benchmark.html", result=result, scan=scan)

    # ---------- intelligence sources, OWASP and API ----------
    @app.route("/owasp")
    def owasp_view():
        edition = request.args.get("edition", config.OWASP_DEFAULT_EDITION)
        if edition not in config.OWASP_VIEWS:
            edition = config.OWASP_DEFAULT_EDITION
        cats = owasp.categories(edition, app.config["DB_PATH"])
        cov = owasp.coverage(app.config["DB_PATH"], edition)
        top = {}
        conn = get_db()
        for c in cats:
            top[c["code"]] = conn.execute(
                """SELECT cc.cwe_id, w.name, COUNT(DISTINCT cc.cve_id) AS n
                   FROM cwe_owasp co JOIN cve_cwe cc ON cc.cwe_id = co.cwe_id
                   JOIN cve_analysis a ON a.cve_id = cc.cve_id
                   LEFT JOIN cwe w ON w.cwe_id = cc.cwe_id
                   WHERE co.edition = ? AND co.code = ?
                   GROUP BY cc.cwe_id ORDER BY n DESC LIMIT 3""", (edition, c["code"])).fetchall()
        return render_template("owasp.html", cats=cats, cov=cov, top=top, edition=edition,
                               editions=list(config.OWASP_VIEWS),
                               default_edition=config.OWASP_DEFAULT_EDITION,
                               max_total=max([c["total"] for c in cats] or [0]))

    @app.route("/sources")
    def sources_view():
        conn = get_db()
        counts = {
            "cwe_links": conn.execute("SELECT COUNT(*) FROM cve_cwe").fetchone()[0],
            "cwe": conn.execute("SELECT COUNT(*) FROM cwe").fetchone()[0],
            "capec": conn.execute("SELECT COUNT(*) FROM capec").fetchone()[0],
            "advisories": conn.execute("SELECT COUNT(*) FROM advisories").fetchone()[0],
            "fixed": conn.execute(
                "SELECT COUNT(DISTINCT cve_id) FROM advisories WHERE fixed_version IS NOT NULL").fetchone()[0],
            "opencve": conn.execute("SELECT COUNT(*) FROM opencve").fetchone()[0],
        }
        return render_template("sources.html", sources=collector.status(app.config["DB_PATH"]),
                               creds=collector.credentials(), counts=counts)

    @app.route("/api-access")
    def api_view():
        keys = api_keys.list_keys(app.config["DB_PATH"])
        return render_template("api_access.html", keys=keys,
                               env_keys=len(api_keys.env_keys()),
                               rate=config.API_RATE_LIMIT_PER_MIN,
                               base=request.host_url.rstrip("/"))

    @app.errorhandler(404)
    def not_found(_e):
        if request.path.startswith("/api/"):
            return api.error(404, "not_found", "No such API endpoint or record.")
        return render_template("404.html"), 404

    @app.template_filter("fromjson")
    def fromjson(text):
        return json.loads(text) if text else []

    # Map a risk band to the mockup's priority label (display only; model is unchanged).
    PRIORITY = {"CRITICAL": ("P1", "critical"), "HIGH": ("P2", "high"),
                "MEDIUM": ("P3", "medium"), "LOW": ("P4", "low")}

    def severity_of(cvss):
        if cvss is None:
            return "none"
        return ("critical" if cvss >= 9 else "high" if cvss >= 7
                else "medium" if cvss >= 4 else "low")

    # Our S0-S3 meanings (kept from the tested model, not the mockup's relabelling).
    STAGES = [
        {"n": 0, "name": "Disclosed", "evidence": "NVD record"},
        {"n": 1, "name": "Public exploit", "evidence": "Exploit-DB / Metasploit"},
        {"n": 2, "name": "Exploited in the wild", "evidence": "CISA KEV"},
        {"n": 3, "name": "Ransomware use", "evidence": "CISA KEV flag"},
    ]

    @app.context_processor
    def inject_globals():
        return {"lab_networks": config.LAB_NETWORKS, "priority": PRIORITY,
                "severity_of": severity_of, "stage_defs": STAGES}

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
