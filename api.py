"""VulnChronix REST API (read-only), version 1.

Every endpoint except /api/v1/health needs an API key, sent in a header:

    X-API-Key: vcx_...            or    Authorization: Bearer vcx_...

Keys in the URL (?api_key=) are deliberately not accepted: URLs end up in logs and
browser history. Keys are created with `python api_keys.py create --name <who>`.

The API only reads. It has no endpoint that writes data or starts a scan; every
route answers GET only, so anything else gets 405.

Endpoints:
    GET /api/v1/health                      no key needed
    GET /api/v1/cves                        ?band= &kev=1 &exploit=1 &owasp=A03 &edition= &q= &page= &per_page=
    GET /api/v1/cves/<cve_id>               full record: risk breakdown, timeline, EPSS, KEV,
                                            exploits, CWE, OWASP, CAPEC, package fixes, OpenCVE
    GET /api/v1/owasp                       ?edition=2021|2025  category counts
    GET /api/v1/scans                       lab scans
    GET /api/v1/scans/<id>                  one scan's CVE matches, ranked
    GET /api/v1/sources                     collector status per source
"""

import json
import math
import threading
import time
from collections import defaultdict, deque
from functools import wraps

from flask import Blueprint, current_app, g, jsonify, request

import api_keys
import collector
import config
import correlate
import cve_info
import db
import nvd_client
import risk

bp = Blueprint("api", __name__, url_prefix="/api/v1")

BANDS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_hits = defaultdict(deque)
_hits_lock = threading.Lock()


def error(status, code, message, **headers):
    resp = jsonify({"error": {"code": code, "message": message}})
    resp.status_code = status
    for k, v in headers.items():
        resp.headers[k.replace("_", "-")] = v
    return resp


def _presented_key():
    key = request.headers.get("X-API-Key")
    if key:
        return key.strip()
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return None


def _rate_limited(identity):
    """Sliding one-minute window per key, counted in this server process."""
    limit = config.API_RATE_LIMIT_PER_MIN
    now = time.monotonic()
    with _hits_lock:
        q = _hits[identity]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= limit:
            return int(60 - (now - q[0])) + 1
        q.append(now)
    return 0


def require_key(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "api_key" in request.args:
            return error(400, "key_in_url", "Send the key in the X-API-Key header, not the URL.")
        client = api_keys.verify(_presented_key(), current_app.config["DB_PATH"])
        if not client:
            return error(401, "invalid_key", "A valid API key is required.",
                         WWW_Authenticate='Bearer realm="VulnChronix"')
        identity = f"{client['source']}:{client['id'] or client['name']}"
        retry = _rate_limited(identity)
        if retry:
            return error(429, "rate_limited",
                         f"More than {config.API_RATE_LIMIT_PER_MIN} requests in a minute.",
                         Retry_After=str(retry))
        g.api_client = client
        return view(*args, **kwargs)
    return wrapped


def conn():
    if "api_conn" not in g:
        g.api_conn = db.get_connection(current_app.config["DB_PATH"])
    return g.api_conn


@bp.teardown_app_request
def _close(_exc):
    c = g.pop("api_conn", None)
    if c is not None:
        c.close()


@bp.after_request
def _no_store(resp):
    resp.headers["Cache-Control"] = "no-store"
    return resp


def _int_arg(name, default, lo, hi):
    try:
        value = int(request.args.get(name, default))
    except (TypeError, ValueError):
        value = default
    return max(lo, min(hi, value))


def _edition():
    edition = request.args.get("edition", config.OWASP_DEFAULT_EDITION)
    return edition if edition in config.OWASP_VIEWS else config.OWASP_DEFAULT_EDITION


# ---------------- endpoints ----------------

@bp.get("/health")
def health():
    return jsonify({"status": "ok", "api_version": "1", "read_only": True})


@bp.get("/cves")
@require_key
def cves():
    where, params = [], []
    band = request.args.get("band", "").upper()
    if band in BANDS:
        where.append("a.risk_band = ?")
        params.append(band)
    if request.args.get("kev") == "1":
        where.append("a.s2_date IS NOT NULL")
    if request.args.get("exploit") == "1":
        where.append("EXISTS (SELECT 1 FROM exploits e WHERE e.cve_id = a.cve_id)")
    code = request.args.get("owasp", "").upper()
    if code:
        where.append("""EXISTS (SELECT 1 FROM cve_cwe cc JOIN cwe_owasp co ON co.cwe_id = cc.cwe_id
                        WHERE cc.cve_id = a.cve_id AND co.edition = ? AND co.code = ?)""")
        params += [_edition(), code]
    q = request.args.get("q", "").strip()
    if q:
        where.append("(c.cve_id LIKE ? OR c.description LIKE ?)")
        params += [f"%{q}%", f"%{q}%"]
    where_sql = ("WHERE " + " AND ".join(where)) if where else ""
    per_page = _int_arg("per_page", 25, 1, config.API_MAX_PAGE_SIZE)
    total = conn().execute(
        f"SELECT COUNT(*) FROM cve_analysis a JOIN cves c USING (cve_id) {where_sql}", params).fetchone()[0]
    pages = max(math.ceil(total / per_page), 1)
    page = _int_arg("page", 1, 1, pages)
    rows = conn().execute(
        f"""SELECT a.cve_id, c.published, c.cvss_score, c.cvss_severity, a.risk_score, a.risk_band,
                   a.current_stage, a.s2_date AS kev_date_added, ep.epss
            FROM cve_analysis a JOIN cves c USING (cve_id) LEFT JOIN epss ep USING (cve_id)
            {where_sql} ORDER BY a.risk_score DESC, a.cve_id LIMIT ? OFFSET ?""",
        params + [per_page, (page - 1) * per_page]).fetchall()
    return jsonify({"total": total, "page": page, "pages": pages, "per_page": per_page,
                    "results": [dict(r) for r in rows]})


@bp.get("/cves/<cve_id>")
@require_key
def cve(cve_id):
    cve_id = cve_id.upper()
    if not nvd_client.is_valid_cve_id(cve_id):
        return error(400, "bad_cve_id", "Expected an id like CVE-2021-44228.")
    c = conn()
    row = c.execute("SELECT * FROM cves WHERE cve_id = ?", (cve_id,)).fetchone()
    if not row:
        return error(404, "not_found", f"{cve_id} is not in the VulnChronix database.")
    facts, tl, score = risk.analyse(c, cve_id)
    kev = c.execute("SELECT * FROM kev WHERE cve_id = ?", (cve_id,)).fetchone()
    exploits = c.execute("SELECT source, ref, published, url, verified FROM exploits WHERE cve_id = ? "
                         "ORDER BY published", (cve_id,)).fetchall()
    extra = cve_info.everything(c, cve_id, _edition())
    return jsonify({
        "cve_id": cve_id, "description": row["description"], "published": row["published"],
        "last_modified": row["last_modified"],
        "cvss": {"score": row["cvss_score"], "severity": row["cvss_severity"], "vector": row["cvss_vector"]},
        "risk": {"score": score["score"], "band": score["band"], "components": score["components"]},
        "timeline": tl,
        "epss": {"probability": facts.get("epss"), "percentile": facts.get("epss_percentile")},
        "kev": dict(kev) if kev else None,
        "exploits": [dict(e) for e in exploits],
        **extra,
        "links": {"nvd": f"https://nvd.nist.gov/vuln/detail/{cve_id}"},
    })


@bp.get("/owasp")
@require_key
def owasp_categories():
    import owasp
    edition = _edition()
    return jsonify({"edition": edition,
                    "coverage": owasp.coverage(current_app.config["DB_PATH"], edition),
                    "categories": owasp.categories(edition, current_app.config["DB_PATH"])})


@bp.get("/scans")
@require_key
def scans():
    rows = conn().execute(
        """SELECT s.id, s.target, s.started_at, s.finished_at, s.status,
                  (SELECT COUNT(*) FROM services v WHERE v.scan_id = s.id) AS services,
                  (SELECT COUNT(DISTINCT cve_id) FROM correlations k WHERE k.scan_id = s.id) AS cves
           FROM scans s ORDER BY s.id DESC""").fetchall()
    return jsonify({"results": [dict(r) for r in rows]})


@bp.get("/scans/<int:scan_id>")
@require_key
def scan(scan_id):
    s = conn().execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not s:
        return error(404, "not_found", f"No scan {scan_id}.")
    matches = correlate.ranked(scan_id, current_app.config["DB_PATH"])
    return jsonify({"scan": dict(s), "matches": matches})


@bp.get("/sources")
@require_key
def sources():
    return jsonify({"credentials_configured": collector.credentials(),
                    "sources": collector.status(current_app.config["DB_PATH"])})


@bp.app_errorhandler(405)
def _method_not_allowed(e):
    if request.path.startswith("/api/"):
        return error(405, "method_not_allowed", "The API is read-only: GET requests only.")
    return e

