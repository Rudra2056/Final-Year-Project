"""VAPT layer for a finished recon scan: curated Nuclei templates + security-header check.

Usage:
    python vapt.py 3                 # run both checks on the hosts/services found by scan 3
    python vapt.py 3 --no-nuclei     # headers only
    python vapt.py 3 --no-headers    # Nuclei only
    python vapt.py --show 3          # print stored findings for scan 3

Every host is re-checked against config.LAB_NETWORKS before anything is sent.
"""

import argparse
import json
import subprocess
import tempfile
import warnings
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import requests

import config
import db
import recon
import scope

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class VaptError(Exception):
    """Raised when the VAPT layer cannot run."""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def host_and_port(text):
    """Split 'http://1.2.3.4:8080/x' or '1.2.3.4:21' into ('1.2.3.4', 8080 / 21)."""
    if "://" not in text:
        text = "//" + text
    parts = urlsplit(text)
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None and parts.scheme in ("http", "https"):
        port = 443 if parts.scheme == "https" else 80
    return parts.hostname, port


# ---------- Inputs from the recon scan ----------

def load_scan_targets(conn, scan_id):
    """Return (hosts, http_urls) from a recon scan, keeping only in-scope hosts."""
    scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if not scan:
        raise VaptError(f"No recon scan {scan_id}. Run recon.py first.")
    if scan["status"] != "done":
        raise VaptError(f"Scan {scan_id} is '{scan['status']}', not 'done'.")
    scope.check_target(scan["target"])   # lab config may have changed since the scan

    services = [dict(r) for r in conn.execute("SELECT * FROM services WHERE scan_id = ?", (scan_id,))]
    hosts = sorted({s["host"] for s in services})
    for host in hosts:
        scope.check_host(host)
    for s in services:
        s.setdefault("tunnel", None)
    return hosts, recon.http_urls(services)


# ---------- Nuclei ----------

def nuclei_command(list_file, output_file):
    return [
        "nuclei",
        "-l", str(list_file),
        "-id", ",".join(config.NUCLEI_TEMPLATE_IDS),
        "-jle", str(output_file),     # findings as JSON lines
        "-rl", str(config.NUCLEI_RATE_LIMIT),
        "-ni",                        # no interactsh: never call out to the internet
        "-dr",                        # no redirects: never follow a link out of the lab
        "-duc",                       # no update check during a scan
        "-or", "-ot",                 # keep output small
        "-silent", "-nc",
    ]


def run_nuclei(targets):
    """Run the curated templates against targets; return the JSONL text."""
    with tempfile.TemporaryDirectory() as tmp:
        list_file = Path(tmp) / "targets.txt"
        out_file = Path(tmp) / "results.jsonl"
        list_file.write_text("\n".join(targets) + "\n")
        try:
            result = subprocess.run(nuclei_command(list_file, out_file), capture_output=True,
                                    text=True, timeout=config.NUCLEI_TIMEOUT_SECONDS)
        except FileNotFoundError:
            raise VaptError("nuclei is not installed")
        except subprocess.TimeoutExpired:
            raise VaptError(f"nuclei took longer than {config.NUCLEI_TIMEOUT_SECONDS}s")
        if result.returncode != 0:
            raise VaptError(f"nuclei failed: {result.stderr.strip()[:300]}")
        return out_file.read_text(encoding="utf-8", errors="replace") if out_file.exists() else ""


def parse_nuclei_jsonl(text):
    """Turn Nuclei JSONL into finding dicts."""
    findings = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        info = item.get("info") or {}
        classification = info.get("classification") or {}
        matched_at = item.get("matched-at") or item.get("host") or ""
        host, port = host_and_port(matched_at)
        if not host:
            host, port = host_and_port(item.get("host") or item.get("ip") or "")
        if not host:
            continue
        evidence = item.get("extracted-results") or []
        if item.get("matcher-name"):
            evidence = [f"matcher: {item['matcher-name']}", *evidence]
        findings.append({
            "tool": "nuclei",
            "check_id": item.get("template-id", "unknown"),
            "name": info.get("name") or item.get("template-id", "unknown"),
            "severity": (info.get("severity") or "info").lower(),
            "host": host,
            "port": port,
            "matched_at": matched_at,
            "cve_ids": ",".join(c.upper() for c in (classification.get("cve-id") or []) if c),
            "cwe_ids": ",".join(c.upper() for c in (classification.get("cwe-id") or []) if c),
            "evidence": "; ".join(str(e) for e in evidence) or None,
        })
    return findings


# ---------- Security headers ----------

HEADER_CHECKS = [
    # (check id, header, severity, why it matters)
    ("missing-csp", "Content-Security-Policy", "low",
     "No Content-Security-Policy: browser has no restriction on scripts (XSS impact)."),
    ("missing-x-frame-options", "X-Frame-Options", "low",
     "No X-Frame-Options: page can be framed (clickjacking)."),
    ("missing-x-content-type-options", "X-Content-Type-Options", "low",
     "No X-Content-Type-Options: browser may MIME-sniff responses."),
    ("missing-referrer-policy", "Referrer-Policy", "info",
     "No Referrer-Policy: full URLs may leak to other sites."),
    ("missing-permissions-policy", "Permissions-Policy", "info",
     "No Permissions-Policy: browser features are not restricted."),
]


def check_headers(url, headers):
    """Return findings for one URL's response headers."""
    host, port = host_and_port(url)
    findings = []

    def add(check_id, name, severity, evidence):
        findings.append({"tool": "headers", "check_id": check_id, "name": name,
                         "severity": severity, "host": host, "port": port, "matched_at": url,
                         "cve_ids": "", "cwe_ids": "", "evidence": evidence})

    csp = headers.get("Content-Security-Policy", "")
    for check_id, header, severity, why in HEADER_CHECKS:
        if header in headers:
            continue
        if header == "X-Frame-Options" and "frame-ancestors" in csp:
            continue   # CSP frame-ancestors does the same job
        add(check_id, f"Missing {header}", severity, why)

    if url.startswith("https://") and "Strict-Transport-Security" not in headers:
        add("missing-hsts", "Missing Strict-Transport-Security", "low",
            "No HSTS: browsers may be downgraded to plain HTTP.")

    server = headers.get("Server", "")
    if any(ch.isdigit() for ch in server):
        add("server-version-disclosure", "Server version disclosed", "info", f"Server: {server}")
    if "X-Powered-By" in headers:
        add("x-powered-by-disclosure", "Technology disclosed in X-Powered-By", "info",
            f"X-Powered-By: {headers['X-Powered-By']}")
    return findings


def fetch_headers(url, session=None):
    """GET url (no redirects, lab certs not verified) and return its headers."""
    session = session or requests.Session()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")   # self-signed lab certificates
        response = session.get(url, headers={"User-Agent": config.USER_AGENT},
                               timeout=config.HEADERS_TIMEOUT_SECONDS,
                               allow_redirects=False, verify=False)
    return response.headers


# ---------- Orchestration ----------

def run_vapt(scan_id, nuclei=True, headers=True, db_path=None, session=None, log=print):
    """Run the VAPT checks for a recon scan and store findings. Returns how many were stored."""
    conn = db.get_connection(db_path)
    try:
        hosts, urls = load_scan_targets(conn, scan_id)
        if not hosts:
            raise VaptError(f"Scan {scan_id} found no open services; nothing to test.")
        findings = []

        if nuclei:
            targets = hosts + urls
            log(f"[vapt {scan_id}] nuclei: {len(config.NUCLEI_TEMPLATE_IDS)} templates, "
                f"{len(targets)} targets ...")
            findings += parse_nuclei_jsonl(run_nuclei(targets))

        if headers:
            for url in urls:
                log(f"[vapt {scan_id}] headers {url} ...")
                try:
                    findings += check_headers(url, fetch_headers(url, session))
                except requests.RequestException as exc:
                    log(f"[vapt {scan_id}] headers skipped for {url}: {exc}")

        # Never store anything about a host outside the lab.
        findings = [f for f in findings if f["host"] in hosts]

        tools_run = []
        if nuclei:
            tools_run.append("nuclei")
        if headers:
            tools_run.append("headers")

        found_at = now()
        with conn:
            # Re-running a check replaces its old findings for this scan.
            for tool in tools_run:
                conn.execute("DELETE FROM findings WHERE scan_id = ? AND tool = ?", (scan_id, tool))
            conn.executemany(
                """INSERT INTO findings (scan_id, tool, check_id, name, severity, host, port,
                                         matched_at, cve_ids, cwe_ids, evidence, found_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                [(scan_id, f["tool"], f["check_id"], f["name"], f["severity"], f["host"], f["port"],
                  f["matched_at"], f["cve_ids"], f["cwe_ids"], f["evidence"], found_at)
                 for f in findings],
            )
        return len(findings)
    finally:
        conn.close()


def print_findings(scan_id, db_path=None):
    conn = db.get_connection(db_path)
    try:
        rows = conn.execute("SELECT * FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
    finally:
        conn.close()
    if not rows:
        print(f"No findings stored for scan {scan_id}")
        return
    rows = sorted(rows, key=lambda r: (SEVERITY_ORDER.get(r["severity"], 9), r["host"], r["port"] or 0))
    print(f"Findings for scan {scan_id}: {len(rows)}")
    for r in rows:
        cves = f"  [{r['cve_ids']}]" if r["cve_ids"] else ""
        print(f"  {r['severity'].upper():<8} {r['matched_at']:<32} {r['name']}{cves}")


def main():
    parser = argparse.ArgumentParser(description="Lab-only VAPT: curated Nuclei + security headers.")
    parser.add_argument("scan_id", nargs="?", type=int, help="recon scan to test")
    parser.add_argument("--no-nuclei", action="store_true")
    parser.add_argument("--no-headers", action="store_true")
    parser.add_argument("--show", type=int, metavar="SCAN_ID", help="print stored findings")
    args = parser.parse_args()

    if args.show:
        print_findings(args.show)
        return
    if args.scan_id is None:
        parser.error("give a scan id or --show SCAN_ID")
    if args.no_nuclei and args.no_headers:
        parser.error("nothing to do")
    db.init_db()
    try:
        count = run_vapt(args.scan_id, not args.no_nuclei, not args.no_headers)
    except scope.ScopeError as exc:
        raise SystemExit(str(exc))
    except VaptError as exc:
        raise SystemExit(f"VAPT failed: {exc}")
    print(f"Stored {count} findings")
    print_findings(args.scan_id)


if __name__ == "__main__":
    main()
