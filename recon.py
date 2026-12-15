"""Recon against the lab only: Nmap service detection, then WhatWeb on HTTP services.

Usage:
    python recon.py 192.168.56.101             # scan one host (top 1000 TCP ports)
    python recon.py 192.168.56.101 --all-ports # all 65535 TCP ports (slower)
    python recon.py 192.168.56.101 --no-whatweb
    python recon.py --show 3                   # print results of scan 3

Targets are checked by scope.py first; anything outside config.LAB_NETWORKS is refused.
"""

import argparse
import json
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

import config
import db
import scope

HTTP_SERVICE_NAMES = {"http", "https", "http-proxy", "http-alt", "https-alt"}


class ReconError(Exception):
    """Raised when a scanner fails to run or returns unreadable output."""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ---------- Nmap ----------

def nmap_command(target, all_ports=False):
    ports = ["-p-"] if all_ports else ["--top-ports", "1000"]
    # -sV: detect service versions; -Pn: lab host may not answer ping; -oX -: XML to stdout
    return ["nmap", "-sV", "-Pn", "-T4", *ports, "-oX", "-", target]


def run_nmap(target, all_ports=False):
    """Run Nmap and return its XML output as text."""
    cmd = nmap_command(target, all_ports)
    try:
        result = subprocess.run(cmd, capture_output=True, text=True,
                                timeout=config.NMAP_TIMEOUT_SECONDS)
    except FileNotFoundError:
        raise ReconError("nmap is not installed")
    except subprocess.TimeoutExpired:
        raise ReconError(f"nmap took longer than {config.NMAP_TIMEOUT_SECONDS}s")
    if result.returncode != 0:
        raise ReconError(f"nmap failed: {result.stderr.strip()[:300]}")
    return result.stdout


def parse_nmap_xml(xml_text):
    """Return a list of open-port dicts from Nmap XML."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ReconError(f"cannot read nmap XML: {exc}")

    services = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        address = next((a.get("addr") for a in host.findall("address")
                        if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not address:
            continue
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            get = (lambda key: svc.get(key) if svc is not None else None)
            cpes = [c.text for c in svc.findall("cpe")] if svc is not None else []
            services.append({
                "host": address,
                "port": int(port.get("portid")),
                "protocol": port.get("protocol"),
                "state": "open",
                "service": get("name"),
                "product": get("product"),
                "version": get("version"),
                "extrainfo": get("extrainfo"),
                "tunnel": get("tunnel"),
                "cpe": " ".join(c for c in cpes if c),
            })
    return services


# ---------- WhatWeb ----------

def http_urls(services):
    """Build URLs for services that look like web servers."""
    urls = []
    for s in services:
        name = (s["service"] or "").lower()
        if name in HTTP_SERVICE_NAMES or name.startswith("http"):
            https = s.get("tunnel") == "ssl" or "https" in name or s["port"] == 443
            scheme = "https" if https else "http"
            host = f"[{s['host']}]" if ":" in s["host"] else s["host"]
            urls.append(f"{scheme}://{host}:{s['port']}")
    return urls


def run_whatweb(url):
    """Run WhatWeb on one URL and return its parsed JSON results."""
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "whatweb.json"
        cmd = ["whatweb", "--no-errors", "-a", "1", f"--log-json={log}", url]
        try:
            subprocess.run(cmd, capture_output=True, text=True,
                           timeout=config.WHATWEB_TIMEOUT_SECONDS)
        except FileNotFoundError:
            raise ReconError("whatweb is not installed")
        except subprocess.TimeoutExpired:
            raise ReconError(f"whatweb took longer than {config.WHATWEB_TIMEOUT_SECONDS}s on {url}")
        text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
    return parse_whatweb_json(text)


def parse_whatweb_json(text):
    """WhatWeb writes a JSON list (sometimes one object per line). Return target dicts."""
    text = text.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
        items = data if isinstance(data, list) else [data]
    except ValueError:
        items = []
        for line in text.splitlines():
            line = line.strip().rstrip(",")
            if line in ("", "[", "]"):
                continue
            try:
                items.append(json.loads(line))
            except ValueError:
                continue
    return [i for i in items if isinstance(i, dict) and i.get("target")]


def fingerprint_rows(result):
    """Turn one WhatWeb target result into rows for web_fingerprints."""
    rows = []
    for plugin, info in (result.get("plugins") or {}).items():
        info = info or {}
        version = ", ".join(str(v) for v in info.get("version", [])) or None
        detail_parts = []
        for key, values in info.items():
            if key != "version" and isinstance(values, list):
                detail_parts.extend(str(v) for v in values)
        rows.append({
            "url": result["target"],
            "http_status": result.get("http_status"),
            "plugin": plugin,
            "version": version,
            "detail": "; ".join(detail_parts) or None,
        })
    return rows


# ---------- Orchestration ----------

def run_recon(target, all_ports=False, whatweb=True, db_path=None, log=print):
    """Scope-check, scan, store. Returns the scan id."""
    net = scope.check_target(target)   # raises ScopeError before anything is sent
    target = str(net) if net.num_addresses > 1 else str(net.network_address)

    db.init_db(db_path)
    conn = db.get_connection(db_path)
    try:
        with conn:
            scan_id = conn.execute(
                "INSERT INTO scans (target, started_at, status, nmap_args) VALUES (?, ?, 'running', ?)",
                (target, now(), " ".join(nmap_command(target, all_ports))),
            ).lastrowid
        try:
            log(f"[scan {scan_id}] nmap {target} ...")
            services = parse_nmap_xml(run_nmap(target, all_ports))
            services = [s for s in services if _in_scope(s["host"])]
            with conn:
                conn.executemany(
                    """INSERT OR IGNORE INTO services
                       (scan_id, host, port, protocol, state, service, product, version, extrainfo, cpe)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    [(scan_id, s["host"], s["port"], s["protocol"], s["state"], s["service"],
                      s["product"], s["version"], s["extrainfo"], s["cpe"]) for s in services],
                )
            log(f"[scan {scan_id}] {len(services)} open ports")

            if whatweb:
                for url in http_urls(services):
                    log(f"[scan {scan_id}] whatweb {url} ...")
                    try:
                        results = run_whatweb(url)
                    except ReconError as exc:
                        log(f"[scan {scan_id}] whatweb skipped: {exc}")
                        continue
                    rows = [r for res in results for r in fingerprint_rows(res)]
                    with conn:
                        conn.executemany(
                            """INSERT INTO web_fingerprints
                               (scan_id, url, http_status, plugin, version, detail)
                               VALUES (?, ?, ?, ?, ?, ?)""",
                            [(scan_id, r["url"], r["http_status"], r["plugin"], r["version"], r["detail"])
                             for r in rows],
                        )

            with conn:
                conn.execute("UPDATE scans SET status='done', finished_at=? WHERE id=?", (now(), scan_id))
        except ReconError as exc:
            with conn:
                conn.execute("UPDATE scans SET status='failed', error=?, finished_at=? WHERE id=?",
                             (str(exc), now(), scan_id))
            raise
    finally:
        conn.close()
    return scan_id


def _in_scope(host):
    try:
        scope.check_host(host)
        return True
    except scope.ScopeError:
        return False


def print_scan(scan_id, db_path=None):
    conn = db.get_connection(db_path)
    try:
        scan = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not scan:
            print(f"No scan {scan_id}")
            return
        print(f"Scan {scan['id']}: {scan['target']}  {scan['status']}  {scan['started_at']}"
              + (f"  error: {scan['error']}" if scan["error"] else ""))
        print("Services:")
        for s in conn.execute("SELECT * FROM services WHERE scan_id=? ORDER BY host, port", (scan_id,)):
            name = " ".join(x for x in (s["product"], s["version"]) if x) or "-"
            print(f"  {s['host']}:{s['port']}/{s['protocol']:<4} {s['service'] or '-':<12} {name}"
                  + (f"  [{s['cpe']}]" if s["cpe"] else ""))
        fps = conn.execute("SELECT * FROM web_fingerprints WHERE scan_id=? ORDER BY url, plugin",
                           (scan_id,)).fetchall()
        if fps:
            print("Web fingerprints:")
            for f in fps:
                print(f"  {f['url']}  {f['plugin']}" + (f" {f['version']}" if f["version"] else ""))
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description="Lab-only recon: Nmap + WhatWeb.")
    parser.add_argument("target", nargs="?", help="lab IP or CIDR")
    parser.add_argument("--all-ports", action="store_true", help="scan all 65535 TCP ports")
    parser.add_argument("--no-whatweb", action="store_true", help="skip WhatWeb")
    parser.add_argument("--show", type=int, metavar="SCAN_ID", help="print a stored scan")
    args = parser.parse_args()

    if args.show:
        print_scan(args.show)
        return
    if not args.target:
        parser.error("give a target or --show SCAN_ID")
    try:
        scan_id = run_recon(args.target, args.all_ports, not args.no_whatweb)
    except scope.ScopeError as exc:
        raise SystemExit(str(exc))
    except ReconError as exc:
        raise SystemExit(f"Scan failed: {exc}")
    print_scan(scan_id)


if __name__ == "__main__":
    main()
