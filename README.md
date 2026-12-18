# VulnChronix

Final year project by Rudra Bahadur Sunuwar.

VulnChronix is a CVE intelligence tool built in Python (Flask and SQLite) and run on Kali Linux. It collects vulnerability data from NVD, CISA KEV and EPSS, builds a timeline for each CVE and gives it an explainable risk score. A small recon and VAPT layer scans lab targets, and a correlation engine links what it finds back to known CVEs.

![Overview dashboard](docs/screenshots/overview.png)

## Status

| Part | State |
|---|---|
| Intelligence collection (NVD, CISA KEV, EPSS, Exploit-DB, Metasploit) | Done, verified against live sources |
| S0-S3 exploitation timeline and risk score | Done |
| Recon (Nmap, WhatWeb) and VAPT (Nuclei, security headers) | Done, verified on Metasploitable 2 |
| Correlation of findings to CVEs | Done, verified on Metasploitable 2 |
| Exploitation time-gap analysis | Done - days between publication, exploit evidence and KEV listing |
| Historical EPSS monitoring | Done - daily snapshots, 7/14/30-day trends, biggest risers |
| Remediation management | Done - analyst status workflow + vendor advisory links (CLI writes, read-only dashboard) |
| Asset-aware risk scoring | Done - contextual score layered on the global CVE risk score |
| Automated PDF reports | Done - one-click assessment report download |
| Ranking benchmark | Done - CVSS vs VulnChronix vs asset-aware, with agreement metrics |
| Multi-source collector | Done - adds MITRE CWE/CAPEC, OWASP Top 10, GitHub advisories, OSV.dev, OpenCVE ([details](docs/SOURCES_AND_API.md)) |
| REST API with generated keys | Done - read-only `/api/v1`, keys hashed, created and revoked from the CLI |
| Web dashboard (Flask, read-only data) | Done - eleven sections incl. analytics and OWASP Top 10; light and dark mode; closed ports since the previous scan |
| Dashboard sign-in and roles | Done - scrypt passwords, JWT session cookie, admin and analyst roles, lockout, Origin check |
| Tests | 306 `unittest` tests, all passing ([report](docs/TEST_REPORT.md)) |

## How it works

```text
NVD ─┐
KEV ─┼─> cves / kev / epss / exploits ─> timeline + risk score ─> cve_analysis ─┐
EPSS ┤                                                                           ├─> correlations ─> dashboard
ExDB ┘     lab target ─> scope check ─> Nmap + WhatWeb ─> Nuclei + headers ──────┘
```

### Exploitation timeline

| Stage | Meaning | Evidence |
|---|---|---|
| S0 | Published | NVD published date |
| S1 | Public exploit | Earliest Exploit-DB date (Metasploit as fallback) |
| S2 | Exploited in the wild | CISA KEV date added |
| S3 | Ransomware use | CISA KEV ransomware flag |

### Risk score (0-100)

| Factor | Max | Rule |
|---|---|---|
| CVSS | 40 | base score ÷ 10 × 40 |
| EPSS | 20 | probability × 20 |
| Public exploit (S1) | 15 | any Exploit-DB or Metasploit entry |
| Reliable exploit | 5 | Exploit-DB verified or Metasploit rank great/excellent |
| CISA KEV (S2) | 15 | listed in KEV |
| Ransomware (S3) | 5 | KEV ransomware flag |

Bands: CRITICAL ≥ 75, HIGH ≥ 50, MEDIUM ≥ 25, LOW below. Every score stores the points and reason for each factor. Weights and bands are in `config.py`.

## Setup (Kali Linux)

```bash
git clone git@github.com:Rudra2056/Final-Year-Project.git vulnchronix
cd vulnchronix
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python db.py                       # create the database
python -m unittest -v              # run the tests
```

Tools used by the scanning layer (preinstalled on Kali): `nmap`, `whatweb`, `nuclei`, `exploitdb`, `metasploit-framework`.
Download the Nuclei templates once with `nuclei -update-templates`.

### Dashboard sign-in

The first time you open the dashboard it asks you to create an admin account.
Do that from Kali itself (http://127.0.0.1:5000/setup). From any other machine,
setup is refused unless the app was started with `VULNCHRONIX_SETUP_TOKEN` set,
and that token is entered on the form.

* Accounts live in `data/users.json` and the token signing key in `data/secret.key`.
  Both are git-ignored. Delete `users.json` to start again from setup.
* Admins add users, delete users and reset passwords at `/users`. Everyone can
  change their own password at `/account`. Analysts get 403 on `/users`.
* Five wrong passwords lock that username for 60 seconds.
* `/api/v1` still uses API keys, not the sign-in cookie.

**Keeping the admin on Render.** The free plan wipes `data/users.json` on every
deploy, which brings back the setup page. To have the admin recreated on each
start instead, make a password hash on Kali and put it in Render's Environment:

```bash
venv/bin/python auth.py hash-password      # asks for the password twice, prints scrypt$...
```

* `VULNCHRONIX_ADMIN_USER` = the admin's username
* `VULNCHRONIX_ADMIN_HASH` = the printed `scrypt$...` line (a hash, never the password)

It only runs when there are no users, so it never overwrites anyone. Other
accounts, and password changes made in the browser, are still lost on deploy:
to change the admin's password for good, make a new hash and update the setting.

Optional: a free NVD API key makes NVD requests 6× faster.

```bash
export NVD_API_KEY=your-key-here     # never commit it
```

## Usage

### 1. Collect intelligence

```bash
python nvd_client.py --days 7              # CVEs published in the last 7 days
python nvd_client.py --cve CVE-2021-44228  # specific CVEs
python kev_client.py                       # CISA Known Exploited Vulnerabilities
python nvd_client.py --kev-missing         # NVD details for every KEV CVE
python epss_client.py                      # daily EPSS scores
python exploit_client.py                   # Exploit-DB + Metasploit evidence
python risk.py --top 10                    # build timelines and risk scores
python risk.py --cve CVE-2011-2523         # explain one CVE
```

Or collect from every source in one go, including MITRE CWE/CAPEC, the OWASP Top 10
mapping, GitHub Security Advisories, OSV.dev and OpenCVE
(see [docs/SOURCES_AND_API.md](docs/SOURCES_AND_API.md)):

```bash
python collector.py --all                  # every source, then rescoring
python collector.py                        # status of each source and which keys are set
python owasp.py                            # CVEs per OWASP Top 10 category
```

Optional environment variables: `NVD_API_KEY`, `GITHUB_TOKEN` (60 -> 5,000 GitHub
requests an hour) and `OPENCVE_TOKEN` (required for OpenCVE; skipped without it).

### 2. Scan the lab (lab only)

Set the lab network first in `config.py`:

```python
LAB_NETWORKS = ["192.168.56.101/32"]   # host-only Metasploitable 2
```

```bash
python recon.py 192.168.56.101        # Nmap + WhatWeb  -> prints scan id
python vapt.py 1                      # Nuclei + security headers on scan 1
python correlate.py 1                 # link scan 1 to CVEs, ranked by risk
```

### 3. Analytics and remediation (new features)

```bash
# Exploitation time-gaps (publication -> exploit -> KEV)
python timeline_analytics.py                         # summary across all analysed CVEs
python timeline_analytics.py --cve CVE-2011-2523     # the three gaps for one CVE

# Historical EPSS monitoring (never overwrites; daily snapshots)
python epss_history.py --snapshot                    # record today's EPSS for all CVEs
python epss_history.py --api CVE-2021-44228          # backfill a CVE's history from FIRST
python epss_history.py --cve CVE-2021-44228          # 7/14/30-day trend
python epss_history.py --rising                      # biggest 30-day risers

# Asset inventory and asset-aware (contextual) risk
python assets.py discover 1                           # seed assets from scan 1 (defaults)
python assets.py set 192.168.56.101 --criticality high --exposure internet
python asset_risk.py 1                                # contextual scores for scan 1
python asset_risk.py 1 --compare                      # biggest global -> contextual shifts

# Remediation workflow (analyst-only writes; dashboard stays read-only)
python remediation.py open CVE-2011-2523 192.168.56.101 21
python remediation.py status CVE-2011-2523 192.168.56.101 21 "In progress"
python remediation.py refs CVE-2011-2523             # vendor advisory / NVD / KEV links
python remediation.py list                           # all items with status + priority

# Benchmark: CVSS vs VulnChronix vs asset-aware ranking
python benchmark.py 1                                 # agreement metrics + top-10 per scheme
```

### 4. REST API

A read-only JSON API at `/api/v1`, protected by keys VulnChronix generates. Only a
SHA-256 hash of each key is stored and the key is shown once.

```bash
python api_keys.py create --name "my-script"   # prints the key once
python api_keys.py list                        # masked, with usage
python api_keys.py revoke 1
curl -H "X-API-Key: $KEY" http://127.0.0.1:5000/api/v1/cves/CVE-2021-44228
```

Endpoints: `health`, `cves`, `cves/<id>`, `owasp`, `scans`, `scans/<id>`, `sources`.
GET only; nothing in the API writes data or starts a scan.

### 5. Dashboard

```bash
python app.py                          # http://127.0.0.1:5000 (Kali only)
python app.py --host 192.168.56.10     # also reachable from the Windows host over host-only
```

The dashboard has a light and a dark theme (toggle in the top bar) and needs a sign-in (see *Dashboard sign-in* above). Alongside the core sections (Overview, Intelligence, Reconnaissance, VAPT, Assessment report) an **Analytics** group adds Time-gap analysis, EPSS trends, Assets & risk, Remediation, a Ranking benchmark and OWASP Top 10. Each CVE page also shows its CWE, OWASP category, CAPEC attack patterns and fixed versions from GitHub and OSV. The Reconnaissance page also lists ports that were open in the previous scan of the same target but have since closed. Writes to the data (remediation status, asset values) happen only from the CLI; from the browser, only admins can change user accounts, and nothing can launch a scan. Figures below are from a live run against Metasploitable 2.

<details>
<summary>Dashboard screenshots</summary>

**Intelligence** - every stored CVE with its stage, KEV status, EPSS and score, plus the EPSS distribution and scoring rules.
![Intelligence](docs/screenshots/intelligence.png)

**Reconnaissance** - open ports, services and web technologies, plus any ports closed since the previous scan.
![Reconnaissance](docs/screenshots/reconnaissance.png)

**VAPT** - Nuclei and security-header findings with a severity breakdown.
![VAPT](docs/screenshots/vapt.png)

**Assessment report** - correlations grouped into Confirmed, Potential, Unverified and Info, each with an asset score.
![Assessment report](docs/screenshots/report.png)

</details>

## Hosting the dashboard (Render)

The dashboard can be hosted publicly: pages need a sign-in, and it exposes no
scan-launching or data-writing endpoint (the scanning layer is CLI-only and
scope-locked to the lab, and is never run on the host). Production is served by
`gunicorn wsgi:app`. The live copy is at https://vulnchronix.onrender.com.

- `wsgi.py` is the WSGI entry point; it serves the database named by the
  `VULNCHRONIX_DB_PATH` environment variable, falling back to the local default.
- `render.yaml` is a [Render](https://render.com) blueprint (free plan) that runs
  `gunicorn wsgi:app` with two workers and points `VULNCHRONIX_DB_PATH` at
  `data/demo.db`. Render generates `VULNCHRONIX_SECRET_KEY` and
  `VULNCHRONIX_SETUP_TOKEN`; set `VULNCHRONIX_ADMIN_USER` and `VULNCHRONIX_ADMIN_HASH`
  yourself (see *Keeping the admin on Render* above).
- `data/demo.db` is a small (~10 MB) committed demo database, copied from the real
  data with nothing made up: 2,447 CVEs (all KEV CVEs and the top-risk CVEs), the
  full Metasploitable 2 scans 2 and 3, 31 days of real EPSS history for the 602
  lab-matched CVEs, and the three confirmed findings opened as remediation items.
  It holds no users and no API keys. The full working database (~390 MB) stays
  local and git-ignored.
- Rebuild it with `python scripts/make_demo_db.py`, then commit `data/demo.db` and
  push; Render redeploys on its own.
- To use the API on the hosted copy, put a key's `name:hash` line (from
  `python api_keys.py create --show-hash`) in `VULNCHRONIX_API_KEY_HASHES`.

To deploy: push the repo, then in Render create a **Blueprint** from this repo (it
reads `render.yaml`), or a **Web Service** with build `pip install -r requirements.txt`
and start `gunicorn wsgi:app --bind 0.0.0.0:$PORT`.

## Safety

- **Scope guard** (`scope.py`): every scan is checked against `LAB_NETWORKS`. With no lab set, everything is refused. Hostnames, public ranges, and ranges bigger than the lab are always refused.
- Scanner commands run without a shell, so a target string cannot inject commands.
- Nuclei runs a curated list of 22 templates with OAST callbacks and redirects disabled, so nothing leaves the lab.
- The dashboard never changes the vulnerability data or starts a scan, listens on `127.0.0.1` by default, and refuses `0.0.0.0`.
- Dashboard sign-in: scrypt password hashes, an 8-hour `HttpOnly`, `SameSite=Strict` session cookie, a 60-second lock after five wrong passwords, admin-only user management, and every form POST checked to come from the dashboard itself.
- The API is GET-only and key-protected; keys are stored hashed, never accepted in URLs, and created or revoked only from the CLI. Third-party tokens are read from environment variables only.
- Only scan machines you own. This project targets Metasploitable 2 on an isolated host-only network.

## Project layout

```text
.
├── config.py            settings (API, risk weights, lab networks, Nuclei templates)
├── db.py, schema.sql    SQLite connection and tables
├── nvd_client.py        NVD CVE API 2.0 (date ranges, IDs, CPE lookups)
├── kev_client.py        CISA KEV catalog
├── epss_client.py       EPSS daily scores
├── exploit_client.py    Exploit-DB and Metasploit evidence (local Kali files)
├── collector.py         runs every source in order and records each outcome
├── mitre_client.py      MITRE CWE + CAPEC and the OWASP Top 10 mapping
├── owasp.py             OWASP Top 10 view of the CVEs (and KEV CWE links)
├── ghsa_client.py       GitHub Security Advisories (fixed versions)
├── osv_client.py        OSV.dev (open-source and CPE fixed versions)
├── opencve_client.py    OpenCVE (needs OPENCVE_TOKEN)
├── source_util.py       shared HTTP retries and per-CVE lookup bookkeeping
├── cve_info.py          extra per-CVE data shared by the dashboard and the API
├── api.py, api_keys.py  read-only REST API and its key management
├── auth.py, auth_views.py dashboard sign-in, sessions and admin/analyst roles
├── timeline.py          S0-S3 exploitation timeline
├── risk.py              explainable risk score
├── scope.py             lab scope guard
├── recon.py             Nmap + WhatWeb
├── vapt.py              Nuclei + security headers
├── correlate.py         findings and services -> CVEs
├── timeline_analytics.py exploitation time-gap analysis (publication/exploit/KEV)
├── epss_history.py      historical EPSS snapshots and 7/14/30-day trends
├── assets.py            asset inventory (criticality, exposure)
├── asset_risk.py        asset-aware (contextual) risk score
├── remediation.py       analyst remediation workflow + vendor advisory links
├── benchmark.py         CVSS vs VulnChronix vs asset-aware ranking comparison
├── report.py            PDF assessment report
├── app.py               Flask dashboard (core sections + analytics)
├── wsgi.py, render.yaml production entry point and Render blueprint
├── scripts/            make_demo_db.py builds the hosted demo database
├── templates/, static/  dashboard pages, light/dark theme and sign-in
├── tests/               306 unittest tests
├── docs/                feature docs, test report and screenshots
└── data/                SQLite database, users and key (not committed; demo.db is)
```

## Licence

MIT - see [LICENSE](LICENSE). Academic final-year project; use the scanning layer only against systems you own.
