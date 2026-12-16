# VulnChronix

Final year project by Rudra Bahadur Sunuwar.

VulnChronix is a CVE intelligence tool built in Python (Flask and SQLite) and run on Kali Linux. It collects vulnerability data from NVD, CISA KEV and EPSS, builds a timeline for each CVE and gives it an explainable risk score. A small recon and VAPT layer scans lab targets, and a correlation engine links what it finds back to known CVEs.

![Overview dashboard](docs/screenshots/overview.png)

## Status

| Part | State |
|---|---|
| Intelligence collection (NVD, CISA KEV, EPSS, Exploit-DB, Metasploit) | Done, verified against live sources |
| S0–S3 exploitation timeline and risk score | Done |
| Recon (Nmap, WhatWeb) and VAPT (Nuclei, security headers) | Done, verified on Metasploitable 2 |
| Correlation of findings to CVEs | Done, verified on Metasploitable 2 |
| Web dashboard (Flask, read-only) | Done — five sections (Overview, Intelligence, Reconnaissance, VAPT, Assessment report) |
| Tests | 115 `unittest` tests, all passing ([report](docs/TEST_REPORT.pdf)) |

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

### Risk score (0–100)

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

### 3. Dashboard

```bash
python app.py                          # http://127.0.0.1:5000 (Kali only)
python app.py --host 192.168.56.10     # also reachable from the Windows host over host-only
```

The dashboard is a dark, read-only view with a sidebar and five sections. Figures below are from a live run against Metasploitable 2.

<details>
<summary>Dashboard screenshots</summary>

**Intelligence** — every stored CVE with its stage, KEV status, EPSS and score, plus the EPSS distribution and scoring rules.
![Intelligence](docs/screenshots/intelligence.png)

**Reconnaissance** — open ports, services and web technologies.
![Reconnaissance](docs/screenshots/reconnaissance.png)

**VAPT** — Nuclei and security-header findings with a severity breakdown.
![VAPT](docs/screenshots/vapt.png)

**Assessment report** — correlations grouped into Confirmed, Potential, Unverified and Info, each with an asset score.
![Assessment report](docs/screenshots/report.png)

</details>

## Safety

- **Scope guard** (`scope.py`): every scan is checked against `LAB_NETWORKS`. With no lab set, everything is refused. Hostnames, public ranges, and ranges bigger than the lab are always refused.
- Scanner commands run without a shell, so a target string cannot inject commands.
- Nuclei runs a curated list of 22 templates with OAST callbacks and redirects disabled, so nothing leaves the lab.
- The dashboard is read-only (no scans from the browser), listens on `127.0.0.1` by default, and refuses `0.0.0.0`.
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
├── timeline.py          S0–S3 exploitation timeline
├── risk.py              explainable risk score
├── scope.py             lab scope guard
├── recon.py             Nmap + WhatWeb
├── vapt.py              Nuclei + security headers
├── correlate.py         findings and services -> CVEs
├── app.py               Flask dashboard (Overview, Intelligence, Recon, VAPT, Report)
├── templates/, static/  dashboard pages and dark theme
├── tests/               115 unittest tests
├── docs/                test report and screenshots
└── data/                SQLite database (not committed)
```

## Licence

MIT — see [LICENSE](LICENSE). Academic final-year project; use the scanning layer only against systems you own.
