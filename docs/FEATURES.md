# VulnChronix - Advanced Features

This document covers the five capabilities added on top of the core intelligence,
timeline, risk and correlation engine: exploitation time-gap analysis, historical
EPSS monitoring, remediation management, asset-aware risk scoring, and the ranking
benchmark. All of them are read-only in the dashboard; the only writes are analyst
actions made from the CLI.

## Database changes

All new tables use `CREATE TABLE IF NOT EXISTS`, so running `python db.py` on an
existing database adds them without touching stored data. No table is altered or
dropped; existing rows are preserved. SQL is parameterised throughout.

| Table | Purpose | Key constraints |
|---|---|---|
| `epss_history` | daily EPSS observations, never overwritten | `UNIQUE(cve_id, score_date)`, index on `cve_id` |
| `assets` | asset inventory | `UNIQUE(ip)`, criticality/exposure default 50, `reviewed` flag |
| `asset_risk` | computed contextual score per finding | `UNIQUE(scan_id, host, port, cve_id)`, FK to `scans`, index on `scan_id` |
| `remediation` | one record per finding | `UNIQUE(cve_id, host, port)`, index on `status` |
| `remediation_history` | status-change audit trail | FK to `remediation` |

---

## Feature 1 - Exploitation time-gap analysis (`timeline_analytics.py`)

Builds on the existing S0-S3 timeline and measures the days between stages:

- **Publication → public exploit evidence** (S0 → S1)
- **Publication → KEV listing** (S0 → S2)
- **Public exploit evidence → KEV listing** (S1 → S2)

Rules followed:

- A missing date is reported as **"Unknown"**, never 0.
- **Same-day** events are 0; **pre-publication** exploit evidence is a negative gap
  and flagged ("evidence predates publication").
- Each event stores its **source and date**.
- The CISA KEV date is the date CISA *added* the CVE - it is **not** treated as the
  true first-exploitation date.
- S3 (ransomware) is a flag only; **no ransomware date is invented**.

Dashboard: `/analytics/timeline` - summary tiles, per-interval statistics
(count / median / mean / min / max, Unknowns excluded), and the fastest-exploited CVEs.

```bash
python timeline_analytics.py --cve CVE-2011-2523
```

---

## Feature 2 - Historical EPSS monitoring (`epss_history.py`)

Stores EPSS scores over time so trends can be computed.

- `--snapshot` inserts today's EPSS for every stored CVE with `INSERT OR IGNORE`,
  so a `(cve_id, score_date)` pair is never duplicated or overwritten.
- `--api CVE-...` retrieves the real time series from the FIRST EPSS API
  (`scope=time-series`) with retries and graceful handling of rate limits (HTTP 429)
  and errors. Values are never invented; a failing CVE is skipped, not faked.
- `trend()` computes 7/14/30-day changes **only when enough history exists**,
  reporting the previous score, change in probability points, and a direction
  (increasing / decreasing / stable) using configurable thresholds.

**EPSS is the probability of exploitation _activity_ in the next 30 days. It does
not confirm that a specific asset is vulnerable.** The dashboard repeats this.

Dashboard: `/analytics/epss` - history counts, a per-CVE trend lookup, and the
largest 30-day risers.

Config (`config.py`): `EPSS_TREND_WINDOWS`, `EPSS_STABLE_BAND`, `EPSS_ALERT_DELTA`,
the API URL/timeout/retry settings, and `EPSS_RISING_WINDOWS` / `EPSS_RISING_DEFAULT`
- the day-windows offered by the dashboard's risers view (a short window such as 2
shows movement while only a couple of snapshots exist; longer windows need snapshots
spanning that many days). The window is also selectable per request (`?window=`).

---

## Feature 3 - Remediation management (`remediation.py`)

An analyst-driven workflow. The dashboard only displays it; all writes are CLI.

- Statuses (configurable in `config.py`): **Open, Under review, In progress,
  Mitigated, Resolved, Risk accepted**.
- `priority_for(risk, confidence)` maps the global risk band to **P1-P4** and drops
  one level for a low-confidence ("possible") correlation.
- Every status change is written to `remediation_history` with a timestamp - a full
  audit trail.
- **A finding is never auto-resolved** because a later scan did not see it.
  Resolution is always an explicit, recorded action.
- `advisory_refs(cve_id)` returns links to the **NVD** entry, the **CISA KEV**
  required action, and public exploit references, plus a vendor-advisory pointer.
  It **distinguishes verified/authoritative sources from general guidance and never
  fabricates a patch version** - it defers the exact fix to the vendor.
- Nothing is ever auto-installed and no target is modified.

```bash
python remediation.py open CVE-2011-2523 192.168.56.101 21
python remediation.py status CVE-2011-2523 192.168.56.101 21 "Resolved"
python remediation.py refs CVE-2011-2523
```

Dashboard: `/remediation` - status filter, priority, and per-item detail.

---

## Feature 4 - Asset-aware (contextual) risk scoring (`assets.py`, `asset_risk.py`)

The **global CVE risk score is left unchanged**. A separate contextual score adds
asset context:

```
Contextual = (Global CVE Risk × 0.60)
           + (Asset Exposure    × 0.15)
           + (Correlation Conf.  × 0.15)
           + (Asset Criticality × 0.10)
```

All four inputs are normalised to 0-100 and the result is clamped to 0-100.
Example: global 85, exposure 100, confidence 90, criticality 80 → **87.5**.

- Weights live in `config.py` (`CONTEXTUAL_RISK_WEIGHTS`) and are documented as
  **initial heuristic weights that require validation**, not settled truth.
- Asset inventory records IP, hostname, OS, services, criticality and exposure.
  Services are reused from existing scan records; correlation confidence reuses the
  existing Confirmed / Likely / Unverified classifications.
- Criticality and exposure levels are configurable
  (`ASSET_CRITICALITY_LEVELS`, `ASSET_EXPOSURE_LEVELS`); unknown assets fall back to
  documented defaults and are flagged until an analyst reviews them.
- A **low-confidence match is never displayed as confirmed.** Each factor's
  contribution is shown so the score is explainable, and the original vs contextual
  scores can be compared.

```bash
python assets.py set 192.168.56.101 --criticality high --exposure internet
python asset_risk.py 1 --compare
```

Dashboard: `/assets` and `/assets/<ip>` - inventory, weights, services, and the
per-finding global-vs-contextual breakdown.

---

## Ranking benchmark (`benchmark.py`)

Compares three ways of ranking a scan's findings:

1. **CVSS-only** - NVD base score.
2. **VulnChronix risk** - the explainable global 0-100 score.
3. **Asset-aware** - contextual score.

It reports **top-N overlap** and **Spearman rank correlation** between the schemes.
It makes **no claim that one ranking is superior** - that requires evaluation against
manually verified lab findings. On the live Metasploitable 2 scan the top-10 overlap
between CVSS-only and VulnChronix is 0%: CVSS-only surfaces old maximal-CVSS CVEs,
while VulnChronix surfaces those with real exploit/KEV evidence.

```bash
python benchmark.py 1 --top 10
```

Dashboard: `/benchmark`.

---

## Limitations and future work

- **Weights are heuristics.** Both the global risk weights and the contextual weights
  need validation against a labelled ground-truth set before any claim of accuracy.
- **EPSS trends need time.** Day-over-day trends only become meaningful after several
  daily snapshots accrue; a single snapshot shows current values only.
- **Asset criticality/exposure are analyst-supplied.** Auto-discovered assets use
  defaults until reviewed, which biases their contextual score toward the mean.
- **Advisory links are pointers, not parsed patches.** The remediation module still
  does not assert a fix on its own. Fixed versions published by GitHub Security
  Advisories and OSV.dev are now shown on each CVE page (see
  [SOURCES_AND_API.md](SOURCES_AND_API.md)), and the analyst confirms the fix.
- **Benchmark is descriptive.** It measures agreement, not correctness; a proper
  evaluation (precision/recall against verified exploitability) is future work.
- **More sources (done).** MITRE CWE/CAPEC, the OWASP Top 10, GitHub Security
  Advisories, OSV.dev and [OpenCVE](https://www.opencve.io) have since been added
  through `collector.py`, with a read-only REST API. See
  [SOURCES_AND_API.md](SOURCES_AND_API.md). Consuming OpenCVE's change notifications
  and vendor/product subscriptions (instead of per-CVE lookups) remains future work.
