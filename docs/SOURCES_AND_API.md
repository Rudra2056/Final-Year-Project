# VulnChronix - Multi-source collector and REST API

This document covers the second set of additions:

1. a **collector** (`collector.py`) that gathers intelligence from every source
   VulnChronix uses, with the new sources MITRE CWE, MITRE CAPEC, the OWASP Top 10,
   GitHub Security Advisories, OSV.dev and OpenCVE;
2. a read-only **REST API** (`/api/v1`) protected by **API keys** that VulnChronix
   generates itself;
3. an **OWASP Top 10** dashboard page and new sections on each CVE page. (The
   Data sources and API access pages were removed on 2026-12-18; the same
   information is in `GET /api/v1/sources` and `python api_keys.py list`.)

The safety rules are unchanged. The API only reads, and the dashboard never changes
the vulnerability data (the only thing it can change is user accounts, for admins).
Scans still run from the command line behind the lab scope guard; neither the API nor
the dashboard can start one. The dashboard now needs a sign-in; the API does not use
it and keeps its own keys (below).

---

## Sources

| Source | Module | What it adds | Access |
|---|---|---|---|
| NIST NVD | `nvd_client.py` | CVE records, CVSS, and now **CWE ids** (previously discarded) | public API, optional `NVD_API_KEY` |
| CISA KEV | `kev_client.py`, `owasp.py` | exploited-in-the-wild list; its CWE ids are linked to CVEs | public feed |
| FIRST EPSS | `epss_client.py`, `epss_history.py` | daily exploitation probability and history | public API |
| Exploit-DB, Metasploit | `exploit_client.py` | public exploit evidence | local Kali files |
| MITRE CWE | `mitre_client.py` | 1,416 weakness types and groupings, parent links | official XML download |
| MITRE CAPEC | `mitre_client.py` | 558 active attack patterns, linked to the weaknesses they exploit | official XML download |
| OWASP Top 10 | `mitre_client.py`, `owasp.py` | categories for 2021 and the 2025 release candidate | MITRE views 1344 and 1450 |
| GitHub Security Advisories | `ghsa_client.py` | affected packages, vulnerable ranges, **first patched version**, CWEs | public API, optional `GITHUB_TOKEN` |
| OSV.dev | `osv_client.py` | open-source packages, fixing commits, CPE fixed versions | public API |
| OpenCVE | `opencve_client.py` | title, vendors/products, number of recorded changes, CWEs | needs `OPENCVE_TOKEN` |

"VAPT sites" are covered through official feeds and APIs only. Nothing is scraped.

### Where the OWASP mapping comes from

The OWASP categories are not typed in by hand. MITRE publishes an official "view" for
each OWASP Top 10 edition inside the CWE catalogue (view 1344 for 2021, view 1450 for
the 2025 release candidate). Each view lists the ten categories and the CWE ids that
belong to each one. `mitre_client.py` reads them straight from the downloaded file.

A CVE gets an OWASP category through its CWE:

- **direct**: the CVE's CWE is listed by OWASP for that category;
- **via parent**: the CWE is not listed, but its nearest parent in MITRE's research
  hierarchy (view 1000, up to 4 levels) is. The dashboard and API say which parent
  was used, so this is never presented as an official mapping.

Memory-safety weaknesses such as buffer overflows have no OWASP category, because
OWASP Top 10 is about web application risks. That is correct, not missing data.

2021 is shown by default because the 2025 list is still a release candidate in
MITRE's data (`config.OWASP_DEFAULT_EDITION`).

### Per-CVE sources and rate limits

GitHub, OSV and OpenCVE are asked about one CVE at a time, so they are pointed at a
targeted set instead of all 126,000+ stored CVEs (`source_util.target_cves`):

1. every CVE matched in a lab scan (asked first),
2. every CVE in CISA KEV,
3. the top `ENRICH_TOP_BY_RISK` (200) CVEs by risk score.

Each answer, including "nothing found", is recorded in `source_lookup`, so a CVE is
not asked again for `ENRICH_REFRESH_DAYS` (7) days. Each run is capped per source
(`ENRICH_MAX_PER_RUN`). Without a token GitHub allows 60 requests an hour: when the
allowance runs out the run stops cleanly, records the status as `partial`, and the
next run carries on where it stopped.

### Credentials

All credentials come from environment variables. None is stored in code, the
database or git, and `python collector.py` and `GET /api/v1/sources` only ever report
"set" or "not set".

| Variable | Needed? | Effect |
|---|---|---|
| `NVD_API_KEY` | optional | NVD delay 1 s instead of 6 s |
| `GITHUB_TOKEN` | optional | 5,000 GitHub requests an hour instead of 60 |
| `OPENCVE_TOKEN` | required for OpenCVE | an organisation token from app.opencve.io, format `opc_org.<id>.<secret>` |

Without `OPENCVE_TOKEN` the OpenCVE source reports `skipped`. It is never faked.

---

## Running the collector

```bash
python collector.py                         # status of every source and which keys are set
python collector.py --all                   # run everything, in order
python collector.py --source mitre cwe-links ghsa osv risk
python collector.py --all --skip nvd --limit 100
python collector.py --cve CVE-2021-44228    # enrich one CVE from GitHub, OSV and OpenCVE now
```

Run order: `nvd, kev, epss, exploits, mitre, cwe-links, ghsa, osv, opencve, risk`.
One source failing is recorded as `error` and the rest still run. Every outcome
(time, status, record count, message, duration) is stored in `source_status` and
returned by `GET /api/v1/sources`. Running a source's own command (for example
`python nvd_client.py --days 7` or `python kev_client.py`) records its run there too,
so the status is right whichever way a source was run.

Each source module can also be run on its own, for example
`python ghsa_client.py CVE-2021-44228` or `python owasp.py --cve CVE-2021-44228`.

---

## API keys

```bash
python api_keys.py create --name "report-bot"     # prints the key ONCE
python api_keys.py list                           # masked list with usage
python api_keys.py revoke 3
```

- A key is `vcx_` followed by 43 random characters from Python's `secrets` module
  (256 bits).
- Only the key's SHA-256 hash is stored, plus a short prefix for display. The key
  itself is printed once and cannot be shown again. A slow password hash is not
  needed because the key is long and random, not a guessable password.
- Each key records when it was created, when it was last used, how many requests it
  made, and when it was revoked.
- Keys are managed and listed only from the CLI; the dashboard does not show them.
- API keys are separate from the dashboard sign-in: a signed-in browser session does
  not open the API, and a request with neither a key nor a session gets 401 JSON.
- **Hosted site:** the demo database never contains keys. A hosted deployment can
  accept keys through the environment variable `VULNCHRONIX_API_KEY_HASHES`
  (comma-separated `name:sha256hex`, printed by `create --show-hash`). On Render, set
  it in the service's Environment settings; the key itself stays with you.

## REST API

Send the key in a header: `X-API-Key: <key>` or `Authorization: Bearer <key>`. Keys
in the URL are refused (status 400), because URLs end up in logs and browser history.

| Endpoint | Returns |
|---|---|
| `GET /api/v1/health` | service check, no key needed |
| `GET /api/v1/cves` | ranked CVEs. Filters: `band`, `kev=1`, `exploit=1`, `owasp=A03`, `edition`, `q`, `page`, `per_page` (max 100) |
| `GET /api/v1/cves/<CVE-ID>` | risk score and breakdown, S0-S3 timeline, EPSS, KEV, exploits, CWEs (with sources), OWASP categories, CAPEC patterns, package fixes, OpenCVE, NVD link |
| `GET /api/v1/owasp` | OWASP Top 10 counts and coverage (`edition=2021` or `2025`) |
| `GET /api/v1/scans` | lab scans |
| `GET /api/v1/scans/<id>` | one scan's CVE matches with confidence and risk |
| `GET /api/v1/sources` | collector status per source and which keys are set (yes/no only) |

Behaviour:

- **GET only.** Any other method returns 405. There is no endpoint that writes data
  or starts a scan.
- Errors are JSON: `{"error": {"code": "...", "message": "..."}}` with codes such as
  `invalid_key` (401), `bad_cve_id` (400), `not_found` (404), `rate_limited` (429).
- Rate limit: `API_RATE_LIMIT_PER_MIN` (120) requests a minute per key, counted per
  server process, with a `Retry-After` header.
- Responses carry `Cache-Control: no-store`.

Example:

```bash
export VULNCHRONIX_KEY=vcx_...        # from api_keys.py create
curl -H "X-API-Key: $VULNCHRONIX_KEY" http://127.0.0.1:5000/api/v1/cves/CVE-2021-44228
curl -H "Authorization: Bearer $VULNCHRONIX_KEY" "http://127.0.0.1:5000/api/v1/cves?kev=1&per_page=10"
```

---

## Dashboard additions

A new page in the sidebar's **Analytics** group:

- **OWASP Top 10** (`/owasp`): CVE count per category for 2021 or 2025 RC, how many
  are direct, the most common weaknesses, and coverage (how many CVEs have a CWE and
  how many map to OWASP). Each category links to the Intelligence list filtered to it.

Each **CVE page** now also shows: OWASP category (and the parent CWE when mapped
through one), CWEs with MITRE names and which source listed each, CAPEC attack
patterns, a **Fixed versions** table from GitHub and OSV, and OpenCVE details when
available. The **Intelligence** list gains an OWASP category filter.

---

## Database changes

All new tables use `CREATE TABLE IF NOT EXISTS`; nothing existing is altered.

| Table | Purpose |
|---|---|
| `cve_cwe` | CVE to CWE links with the source that gave each (nvd, kev, ghsa, opencve) |
| `cwe`, `cwe_parent` | MITRE CWE catalogue and its parent links |
| `capec`, `cwe_capec` | MITRE CAPEC attack patterns and the weaknesses they exploit |
| `owasp_category`, `cwe_owasp` | OWASP categories per edition; every CWE's category, direct or via a parent |
| `advisories` | package / product fix records from GitHub and OSV |
| `opencve` | OpenCVE details per CVE |
| `source_lookup` | when each per-CVE source last checked each CVE, and whether it found anything |
| `source_status` | outcome of the last collector run per source |
| `api_keys` | API key hashes, prefixes and usage |

## Limitations

- **CWE coverage depends on the sources.** NVD has not assigned a CWE to every CVE,
  and some only have NVD's placeholders (`NVD-CWE-Other`, `NVD-CWE-noinfo`), which
  are skipped. A CVE without a CWE cannot be given an OWASP category.
- **Mapping through a parent is an inference.** It is labelled as such.
- **OSV CPE ranges are extracted by OSV from NVD data** and may be incomplete; GitHub
  advisories are reviewed but cover open-source packages only.
- **OpenCVE has not been validated live** because that needs the owner's organisation
  token. The client is written against OpenCVE's published OpenAPI schema and is
  tested with recorded responses.
- **The API rate limit is per process**, so with several gunicorn workers the real
  limit is a multiple of the setting (the Render blueprint runs two workers).
