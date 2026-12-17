-- VulnChronix database schema.
-- Safe to run many times: IF NOT EXISTS skips tables that already exist.

CREATE TABLE IF NOT EXISTS cves (
    cve_id         TEXT PRIMARY KEY,   -- e.g. CVE-2021-44228
    published      TEXT NOT NULL,      -- ISO date string from NVD
    last_modified  TEXT NOT NULL,      -- ISO date string from NVD
    description    TEXT,
    cvss_score     REAL,               -- NULL if NVD has not scored it yet
    cvss_severity  TEXT,               -- e.g. HIGH
    cvss_vector    TEXT                -- e.g. CVSS:3.1/AV:N/AC:L/...
);

-- CISA KEV: CVEs known to be exploited in the wild.
-- No foreign key to cves: KEV lists CVEs we may not have fetched from NVD yet.
-- Join on cve_id when we need both.
CREATE TABLE IF NOT EXISTS kev (
    cve_id             TEXT PRIMARY KEY,
    vendor             TEXT,
    product            TEXT,
    vulnerability_name TEXT,
    date_added         TEXT NOT NULL,      -- YYYY-MM-DD, the S2 "exploited" evidence date
    due_date           TEXT,
    ransomware_use     INTEGER NOT NULL DEFAULT 0,   -- 1 = known ransomware use
    short_description  TEXT,
    required_action    TEXT,
    notes              TEXT,
    cwes               TEXT                -- comma-separated, e.g. CWE-116,CWE-79
);

-- EPSS: probability (0-1) that a CVE is exploited in the next 30 days.
-- Latest scores only; one row per CVE. No foreign key, same reason as kev.
CREATE TABLE IF NOT EXISTS epss (
    cve_id         TEXT PRIMARY KEY,
    epss           REAL NOT NULL,      -- e.g. 0.97 = 97% chance
    percentile     REAL NOT NULL,      -- e.g. 0.99 = higher than 99% of CVEs
    score_date     TEXT,               -- when EPSS calculated these scores
    model_version  TEXT                -- EPSS model that produced them
);

-- Historical EPSS (Feature 2): keeps past daily scores instead of overwriting.
-- One row per (cve_id, score_date); duplicates are ignored on insert.
CREATE TABLE IF NOT EXISTS epss_history (
    id             INTEGER PRIMARY KEY,
    cve_id         TEXT NOT NULL,
    score_date     TEXT NOT NULL,      -- YYYY-MM-DD the EPSS model produced the score
    epss           REAL NOT NULL,      -- probability 0-1
    percentile     REAL,
    model_version  TEXT,
    recorded_at    TEXT NOT NULL,      -- when VulnChronix stored this row
    UNIQUE (cve_id, score_date)
);
CREATE INDEX IF NOT EXISTS idx_epss_history_cve ON epss_history (cve_id, score_date);

-- Public exploit evidence: one row per (source, exploit, CVE).
-- One exploit can cover several CVEs, and one CVE can have many exploits.
CREATE TABLE IF NOT EXISTS exploits (
    id            INTEGER PRIMARY KEY,
    cve_id        TEXT NOT NULL,
    source        TEXT NOT NULL,      -- 'exploitdb' or 'metasploit'
    ref           TEXT NOT NULL,      -- Exploit-DB ID, or Metasploit module name
    title         TEXT,
    exploit_type  TEXT,               -- e.g. remote, webapps, exploit, auxiliary
    platform      TEXT,
    published     TEXT,               -- YYYY-MM-DD: the S1 "public exploit" evidence date
    verified      INTEGER,            -- Exploit-DB only: 1 = verified by Exploit-DB
    msf_rank      INTEGER,            -- Metasploit only: 0 manual ... 600 excellent
    url           TEXT,
    UNIQUE (source, ref, cve_id)
);
CREATE INDEX IF NOT EXISTS idx_exploits_cve ON exploits (cve_id);

-- Derived results: exploitation timeline (S0-S3) and explainable risk score.
-- Rebuilt from the tables above by risk.py; safe to delete and rebuild.
CREATE TABLE IF NOT EXISTS cve_analysis (
    cve_id            TEXT PRIMARY KEY REFERENCES cves (cve_id) ON DELETE CASCADE,
    current_stage     INTEGER NOT NULL,   -- 0..3, highest stage reached
    s0_date           TEXT,               -- published (NVD)
    s1_date           TEXT,               -- first public exploit
    s1_source         TEXT,               -- where the S1 date came from
    s2_date           TEXT,               -- added to CISA KEV
    s3_reached        INTEGER NOT NULL,   -- 1 = known ransomware use (CISA gives no date)
    days_to_exploit   INTEGER,            -- S0 -> S1 (negative = exploit before publication)
    days_to_kev       INTEGER,            -- S0 -> S2
    risk_score        REAL NOT NULL,      -- 0..100
    risk_band         TEXT NOT NULL,      -- LOW / MEDIUM / HIGH / CRITICAL
    explanation       TEXT NOT NULL,      -- JSON list: points and reason per factor
    analysed_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_analysis_score ON cve_analysis (risk_score DESC);

-- Asset inventory (Feature 4): one row per known asset (by IP).
-- criticality and exposure are 0-100; defaults are used (and flagged) when an
-- asset is auto-discovered from a scan and not yet reviewed by an analyst.
CREATE TABLE IF NOT EXISTS assets (
    id           INTEGER PRIMARY KEY,
    ip           TEXT NOT NULL UNIQUE,
    hostname     TEXT,
    os           TEXT,
    criticality  INTEGER NOT NULL DEFAULT 50,   -- 0-100, importance of the asset
    exposure     INTEGER NOT NULL DEFAULT 50,   -- 0-100, how reachable it is
    reviewed     INTEGER NOT NULL DEFAULT 0,    -- 1 = an analyst set the values
    notes        TEXT,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

-- Contextual (asset-aware) risk scores (Feature 4): persisted rebuild, one row
-- per (scan, host, port, CVE). The global CVE risk in cve_analysis is unchanged.
CREATE TABLE IF NOT EXISTS asset_risk (
    id                INTEGER PRIMARY KEY,
    scan_id           INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    host              TEXT NOT NULL,
    port              INTEGER,
    cve_id            TEXT NOT NULL,
    confidence        TEXT NOT NULL,       -- confirmed / likely / possible
    global_risk       REAL,               -- the unchanged CVE risk (0-100)
    exposure          INTEGER NOT NULL,
    confidence_score  INTEGER NOT NULL,
    criticality       INTEGER NOT NULL,
    contextual_score  REAL NOT NULL,       -- 0-100
    asset_known       INTEGER NOT NULL,    -- 0 = defaults used (no inventory record)
    explanation       TEXT NOT NULL,       -- JSON: contribution per factor
    analysed_at       TEXT NOT NULL,
    UNIQUE (scan_id, host, port, cve_id)
);
CREATE INDEX IF NOT EXISTS idx_asset_risk_scan ON asset_risk (scan_id, contextual_score DESC);

-- Recon: one row per scan run against a lab target.
CREATE TABLE IF NOT EXISTS scans (
    id           INTEGER PRIMARY KEY,
    target       TEXT NOT NULL,       -- IP or CIDR, checked against config.LAB_NETWORKS
    started_at   TEXT NOT NULL,
    finished_at  TEXT,
    status       TEXT NOT NULL,       -- running / done / failed
    error        TEXT,
    nmap_args    TEXT
);

-- Open ports and the software Nmap identified on them.
CREATE TABLE IF NOT EXISTS services (
    id         INTEGER PRIMARY KEY,
    scan_id    INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    host       TEXT NOT NULL,
    port       INTEGER NOT NULL,
    protocol   TEXT NOT NULL,
    state      TEXT NOT NULL,
    service    TEXT,                  -- e.g. ftp, http
    product    TEXT,                  -- e.g. vsftpd
    version    TEXT,                  -- e.g. 2.3.4
    extrainfo  TEXT,
    cpe        TEXT,                  -- space-separated CPEs, e.g. cpe:/a:vsftpd:vsftpd:2.3.4
    UNIQUE (scan_id, host, port, protocol)
);

-- Web technologies WhatWeb identified on HTTP services.
CREATE TABLE IF NOT EXISTS web_fingerprints (
    id           INTEGER PRIMARY KEY,
    scan_id      INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    url          TEXT NOT NULL,
    http_status  INTEGER,
    plugin       TEXT NOT NULL,       -- e.g. Apache, PHP
    version      TEXT,                -- e.g. 2.2.8
    detail       TEXT                 -- other strings WhatWeb reported
);

-- VAPT findings from Nuclei and the security-header check, linked to a recon scan.
CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY,
    scan_id     INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    tool        TEXT NOT NULL,        -- 'nuclei' or 'headers'
    check_id    TEXT NOT NULL,        -- Nuclei template ID, or header check name
    name        TEXT NOT NULL,
    severity    TEXT NOT NULL,        -- info / low / medium / high / critical
    host        TEXT NOT NULL,
    port        INTEGER,
    matched_at  TEXT,                 -- URL or host:port where it was found
    cve_ids     TEXT,                 -- comma-separated CVEs the tool reported
    cwe_ids     TEXT,
    evidence    TEXT,
    found_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings (scan_id);

-- Remediation records (Feature 3): an analyst-managed status per (CVE, host, port).
-- Written only through the remediation CLI, never by a scan. A finding is never
-- auto-resolved; resolution is an explicit, recorded action.
CREATE TABLE IF NOT EXISTS remediation (
    id          INTEGER PRIMARY KEY,
    cve_id      TEXT NOT NULL,
    host        TEXT NOT NULL,
    port        INTEGER,
    status      TEXT NOT NULL,          -- one of config.REMEDIATION_STATUSES
    priority    TEXT,                   -- P1..P4, from risk + confidence
    assignee    TEXT,
    notes       TEXT,
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL,
    UNIQUE (cve_id, host, port)
);
CREATE INDEX IF NOT EXISTS idx_remediation_status ON remediation (status);

-- Audit trail of every remediation status change.
CREATE TABLE IF NOT EXISTS remediation_history (
    id              INTEGER PRIMARY KEY,
    remediation_id  INTEGER NOT NULL REFERENCES remediation (id) ON DELETE CASCADE,
    old_status      TEXT,
    new_status      TEXT NOT NULL,
    note            TEXT,
    changed_at      TEXT NOT NULL
);

-- Correlation: which CVEs apply to which service found in a scan, and how sure we are.
CREATE TABLE IF NOT EXISTS correlations (
    id          INTEGER PRIMARY KEY,
    scan_id     INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    host        TEXT NOT NULL,
    port        INTEGER,
    cve_id      TEXT NOT NULL,
    method      TEXT NOT NULL,      -- 'nuclei' (tool verified it) or 'cpe' (version match in NVD)
    confidence  TEXT NOT NULL,      -- confirmed / likely / possible
    evidence    TEXT,               -- Nuclei template ID, or the CPE that matched
    UNIQUE (scan_id, host, port, cve_id, method)
);
CREATE INDEX IF NOT EXISTS idx_correlations_scan ON correlations (scan_id);

-- ===== Multi-source intelligence (OWASP, MITRE, GitHub, OSV, OpenCVE) and the API =====

-- Weakness types (CWE) linked to each CVE, and which source said so.
CREATE TABLE IF NOT EXISTS cve_cwe (
    cve_id   TEXT NOT NULL,
    cwe_id   INTEGER NOT NULL,       -- 79 for CWE-79
    source   TEXT NOT NULL,          -- nvd / kev / ghsa / opencve
    PRIMARY KEY (cve_id, cwe_id, source)
);
CREATE INDEX IF NOT EXISTS idx_cve_cwe_cwe ON cve_cwe (cwe_id);

-- MITRE CWE catalogue.
CREATE TABLE IF NOT EXISTS cwe (
    cwe_id       INTEGER PRIMARY KEY,
    name         TEXT NOT NULL,
    abstraction  TEXT,               -- Pillar / Class / Base / Variant
    status       TEXT,
    likelihood   TEXT,               -- MITRE "Likelihood of Exploit"
    description  TEXT
);
-- "ChildOf" links in MITRE's research view, used to map a CWE to a parent's OWASP category.
CREATE TABLE IF NOT EXISTS cwe_parent (
    cwe_id     INTEGER NOT NULL,
    parent_id  INTEGER NOT NULL,
    PRIMARY KEY (cwe_id, parent_id)
);

-- MITRE CAPEC attack patterns, and which weaknesses they exploit.
CREATE TABLE IF NOT EXISTS capec (
    capec_id     INTEGER PRIMARY KEY,
    name         TEXT NOT NULL,
    abstraction  TEXT,
    status       TEXT,
    severity     TEXT,               -- MITRE "Typical Severity"
    likelihood   TEXT,               -- MITRE "Likelihood Of Attack"
    description  TEXT
);
CREATE TABLE IF NOT EXISTS cwe_capec (
    cwe_id    INTEGER NOT NULL,
    capec_id  INTEGER NOT NULL,
    PRIMARY KEY (cwe_id, capec_id)
);

-- OWASP Top 10 categories and their official CWE members (taken from MITRE's
-- OWASP views: 1344 for 2021, 1450 for the 2025 release candidate).
CREATE TABLE IF NOT EXISTS owasp_category (
    edition   TEXT NOT NULL,         -- '2021' or '2025'
    code      TEXT NOT NULL,         -- 'A03'
    name      TEXT NOT NULL,         -- 'Injection'
    mitre_id  INTEGER,               -- the MITRE grouping that defines it
    PRIMARY KEY (edition, code)
);
-- Every CWE mapped to an OWASP category: directly (via_cwe NULL) or through the
-- nearest parent CWE that OWASP lists (via_cwe = that parent).
CREATE TABLE IF NOT EXISTS cwe_owasp (
    edition  TEXT NOT NULL,
    cwe_id   INTEGER NOT NULL,
    code     TEXT NOT NULL,
    via_cwe  INTEGER,
    PRIMARY KEY (edition, cwe_id, code)
);
CREATE INDEX IF NOT EXISTS idx_cwe_owasp_cwe ON cwe_owasp (cwe_id);

-- Package advisories with fix information (GitHub Security Advisories, OSV.dev).
CREATE TABLE IF NOT EXISTS advisories (
    id                INTEGER PRIMARY KEY,
    source            TEXT NOT NULL,          -- ghsa / osv
    advisory_id       TEXT NOT NULL,          -- GHSA-xxxx or the OSV id
    cve_id            TEXT NOT NULL,
    ecosystem         TEXT NOT NULL DEFAULT '',  -- maven / pip / npm / CPE / GIT ...
    package           TEXT NOT NULL DEFAULT '',
    vulnerable_range  TEXT NOT NULL DEFAULT '',
    fixed_version     TEXT,                   -- NULL when the source gives no fix
    severity          TEXT,
    url               TEXT,
    published         TEXT,
    fetched_at        TEXT NOT NULL,
    UNIQUE (source, advisory_id, ecosystem, package, vulnerable_range)
);
CREATE INDEX IF NOT EXISTS idx_advisories_cve ON advisories (cve_id);

-- OpenCVE details per CVE (title, affected vendors/products, change history size).
CREATE TABLE IF NOT EXISTS opencve (
    cve_id      TEXT PRIMARY KEY,
    title       TEXT,
    vendors     TEXT,               -- comma-separated
    products    TEXT,               -- comma-separated vendor:product
    changes     INTEGER,            -- number of tracked changes to the CVE
    updated_at  TEXT,               -- when OpenCVE last saw it change
    fetched_at  TEXT NOT NULL
);

-- Which CVEs each per-CVE source has already been asked about, so a re-run does
-- not repeat the request. found = 0 records "checked, nothing there".
CREATE TABLE IF NOT EXISTS source_lookup (
    source      TEXT NOT NULL,
    cve_id      TEXT NOT NULL,
    checked_at  TEXT NOT NULL,
    found       INTEGER NOT NULL,
    PRIMARY KEY (source, cve_id)
);

-- Outcome of the last collector run for each source.
CREATE TABLE IF NOT EXISTS source_status (
    source      TEXT PRIMARY KEY,
    last_run    TEXT NOT NULL,
    status      TEXT NOT NULL,       -- ok / partial / skipped / error
    records     INTEGER NOT NULL DEFAULT 0,
    message     TEXT,
    duration_s  REAL
);

-- VulnChronix API keys. Only a SHA-256 hash of each key is stored; the key itself
-- is shown once, when it is created.
CREATE TABLE IF NOT EXISTS api_keys (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL,
    prefix        TEXT NOT NULL,     -- first characters, safe to display
    key_hash      TEXT NOT NULL UNIQUE,
    created_at    TEXT NOT NULL,
    last_used_at  TEXT,
    use_count     INTEGER NOT NULL DEFAULT 0,
    revoked_at    TEXT
);

-- Lets the dashboard count CVEs by CVSS score without reading every description.
CREATE INDEX IF NOT EXISTS idx_cves_cvss ON cves (cvss_score);
