"""VulnChronix settings. Every other module imports its settings from here."""

import os
from pathlib import Path

# Folder that contains this file (the project root).
BASE_DIR = Path(__file__).resolve().parent

# Where data files live, and the SQLite database file.
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "vulnchronix.db"

# NVD CVE API 2.0
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.environ.get("NVD_API_KEY")

# NVD rate limits: about 50 requests / 30 s with a key, 5 / 30 s without.
NVD_DELAY_SECONDS = 1.0 if NVD_API_KEY else 6.0

NVD_PAGE_SIZE = 2000          # most results NVD returns per request
NVD_MAX_WINDOW_DAYS = 120     # NVD refuses date ranges longer than 120 days
NVD_TIMEOUT_SECONDS = 30      # give up on one request after this long
NVD_MAX_RETRIES = 3           # tries before giving up on a failed request

USER_AGENT = "VulnChronix/0.1 (final-year project)"

# CISA Known Exploited Vulnerabilities catalog (one JSON file, whole list)
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_TIMEOUT_SECONDS = 60
KEV_MAX_RETRIES = 3
KEV_RETRY_DELAY_SECONDS = 5

# EPSS (FIRST.org): daily exploit-probability scores for every CVE, one gzipped CSV
EPSS_CSV_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
EPSS_TIMEOUT_SECONDS = 120
EPSS_MAX_RETRIES = 3
EPSS_RETRY_DELAY_SECONDS = 5

# ---- Historical EPSS monitoring (Feature 2) ----
# FIRST EPSS API: time-series history for a CVE (api.first.org/data/v1/epss).
# EPSS estimates the probability of exploitation ACTIVITY in the next 30 days;
# it does NOT confirm that a particular asset is vulnerable.
EPSS_API_URL = "https://api.first.org/data/v1/epss"
EPSS_API_TIMEOUT_SECONDS = 30
EPSS_API_MAX_RETRIES = 3
EPSS_API_RETRY_DELAY_SECONDS = 5
# Windows (days) over which score changes are reported.
EPSS_TREND_WINDOWS = [7, 14, 30]
# A change (in probability, 0-1) smaller than this counts as "stable".
EPSS_STABLE_BAND = 0.01
# A change at or above this magnitude is "significant" (alert threshold).
EPSS_ALERT_DELTA = 0.10
# Windows (days) offered on the dashboard's "biggest risers" view, and the default.
# 2 is useful early on when only a couple of daily snapshots exist.
EPSS_RISING_WINDOWS = [2, 7, 14, 30]
EPSS_RISING_DEFAULT = 30

# Public exploit evidence: local files shipped with Kali (update with apt / searchsploit -u)
EXPLOITDB_CSV = Path("/usr/share/exploitdb/files_exploits.csv")
METASPLOIT_METADATA = Path("/usr/share/metasploit-framework/db/modules_metadata_base.json")

# Risk score: maximum points per factor (they add up to 100).
RISK_WEIGHTS = {
    "cvss": 40,              # severity: CVSS base score / 10 * 40
    "epss": 20,              # likelihood: EPSS probability * 20
    "exploit": 15,           # S1: public exploit exists
    "exploit_reliable": 5,   # exploit is verified (Exploit-DB) or Metasploit rank >= great
    "kev": 15,               # S2: exploited in the wild (CISA KEV)
    "ransomware": 5,         # S3: used by ransomware
}
# Score bands, highest first: (minimum score, band name)
RISK_BANDS = [(75, "CRITICAL"), (50, "HIGH"), (25, "MEDIUM"), (0, "LOW")]
MSF_RELIABLE_RANK = 500      # Metasploit "great" (600 = excellent)

# ---- Asset-aware (contextual) risk scoring (Feature 4) ----
# The global CVE risk score above is NOT changed. This adds a SEPARATE
# contextual score that weighs the CVE risk together with the asset's exposure
# and importance and the confidence of the correlation. All four inputs are
# normalised to 0-100 and combined with these weights.
#
# INITIAL HEURISTIC WEIGHTS - they sum to 1.0 and REQUIRE validation against
# manually verified lab findings before any strong claim is made about them.
CONTEXTUAL_RISK_WEIGHTS = {
    "cve_risk":    0.60,   # the global CVE risk score (0-100)
    "exposure":    0.15,   # how reachable the asset is (0-100)
    "confidence":  0.15,   # how sure the correlation is (0-100, from the tiers)
    "criticality": 0.10,   # how important the asset is (0-100)
}
# Evidence confidence tier -> a 0-100 score. Heuristic, not a probability.
CONFIDENCE_SCORE = {"confirmed": 100, "likely": 70, "possible": 40}
# Defaults used (and flagged) when an asset has no inventory record yet.
ASSET_DEFAULT_CRITICALITY = 50
ASSET_DEFAULT_EXPOSURE = 50
# Named levels analysts can use instead of a raw 0-100 number.
ASSET_CRITICALITY_LEVELS = {"low": 25, "medium": 50, "high": 75, "critical": 100}
ASSET_EXPOSURE_LEVELS = {"isolated": 10, "internal": 40, "restricted": 60,
                         "dmz": 80, "internet": 100}

# ---- Remediation management (Feature 3) ----
# The statuses an analyst can set on a finding. A finding is NEVER auto-resolved
# merely because a later scan did not see it; resolution is an explicit action.
REMEDIATION_STATUSES = [
    "Open", "Under review", "In progress", "Mitigated", "Resolved", "Risk accepted",
]
REMEDIATION_DEFAULT_STATUS = "Open"

# ---- Scanning scope ----
# ONLY these networks may be scanned. Empty list = every scan is refused.
# Private ranges only. Metasploitable 2 is on the VMware host-only network (VMnet2)
# at 192.168.56.101; the scope is that ONE host (/32), so the Windows host adapter
# (192.168.56.2) and anything else on the segment can never be scanned.
LAB_NETWORKS = ["192.168.56.101/32"]

NMAP_TIMEOUT_SECONDS = 900
WHATWEB_TIMEOUT_SECONDS = 120

# ---- VAPT layer ----
# Curated Nuclei templates (by ID) matched to Metasploitable 2's known weaknesses.
NUCLEI_TEMPLATE_IDS = [
    # known CVEs
    "CVE-2011-2523",            # vsftpd 2.3.4 backdoor
    "CVE-2004-2687",            # distcc remote code execution
    "CVE-2012-1823",            # PHP-CGI argument injection
    # default / weak credentials
    "ftp-anonymous-login",
    "tomcat-default-login",
    "phpmyadmin-default-login",
    "mysql-empty-password",
    "postgres-default-logins",
    "vnc-default-login",
    "dvwa-default-login",
    # exposures and misconfiguration
    "phpinfo-files",
    "phpmyadmin-panel",
    "webdav-enabled",
    "http-trace",
    "dir-listing",
    # service detection (info)
    "vsftpd-detect",
    "openssh-detect",
    "telnet-detect",
    "vnc-service-detect",
    "samba-detect",
    "apache-detect",
    "tomcat-detect",
]
NUCLEI_TIMEOUT_SECONDS = 1800
NUCLEI_RATE_LIMIT = 50          # requests per second
HEADERS_TIMEOUT_SECONDS = 10

# ---- Correlation ----
# Nmap sometimes names a vendor differently from NVD. Map Nmap's name -> NVD's name.
CPE_VENDOR_ALIASES = {
    "vsftpd": "vsftpd_project",
}


# ---- Multi-source intelligence ----
# Every key and token is read from the environment, never written in code.
# Network settings shared by the new sources.
SOURCE_TIMEOUT_SECONDS = 60
SOURCE_MAX_RETRIES = 3
SOURCE_RETRY_DELAY_SECONDS = 5

# MITRE CWE catalogue and CAPEC attack patterns (official downloads, no key).
MITRE_CWE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
MITRE_CAPEC_URL = "https://capec.mitre.org/data/xml/capec_latest.xml"
# MITRE views that define each OWASP Top 10 edition. 2025 is a release candidate
# in MITRE's data, so 2021 is the default shown in the dashboard.
OWASP_VIEWS = {"2021": 1344, "2025": 1450}
OWASP_DEFAULT_EDITION = "2021"
# How many levels of parent CWEs to climb when a CWE is not itself in OWASP's list.
OWASP_PARENT_DEPTH = 4

# GitHub Security Advisories (fix versions per package). A token is optional:
# without one GitHub allows 60 requests an hour, with one 5,000.
GITHUB_API_URL = "https://api.github.com/advisories"
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")

# OSV.dev open-source vulnerability database (no key).
OSV_API_URL = "https://api.osv.dev/v1/vulns"
OSV_DELAY_SECONDS = 0.2

# OpenCVE (needs an organisation API token from app.opencve.io, format opc_org.<id>.<secret>).
OPENCVE_API_URL = "https://app.opencve.io/api/v2"
OPENCVE_TOKEN = os.environ.get("OPENCVE_TOKEN")
OPENCVE_DELAY_SECONDS = 0.5

# Per-CVE sources (GitHub, OSV, OpenCVE) are asked about a targeted set of CVEs:
# everything correlated to a scan, every KEV CVE and the top N by risk.
ENRICH_TOP_BY_RISK = 200
# Do not ask a source about the same CVE again within this many days.
ENRICH_REFRESH_DAYS = 7
# Default cap per collector run for each per-CVE source (the GitHub cap rises with a token).
ENRICH_MAX_PER_RUN = {"ghsa": 50, "ghsa_token": 1000, "osv": 500, "opencve": 300}
# NVD window the collector refreshes on each run.
COLLECT_NVD_DAYS = 7

# ---- VulnChronix REST API ----
API_KEY_PREFIX = "vcx_"
# Requests per minute allowed per key (counted per server process).
API_RATE_LIMIT_PER_MIN = 120

# ---------------------------------------------------------------- dashboard sign-in
# Both files are git-ignored. users.json holds usernames, scrypt hashes and
# roles; secret.key is the random key that signs session tokens.
USERS_PATH = DATA_DIR / "users.json"
SECRET_PATH = DATA_DIR / "secret.key"
SESSION_COOKIE = "vcx_session"
SESSION_HOURS = 8           # a sign-in lasts 8 hours
LOCKOUT_ATTEMPTS = 5        # wrong passwords in a row before a lock
LOCKOUT_SECONDS = 60        # how long the lock lasts
API_MAX_PAGE_SIZE = 100
# Hosted deployments without a writable database can list key hashes here instead:
# comma-separated "name:sha256hex" entries (see `python api_keys.py create`).
API_KEY_HASHES_ENV = os.environ.get("VULNCHRONIX_API_KEY_HASHES", "")


if __name__ == "__main__":
    print("BASE_DIR :", BASE_DIR)
    print("DATA_DIR :", DATA_DIR)
    print("DB_PATH  :", DB_PATH)
    print("API key  :", "set" if NVD_API_KEY else "not set")
    print("Delay    :", NVD_DELAY_SECONDS, "seconds")
