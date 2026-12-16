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


if __name__ == "__main__":
    print("BASE_DIR :", BASE_DIR)
    print("DATA_DIR :", DATA_DIR)
    print("DB_PATH  :", DB_PATH)
    print("API key  :", "set" if NVD_API_KEY else "not set")
    print("Delay    :", NVD_DELAY_SECONDS, "seconds")
