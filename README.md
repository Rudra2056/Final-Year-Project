# VulnChronix

Final year project by Rudra Bahadur Sunuwar.

VulnChronix is a CVE intelligence tool built in Python (Flask and SQLite) and run on Kali Linux. It collects vulnerability data from NVD, CISA KEV and EPSS, builds a timeline for each CVE and gives it an explainable risk score. A small recon and VAPT layer scans lab targets, and a correlation engine links what it finds back to known CVEs.

## Status

Skeleton only. The code is being built one step at a time.

## Folder layout

```text
.
├── data/     SQLite database lives here (the .db file is not committed)
└── tests/    unit tests
```

## Setup

To be written once Step 1 is done. In short it will be: clone the repo, create a virtual environment, install `requirements.txt`, then run the tests with `python -m unittest -v`.
