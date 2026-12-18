# VulnChronix - Project Overview

*What the project is and what it does - a plain-language overview.*

- **Author:** Rudra Bahadur Sunuwar
- **Final year project**

## In one sentence

VulnChronix is a tool that gathers up-to-date information about software security
vulnerabilities, works out which ones matter most, scans a practice machine to see which
of those vulnerabilities are actually present, and shows the whole picture on a simple
web dashboard.

## The problem it solves

Thousands of new software vulnerabilities (called CVEs) are published every month. A
security analyst cannot read them all, and a raw CVE list does not tell you which problems
are being attacked in the real world or which ones are actually on your own systems.
VulnChronix joins those two things together: it ranks vulnerabilities by real-world danger,
and it checks a target to see which ones truly apply - so attention goes to what matters.

## What it does, step by step

1. **Collects intelligence.** It downloads vulnerability data from trusted public sources and stores it in a local database.
2. **Builds a timeline.** For each vulnerability it works out how far it has travelled from "just published" to "used in real attacks".
3. **Scores the risk.** It gives each vulnerability a clear 0-100 score, and explains in plain words why it got that score.
4. **Scans the lab.** It runs security tools against a practice target to find the open services and weaknesses actually present.
5. **Correlates and reports.** It matches what the scan found back to the known vulnerabilities and presents everything on a dashboard.

## Where its information comes from

| Source | What it provides |
|---|---|
| NVD (National Vulnerability Database) | The official list of CVEs and their severity (CVSS) scores. |
| CISA KEV | A government list of vulnerabilities known to be exploited in the wild. |
| EPSS | A predicted probability that a vulnerability will be exploited soon. |
| Exploit-DB & Metasploit | Evidence that a working, public exploit exists. |
| MITRE CWE | The catalogue of weakness *types* (for example "SQL injection"), so each CVE can be described by the kind of mistake behind it. |
| MITRE CAPEC | The catalogue of attack *patterns*: how attackers typically exploit each kind of weakness. |
| OWASP Top 10 | The ten best-known categories of web application risk. VulnChronix places each CVE in its category using MITRE's official mapping. |
| GitHub Security Advisories & OSV.dev | Which software packages are affected and **which version fixes the problem**. |
| OpenCVE | A CVE tracking service: a readable title, the affected vendors and products, and how often the record has changed (needs the owner's free OpenCVE token). |

One program, `collector.py`, gathers from all of these in a fixed order, keeps going if one
source is down, and records how each source's last run went.

## How it decides what is dangerous

Two ideas work together.

**The exploitation timeline (S0 to S3)** - how far a vulnerability has travelled:

| Stage | Meaning |
|---|---|
| S0 - Published | The vulnerability is known and listed. |
| S1 - Public exploit | A working exploit is publicly available. |
| S2 - Exploited in the wild | It is listed as actively exploited (CISA KEV). |
| S3 - Ransomware use | It is linked to ransomware campaigns. |

**The risk score (0 to 100)** - a single number per vulnerability.

The score combines the official severity (CVSS), the chance of exploitation (EPSS), whether
a real exploit exists, whether it is being exploited in the wild, and whether ransomware uses
it. The score falls into a band - **Critical, High, Medium or Low** - and every point is
explained, so an analyst can see exactly why something scored the way it did. A real-world
signal such as "being exploited right now" can rightly outrank a higher textbook severity.

## The dashboard

Everything is shown on a web dashboard with a light and a dark theme (a toggle in the top
bar; it follows the computer's setting on the first visit). You sign in first (see
*Signing in* below). The dashboard only shows data: it cannot start a scan or change the
vulnerability data. The core sections are:

- **Overview** - headline numbers and the most urgent vulnerabilities.
- **Intelligence** - the full, filterable list of vulnerabilities with their scores.
- **Reconnaissance** - the open ports, services and web technologies found on the target. It also lists ports that were open in the previous scan of the same machine but have since closed, so changes between scans stand out.
- **VAPT** - the weaknesses found by the scanning tools.
- **Assessment report** - the final picture: which vulnerabilities are confirmed, likely or unverified on the target. This report can also be exported as a PDF, from the dashboard or the command line.

An **Analytics** group adds six more views:

- **Time-gap analysis** - how long vulnerabilities take to go from published, to having a public exploit, to being listed as exploited-in-the-wild.
- **EPSS trends** - how the exploitation-probability of each vulnerability is changing over time, and which are rising fastest. The "biggest risers" window is selectable (2 / 7 / 14 / 30 days), so movement shows up as soon as a couple of daily snapshots exist.
- **Assets & risk** - an inventory of the machines, and a second, context-aware risk score that weighs how exposed and important each machine is.
- **Remediation** - the fix-management workflow: each finding's status, priority and links to the vendor's advisory. Analysts update it from the command line; the dashboard only displays it.
- **Ranking benchmark** - a side-by-side comparison of ranking by raw CVSS, by VulnChronix's risk score, and by the context-aware score.
- **OWASP Top 10** - how many vulnerabilities fall in each OWASP category, with a click-through to the list.

Each vulnerability's page now also shows its weakness type, OWASP category, the attack patterns that target it, and the fixed versions published by GitHub and OSV.

### Signing in

The dashboard needs a username and password. There are two roles:

- **Analyst** - can see every page.
- **Admin** - can also add and remove users and reset their passwords.

The first time it runs, the dashboard asks for the first admin account. Everyone can change
their own password on the **Account** page. Passwords are never stored, only a scrambled
fingerprint of each one (a hash). After five wrong passwords in a row the account is locked
for a minute, and a sign-in lasts eight hours.

## The advanced features, in plain words

On top of the core pipeline, five extra capabilities add depth. Here is what each one
is and why it is useful.

**1. Time-gap analysis - how fast a vulnerability becomes dangerous.**
For every vulnerability it measures the number of days between key moments: from being
published, to a public exploit appearing, to being listed as exploited in the wild. This
answers a question defenders really care about - *how much warning do we usually get?*
Where a date is genuinely missing, it says "Unknown" rather than pretending the gap is
zero, and it is careful not to treat the government listing date as the true "first
attack" date, because that would overstate what we actually know.

**2. EPSS trends - spotting vulnerabilities that are heating up.**
EPSS is a daily prediction of how likely a vulnerability is to be attacked in the next
30 days. VulnChronix keeps a history of these daily scores instead of overwriting them,
so it can show which vulnerabilities are *rising* fastest - an early-warning signal. It
only ever stores the real published numbers; it never invents a score to fill a gap. (A
plain reminder is shown on the page: EPSS is a probability of attack *activity*, not proof
that your own machine is vulnerable.)

**3. Asset-aware risk - the same vulnerability is not equally dangerous everywhere.**
The normal risk score rates the vulnerability itself. The asset-aware score adds *context*:
how exposed the affected machine is (internet-facing vs. isolated), how important it is, and
how sure we are the match is real. These are blended into a second 0-100 score - for example
a vulnerability rated 85 on a fully-exposed, important machine lands around 87.5 - so a
medium problem on a critical, exposed server can rightly rise above a high problem on a
locked-down one. The original score is always kept too, and the weighting is described
openly as a sensible starting point that still needs validation.

**4. Remediation - tracking the fix, not just the problem.**
Each finding can be given a status (Open, In progress, Resolved, and so on), a priority, and
links to the vendor's official advisory, with a full history of changes. Two safety-minded
rules matter here: a finding is **never** marked "fixed" just because a later scan didn't
see it (that has to be a deliberate decision), and the tool never makes up a specific patch
version - it points to the vendor instead. Analysts update this from the command line; the
web dashboard only displays it, so it stays read-only.

**5. Ranking benchmark - showing the approach actually helps.**
This puts three ways of ordering the same findings side by side: by the textbook severity
score (CVSS) alone, by VulnChronix's risk score, and by the asset-aware score. It then
measures how much they agree. On the real lab scan the top-10 lists from CVSS-alone and from
VulnChronix barely overlap - CVSS alone pushes very old "maximum severity" entries to the
top, while VulnChronix surfaces the ones with real exploit evidence. The benchmark is honest
about its limits: it shows the rankings *differ*, not that one is proven better, which would
need testing against confirmed real-world outcomes.

### Many sources and an API, in plain words

**One collector for every source.** Before, each data source had its own command. Now one
command collects from all of them, including four new ones: MITRE's catalogues of weakness
types and attack patterns, the OWASP Top 10, GitHub's and OSV's records of which software
version fixes a problem, and OpenCVE. Sources that are asked about one vulnerability at a
time are pointed only at the ones that matter (those found in the lab, those known to be
exploited, and the highest-risk ones) and remember what they already asked, so the free
usage limits are respected.

**OWASP Top 10.** Every vulnerability has a weakness type (a "CWE"). MITRE publishes which
weakness types belong to each OWASP category, so VulnChronix can say, for example, that
Log4Shell is an *Injection* problem. If a weakness type is not listed directly, the tool uses
its nearest listed "parent" type and says so, rather than pretending it is official.

**Fixed versions.** For a vulnerability in an open-source package, GitHub and OSV publish the
exact version that fixes it (for Log4Shell, log4j-core 2.15.0, or 2.12.2 / 2.3.1 on older
branches). The vulnerability page now lists these, which makes the fix concrete.

**An API with keys.** Other programs can now ask VulnChronix for its data in a standard
format (JSON) through a web API. To use it a program needs a key, which VulnChronix creates
on request. Like a password, a key is shown only once and only a scrambled fingerprint of it
(a hash) is kept, so even someone who copies the database cannot use the keys. Keys can be
cancelled at any time. The API can only *read*; it cannot change anything or start a scan.

## Proven on a real target

The whole process was run against Metasploitable 2, a deliberately vulnerable practice
machine, on an isolated private network. A typical run found:

| What was found | Result |
|---|---|
| Open services | 23 |
| Weaknesses (findings) | 38 |
| Vulnerabilities matched to the target | 602 |
| Confirmed by a scanning tool | 2 (PHP-CGI and distcc remote code execution) |

A nice detail: the tool labels a vulnerability "confirmed" only when a tool actively proves
it at the moment of the scan. One backdoor only opens after it is triggered, so it may be
confirmed on one run and not the next - which correctly shows that "confirmed" means
"proven at scan time", not "true forever".

## Built to be safe

Because the tool runs real security tools, it has a strict safety lock: it will only scan
the one practice machine on the private lab network and refuses any other address. This is
enforced in code and checked by automated tests, so it cannot accidentally scan anything it
should not.

The dashboard is protected too. Pages need a sign-in, and only admins can manage users.
Changing a password signs out that account's other sessions. Forms are refused if they are
sent from another website, so a malicious page cannot act through a signed-in browser.

## How it is built and tested

- **Technology:** Python 3, the Flask web framework, an SQLite database, and custom light and dark themes for the dashboard.
- **Security tools used:** Nmap and WhatWeb for reconnaissance; Nuclei and a security-header check for the VAPT layer.
- **Tested:** 306 automated tests, all passing, plus live end-to-end runs against the lab (see the [test report](TEST_REPORT.md)).
- **Shared:** the code and documentation are on GitHub.
- **Hosted:** the read-only dashboard runs live on Render (free tier, served by gunicorn) at https://vulnchronix.onrender.com, backed by a small committed demo database (about 10 MB) so it shows real content without the
  roughly 390 MB working database. Everything in it is copied from the real data, nothing is made up:
  31 days of real EPSS history (17 Nov - 17 Dec 2026) for the 602 vulnerabilities matched in the lab scans, and the three findings the lab scans confirmed
  opened as remediation items with status Open. Render wipes its disk on every deploy, so the admin
  account is recreated from two Render settings (a username and a password hash) when the site starts.

## Limitations and future work

Being clear about the limits is part of the work.

**Limitations:**

- **Banner-based matching can be wrong.** A match on a service's reported version can be a false positive (a patched service may still advertise an old version). This is exactly why a version match is never labelled "Confirmed", only "Likely" - the tool is built not to overclaim.
- **The score weights are a reasoned choice, not yet validated.** The way the signals are combined is transparent and explained, but the specific weights are a sensible starting point that could be tuned against real exploitation outcomes.
- **Tested against one target.** Validation used Metasploitable 2 only, because the tool is deliberately locked to the owned lab. Broader testing would need more authorised targets.
- **The timeline leans on CISA KEV.** Stages S2-S3 rely on the KEV list, which is authoritative but not exhaustive - so absence from KEV is not proof that something is safe. The other signals (EPSS, exploit existence) partly offset this.
- **Collection is rate-limited without an API key.** Pulling data from NVD without an API key is throttled to roughly one request every six seconds, and GitHub allows only 60 lookups an hour without a token, so the first full enrichment takes several runs.
- **Not every vulnerability has a weakness type.** Without one it cannot be placed in an OWASP category.
- **OpenCVE has not been tested live.** It needs the owner's OpenCVE token; the code follows OpenCVE's published API description and is tested with recorded answers.

**Future work:**

- Add active confirmation for more services (for example OWASP ZAP) to turn more "Likely" results into "Confirmed".
- Use [OpenCVE](https://www.opencve.io)'s change notifications and vendor/product subscriptions, instead of only looking up individual vulnerabilities (OpenCVE lookups are already in place).
- Validate and tune the risk-score weights against real-world exploitation data.
- Add an optional PostgreSQL backend for larger deployments.
- Support multiple authorised targets with per-engagement scope settings.

## The one-line summary

> VulnChronix turns the flood of raw vulnerability data into a short, ranked, explained list
> of what truly matters - and proves which of those problems are really present on a target -
> all in one safe, easy-to-read tool.
