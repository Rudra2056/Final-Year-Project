# VulnChronix - Software Testing Report

- **Author:** Rudra Bahadur Sunuwar
- **Date:** 2026-12-18
- **Command:** `python -m unittest -v` (from the project root)
- **Python:** 3.14.10
- **Result:** **306 tests, 306 passed, 0 failed, 0 errors (~8s)**

## 1. Introduction

VulnChronix collects CVE intelligence from NVD, CISA KEV, EPSS and public exploit
sources, builds an S0-S3 exploitation timeline with an explainable 0-100 risk score,
runs reconnaissance and a small VAPT layer against an isolated lab, and correlates
findings back to CVEs. Because the tool runs active security tools, testing focuses
not only on correctness but on the safety controls that keep scanning confined to
the authorised lab.

Testing is organised at two levels: an automated unit and integration suite
(Sections 4-6) and live end-to-end testing against the lab target (Section 7).

## 2. Test approach

- **Framework:** Python's built-in `unittest`, run with `python -m unittest -v` after every change.
- **Isolation:** tests use a temporary SQLite database, so a run never touches the working data.
- **External services mocked:** NVD, KEV, EPSS, Exploit-DB, Metasploit, MITRE CWE/CAPEC, GitHub,
  OSV and OpenCVE responses are supplied
  as fixtures, so the suite is deterministic, offline and fast.
- **Negative and failure testing:** malformed input, empty downloads, network errors and retry
  limits are tested, not only the happy path.
- **Security controls tested directly:** the scope guard, the server bind guard, command
  construction (no shell), HTML output escaping, and the dashboard sign-in (password hashing,
  lockout, signed session tokens, admin/analyst roles and the cross-site request check)
  each have dedicated tests. Sign-in tests use throwaway user and key files, never the real ones.
- **Live testing:** the full pipeline is run against Metasploitable 2 on an isolated host-only network.

## 3. Test environment

| Item | Value |
|---|---|
| Operating system | Kali Linux |
| Language / runtime | Python 3.14.10 (project virtual environment) |
| Test framework | `unittest` (standard library) |
| Database | SQLite (temporary database per test run) |
| Lab target | Metasploitable 2 at 192.168.56.101, host-only network (VMnet2) |
| Scope lock | `LAB_NETWORKS = ["192.168.56.101/32"]` |

## 4. Summary of results

| Metric | Result |
|---|---|
| Test modules | 25 |
| Test methods | 306 |
| Passed | 306 |
| Failed / errors | 0 |
| Run time | ~8 seconds (most of it is the deliberately slow scrypt password hashing) |
| Command | `python -m unittest -v` |

## 5. Coverage by module

| Module | Area tested | Tests |
|---|---|---:|
| `test_scope.py` | Scope guard (security control) | 8 |
| `test_recon.py` | Reconnaissance (Nmap, WhatWeb) | 11 |
| `test_vapt.py` | VAPT (Nuclei, security headers) | 12 |
| `test_correlate.py` | Finding-to-CVE correlation | 9 |
| `test_risk.py` | S0-S3 timeline & risk score | 14 |
| `test_nvd_client.py` | NVD collector | 15 |
| `test_kev_client.py` | CISA KEV collector | 9 |
| `test_epss_client.py` | EPSS collector | 9 |
| `test_exploit_client.py` | Exploit evidence (Exploit-DB, Metasploit) | 7 |
| `test_app.py` | Flask dashboard & bind guard | 15 |
| `test_db.py` | Database layer | 3 |
| `test_config.py` | Configuration | 4 |
| `test_report.py` | PDF assessment report | 11 |
| `test_timeline_analytics.py` | Exploitation time-gap analysis (Feature 1) | 10 |
| `test_epss_history.py` | Historical EPSS monitoring (Feature 2) | 12 |
| `test_remediation.py` | Remediation management (Feature 3) | 12 |
| `test_assets.py` | Asset inventory (Feature 4) | 8 |
| `test_asset_risk.py` | Asset-aware risk scoring (Feature 4) | 10 |
| `test_benchmark.py` | CVSS vs VulnChronix vs asset-aware ranking | 4 |
| `test_dashboard_features.py` | Dashboard views for the four new features | 12 |
| `test_sources.py` | Multi-source collector (MITRE, OWASP, GitHub, OSV, OpenCVE) | 27 |
| `test_api.py` | API keys, REST API and the new dashboard pages | 19 |
| `test_auth.py` | Sign-in, sessions and admin/analyst roles | 43 |
| `test_admin_restore.py` | Restoring the admin account after a hosted redeploy | 14 |
| `test_recon_closed.py` | Ports closed since the previous scan (Recon page) | 8 |
| **Total** | | **306** |

## 6. Detailed test cases

Each test method and what it verifies. Test names are verbatim so each row traces to the source.

### test_scope.py - Scope guard (security control) - 8 tests

| Test | What it verifies |
|---|---|
| `test_empty_lab_refuses_everything` | With no lab configured, every target is refused. |
| `test_host_inside_lab_allowed` | A host inside the configured lab is allowed. |
| `test_lab_subnet_allowed` | The lab subnet itself is allowed. |
| `test_outside_refused` | Any target outside the lab is refused. |
| `test_network_bigger_than_lab_refused` | A network broader than the lab is refused. |
| `test_hostnames_refused` | Hostnames (non-IP targets) are refused. |
| `test_public_lab_network_rejected` | A public range mistakenly set as the lab is rejected. |
| `test_check_host_rejects_network` | A network passed where a single host is expected is rejected. |

### test_recon.py - Reconnaissance (Nmap, WhatWeb) - 11 tests

| Test | What it verifies |
|---|---|
| `test_nmap_open_ports_only` | Only open ports are kept from Nmap output. |
| `test_bad_xml_raises` | Malformed Nmap XML raises rather than silently passing. |
| `test_http_urls` | HTTP(S) URLs are derived from discovered services. |
| `test_whatweb_json` | WhatWeb JSON output is parsed. |
| `test_whatweb_one_object_per_line` | WhatWeb line-delimited JSON is parsed. |
| `test_nmap_command_has_no_shell` | Nmap is invoked without a shell (command-injection safe). |
| `test_full_scan_stored` | A full recon run is persisted to the database. |
| `test_out_of_scope_never_runs_a_tool` | An out-of-scope target never launches a tool. |
| `test_no_lab_configured_never_runs_a_tool` | With no lab set, no tool is run. |
| `test_nmap_failure_marks_scan_failed` | An Nmap failure marks the scan as failed. |
| `test_whatweb_skipped_option` | WhatWeb can be skipped via an option. |

### test_vapt.py - VAPT (Nuclei, security headers) - 12 tests

| Test | What it verifies |
|---|---|
| `test_host_and_port` | A `host:port` string is parsed correctly. |
| `test_nuclei_jsonl` | Nuclei JSONL results are parsed. |
| `test_nuclei_command_is_safe` | Nuclei is invoked safely (no shell injection). |
| `test_bare_apache_like_metasploitable` | Missing headers are detected on a bare Apache host. |
| `test_well_configured_site` | A well-configured site produces no header findings. |
| `test_header_names_are_case_insensitive` | Header checks are case-insensitive. |
| `test_stores_findings_and_drops_out_of_lab_hosts` | Findings are stored; out-of-lab hosts are dropped. |
| `test_rerun_replaces_findings` | Re-running replaces prior findings (no duplicates). |
| `test_headers_only_keeps_nuclei_findings` | Header-only mode retains existing Nuclei findings correctly. |
| `test_scan_out_of_scope_refused_without_running_tools` | An out-of-scope scan is refused before any tool runs. |
| `test_unknown_scan` | An unknown scan id is handled gracefully. |
| `test_nuclei_failure_raises` | A Nuclei failure raises rather than passing silently. |

### test_correlate.py - Finding-to-CVE correlation - 9 tests

| Test | What it verifies |
|---|---|
| `test_nmap_cpe` | A CPE is parsed from an Nmap service banner. |
| `test_cpe23` | CPE 2.3 formatted strings are parsed. |
| `test_without_version_ignored` | Banners without a version are not correlated (avoids false matches). |
| `test_confidence_levels` | Confirmed / likely / possible confidence is assigned correctly. |
| `test_nuclei_only_cve_fetched_and_scored` | A CVE named only by Nuclei is fetched and scored. |
| `test_ranking_confirmed_first_then_risk` | Results are ranked confirmed-first, then by risk score. |
| `test_rerun_replaces` | Re-running correlation replaces prior rows. |
| `test_unfinished_scan_refused` | Correlating an unfinished scan is refused. |
| `test_unknown_scan` | An unknown scan id is handled. |

### test_risk.py - S0-S3 timeline & risk score - 14 tests

| Test | What it verifies |
|---|---|
| `test_only_published_is_s0` | A CVE that is only published maps to stage S0. |
| `test_all_stages` | Stages S0-S3 are assigned correctly across evidence. |
| `test_kev_without_public_exploit_is_s2` | A CVE in KEV without a public exploit maps to S2. |
| `test_metasploit_date_is_fallback` | The Metasploit date is used as a fallback timeline date. |
| `test_exploitdb_date_preferred_over_metasploit` | The Exploit-DB date is preferred over the Metasploit date. |
| `test_exploit_before_publication` | An exploit dated before publication is handled. |
| `test_nothing_known_is_zero_low` | With no evidence, the score is 0 and the band is LOW. |
| `test_worst_case_is_100_critical` | The worst case scores 100 and bands as CRITICAL. |
| `test_every_component_has_a_reason` | Every score component carries a human-readable reason. |
| `test_high_cvss_alone_is_medium` | A high CVSS on its own lands in the MEDIUM band. |
| `test_kev_and_high_epss_beats_higher_cvss` | KEV plus high EPSS outranks a higher raw CVSS. |
| `test_unreliable_exploit_gets_no_reliability_points` | An unreliable exploit earns no reliability bonus. |
| `test_bands` | Score-to-band thresholds are correct. |
| `test_rebuild_writes_one_row_per_cve` | A rebuild writes exactly one analysis row per CVE. |

### test_nvd_client.py - NVD collector - 15 tests

| Test | What it verifies |
|---|---|
| `test_splits_long_range_into_chunks` | A long date range is split into ≤120-day windows. |
| `test_short_range_is_one_window` | A short range is a single window. |
| `test_v31_fields` | CVSS v3.1 fields are parsed. |
| `test_v2_severity_read_from_outside_cvss_data` | v2 severity is read from the correct location. |
| `test_no_metrics_gives_none` | A CVE with no CVSS metrics yields `None`. |
| `test_follows_pages` | API pagination is followed. |
| `test_retries_then_succeeds` | A transient failure is retried then succeeds. |
| `test_gives_up_after_max_retries` | The client gives up after the maximum retries. |
| `test_bad_request_fails_immediately` | A 4xx response fails fast without pointless retries. |
| `test_sync_saves_and_updates_without_duplicates` | Sync inserts and updates without creating duplicates. |
| `test_valid_cve_ids` | The valid CVE id format is accepted. |
| `test_one_request_per_id_with_cveid_param` | Fetch-by-id issues one request per id. |
| `test_unknown_and_failing_ids_are_skipped_and_reported` | Unknown / failing ids are skipped and reported. |
| `test_missing_kev_ids` | KEV CVEs missing from the local store are found. |
| `test_sync_ids_saves` | Fetch-by-id results are saved. |

### test_kev_client.py - CISA KEV collector - 9 tests

| Test | What it verifies |
|---|---|
| `test_fields` | KEV entry fields are parsed. |
| `test_unknown_ransomware_is_zero` | An unknown ransomware-use flag is treated as zero. |
| `test_missing_cwes` | Entries without CWEs are handled. |
| `test_saves_entries` | Entries are persisted. |
| `test_second_sync_replaces_old_list` | A second sync replaces the old KEV list. |
| `test_empty_feed_does_not_wipe_table` | An empty feed does not wipe stored data. |
| `test_duplicate_in_feed_is_ignored` | Duplicate entries in the feed are ignored. |
| `test_retries_network_error` | A network error is retried. |
| `test_gives_up_after_max_retries` | The client gives up after the maximum retries. |

### test_epss_client.py - EPSS collector - 9 tests

| Test | What it verifies |
|---|---|
| `test_metadata` | The EPSS metadata line is parsed. |
| `test_rows` | EPSS score rows are parsed. |
| `test_broken_line_skipped` | A malformed CSV line is skipped. |
| `test_wrong_columns_rejected` | An unexpected column layout is rejected. |
| `test_saves_scores` | Scores are persisted. |
| `test_empty_file_does_not_wipe_table` | An empty download does not erase existing data. |
| `test_not_gzip_raises` | A non-gzip payload raises. |
| `test_retries_then_succeeds` | A transient failure is retried then succeeds. |
| `test_gives_up_after_max_retries` | The client gives up after the maximum retries. |

### test_exploit_client.py - Exploit evidence (Exploit-DB, Metasploit) - 7 tests

| Test | What it verifies |
|---|---|
| `test_find_cves` | CVE ids are extracted from exploit records. |
| `test_exploitdb_rows` | Exploit-DB rows are parsed. |
| `test_metasploit_rows` | Metasploit module rows are parsed. |
| `test_missing_file_raises` | A missing source file raises. |
| `test_sync_both_sources` | Both Exploit-DB and Metasploit are synced. |
| `test_resync_does_not_duplicate` | A re-sync does not duplicate rows. |
| `test_missing_source_keeps_old_rows` | A missing source keeps previously stored rows. |

### test_app.py - Flask dashboard & bind guard - 15 tests

| Test | What it verifies |
|---|---|
| `test_dashboard` | The Overview page loads and shows headline statistics. |
| `test_cve_list_and_filters` | The Intelligence list renders and its filter chips work. |
| `test_bad_query_values_do_not_crash` | Malformed query-string values are handled without error. |
| `test_cve_detail_shows_timeline_and_reasons` | The CVE detail page shows stage evidence and the score breakdown. |
| `test_cve_detail_lowercase_id` | A lower-case CVE id still resolves. |
| `test_html_is_escaped` | User-visible values are HTML-escaped (cross-site-scripting safe). |
| `test_unknown_or_invalid_cve_is_404` | An unknown or invalid CVE id returns HTTP 404. |
| `test_scans` | Scan routes redirect and serve the report, recon and VAPT views correctly. |
| `test_no_scan_launching_endpoint` | The dashboard exposes no endpoint that can launch a scan (read-only). |
| `test_cve_list_links_each_row_to_nvd` | Each Intelligence row links to NVD in a new tab (`noopener noreferrer`) and keeps the local CVE link. |
| `test_loopback_always_allowed` | Binding the server to loopback is always permitted. |
| `test_lab_address_allowed` | Binding to the lab host-only address is permitted. |
| `test_all_interfaces_refused` | Binding to all interfaces (0.0.0.0) is refused. |
| `test_outside_lab_refused` | Binding to an address outside the lab is refused. |
| `test_no_lab_configured_refuses_non_loopback` | With no lab set, only loopback binding is allowed. |

### test_db.py - Database layer - 3 tests

| Test | What it verifies |
|---|---|
| `test_cves_table_exists` | The schema creates the `cves` table. |
| `test_init_db_twice_does_not_crash` | `init_db` is idempotent (safe to run twice). |
| `test_rows_readable_by_column_name` | Rows are accessible by column name (`sqlite3.Row`). |

### test_config.py - Configuration - 4 tests

| Test | What it verifies |
|---|---|
| `test_db_path_is_inside_data_dir` | The database path resolves inside the data directory. |
| `test_data_dir_exists` | The data directory exists / is created. |
| `test_delay_with_and_without_key` | The API delay differs with and without an NVD API key. |
| `test_max_window_days_is_120` | The NVD query window is capped at 120 days. |

### test_report.py - PDF assessment report - 11 tests

| Test | What it verifies |
|---|---|
| `test_gather_tiers_and_counts` | Findings are grouped into the correct tiers with correct counts. |
| `test_build_report_writes_valid_pdf` | A valid PDF file is produced. |
| `test_build_report_default_path` | The default output path is used when none is given. |
| `test_report_bytes_in_memory` | The report can be produced as in-memory bytes (for streaming). |
| `test_latest_scan_when_none` | With no scan id, the latest scan is used. |
| `test_unknown_scan_raises` | An unknown scan id raises. |
| `test_no_scans_returns_none` | With no scans at all, the builder returns `None`. |
| `test_report_pdf_route` | The PDF download route returns a PDF. |
| `test_report_pdf_latest` | The latest-scan PDF route works. |
| `test_report_pdf_unknown_scan_404` | An unknown scan id returns HTTP 404. |
| `test_report_page_has_download_link` | The report page shows a PDF download link. |

### test_timeline_analytics.py - Exploitation time-gap analysis (Feature 1) - 10 tests

| Test | What it verifies |
|---|---|
| `test_normal_gaps_from_example` | Publication→exploit→KEV gaps are computed correctly. |
| `test_missing_dates_are_unknown_not_zero` | A missing date is "Unknown", never counted as 0. |
| `test_same_day` | A same-day event is a gap of 0. |
| `test_exploit_before_publication_is_negative` | Exploit evidence before publication gives a negative gap. |
| `test_kev_without_exploit_leaves_exploit_gaps_unknown` | No exploit evidence leaves the exploit gaps Unknown. |
| `test_ransomware_is_flag_only_no_date_invented` | The ransomware stage is a flag; no date is invented. |
| `test_kev_source_names_the_listing_not_exploitation` | The KEV date is labelled as the listing date, not first exploitation. |
| `test_analyse_cve` | Per-CVE analysis returns the expected structure. |
| `test_summary_stats_and_examples` | Summary statistics (count/median/mean/min/max) and examples are correct. |
| `test_empty_bucket_reports_no_data` | An interval with no data reports "no data", not a zero. |

### test_epss_history.py - Historical EPSS monitoring (Feature 2) - 12 tests

| Test | What it verifies |
|---|---|
| `test_snapshot_copies_epss_and_prevents_duplicates` | A snapshot stores EPSS and never duplicates `(cve, date)`. |
| `test_record_returns_false_on_duplicate` | Recording a duplicate observation is a no-op. |
| `test_history_sorted_oldest_first` | History is returned oldest-first. |
| `test_trend_windows_and_direction` | 7/14/30-day change and direction are computed correctly. |
| `test_insufficient_history_is_none_not_zero` | Too little history yields `None`, not a fabricated 0. |
| `test_stable_when_change_tiny` | A tiny change is classified "stable" per the configured band. |
| `test_no_history_returns_none` | A CVE with no history returns `None`. |
| `test_rising_lists_biggest_increases` | The risers list surfaces the biggest increases. |
| `test_parse_time_series` | The FIRST API time-series response is parsed. |
| `test_rate_limit_then_raises` | A 429 rate limit raises an API error rather than inventing data. |
| `test_invalid_json_raises` | An invalid API response raises. |
| `test_backfill_skips_failing_cve` | A failing CVE is skipped during backfill, not faked. |

### test_remediation.py - Remediation management (Feature 3) - 12 tests

| Test | What it verifies |
|---|---|
| `test_open_creates_item_and_history` | Opening an item creates it and an initial history entry. |
| `test_open_is_idempotent` | Opening twice does not create duplicates. |
| `test_status_change_records_history` | Each status change is recorded in the history trail. |
| `test_invalid_status_rejected` | An invalid status raises `ValueError`. |
| `test_all_configured_statuses_accepted` | Every configured status is accepted. |
| `test_set_status_creates_item_if_missing` | Setting status on a new finding creates the item. |
| `test_resolution_is_explicit_not_automatic` | A finding is never auto-resolved; resolution is explicit. |
| `test_summary_counts_all_statuses` | The summary includes every status, even at zero. |
| `test_priority_from_risk_and_confidence` | Priority maps from risk band and drops a level for low confidence. |
| `test_refs_include_authoritative_links_only` | Advisory refs include NVD and CISA KEV links. |
| `test_refs_do_not_fabricate_patch_versions` | No specific patch version is fabricated. |
| `test_refs_without_kev` | A non-KEV CVE still returns NVD references. |

### test_assets.py - Asset inventory (Feature 4) - 8 tests

| Test | What it verifies |
|---|---|
| `test_level_names_resolve` | Named criticality/exposure levels resolve to 0-100 values. |
| `test_out_of_range_rejected` | Out-of-range values are rejected. |
| `test_unknown_level_rejected` | An unknown level name is rejected. |
| `test_upsert_creates_and_updates` | Upsert creates an asset and updates it without losing fields. |
| `test_upsert_requires_ip` | An upsert without an IP is rejected. |
| `test_resolve_asset_defaults_when_unknown` | An unknown asset falls back to documented defaults. |
| `test_discover_from_scan_creates_unreviewed_stubs` | Discovery creates unreviewed asset stubs from a scan. |
| `test_discover_preserves_reviewed_values` | Discovery never overwrites analyst-reviewed values. |

### test_asset_risk.py - Asset-aware risk scoring (Feature 4) - 10 tests

| Test | What it verifies |
|---|---|
| `test_spec_example` | The worked example (85/100/90/80 → 87.5) is reproduced exactly. |
| `test_boundaries_stay_in_range` | The contextual score stays within 0-100 at the boundaries. |
| `test_missing_global_risk_treated_as_zero` | A missing global risk is treated as 0, not skipped. |
| `test_components_sum_to_score` | The factor contributions sum to the final score. |
| `test_weights_sum_to_one` | The configured contextual weights sum to 1.0. |
| `test_known_asset_changes_score_vs_default` | A reviewed asset changes the score versus defaults. |
| `test_unknown_asset_uses_flagged_defaults` | An unknown asset uses flagged default values. |
| `test_low_confidence_scores_below_confirmed` | A low-confidence match scores below a confirmed one. |
| `test_rebuild_persists_one_row_per_match` | A rebuild persists one row per finding (no duplicates). |
| `test_compare_returns_deltas` | The comparison returns global-to-contextual deltas. |

### test_benchmark.py - Ranking benchmark - 4 tests

| Test | What it verifies |
|---|---|
| `test_rankings_have_all_three_scores` | Each finding carries CVSS, global and contextual ranks. |
| `test_rankings_can_differ` | CVSS and VulnChronix rankings can differ (exploit/KEV lifts a lower-CVSS CVE). |
| `test_compare_reports_agreement_metrics` | Overlap and Spearman agreement metrics are reported. |
| `test_spearman_none_when_too_few` | Spearman is `None` when there are too few items. |

### test_dashboard_features.py - Dashboard views for the new features - 12 tests

| Test | What it verifies |
|---|---|
| `test_timeline_analytics_view` | The time-gap analysis page renders. |
| `test_epss_trends_view` | The EPSS trends page renders with the EPSS-meaning disclaimer. |
| `test_epss_trend_lookup` | A per-CVE EPSS trend lookup renders. |
| `test_assets_view_and_detail` | The asset inventory and asset detail pages render. |
| `test_unknown_asset_404` | An unknown asset returns HTTP 404. |
| `test_remediation_view` | The remediation page renders and states findings are never auto-resolved. |
| `test_benchmark_view` | The benchmark page renders. |
| `test_still_no_scan_launching_endpoint` | The new views add no endpoint that can launch a scan (still read-only). |
| `test_epss_rising_window_is_configurable` | The EPSS risers window follows `?window=`, and an invalid value falls back to the default. |
| `test_single_asset_opens_its_page` | With only one asset, `/assets` goes straight to its page, which links back to the full list (`/assets?all=1`). |
| `test_sidebar_groups` | The sidebar no longer has an "Intelligence sources" group; OWASP Top 10 sits under Analytics. |
| `test_recon_links_to_scan_list` | The Recon page links to the list of all scans. |

### test_sources.py - Multi-source collector - 27 tests

| Test | What it verifies |
|---|---|
| `test_parse_cwe_reads_weaknesses_parents_and_capec_links` | The MITRE CWE file (zipped) gives weakness names, groupings, research-view parent links and CAPEC links. |
| `test_owasp_categories_come_from_the_mitre_views` | OWASP 2021 and 2025 categories and members are read from MITRE's OWASP views; other groupings are ignored. |
| `test_closure_maps_children_through_the_nearest_listed_parent` | A CWE not listed by OWASP is mapped through its nearest listed parent; unrelated CWEs get no category. |
| `test_parse_capec_skips_deprecated` | CAPEC parsing keeps severity and likelihood and drops deprecated patterns. |
| `test_rejects_entity_declarations_and_bad_xml` | XML declaring entities, and malformed XML, are refused (XML attack protection). |
| `test_sync_stores_catalogues_and_links_cves_to_owasp` | A full MITRE sync stores the catalogues and links a CVE to OWASP and CAPEC through its CWE. |
| `test_nvd_parse_keeps_real_cwes_only` | NVD CWE ids are captured; placeholders such as `NVD-CWE-Other` are skipped. |
| `test_save_cves_replaces_nvd_links_but_keeps_other_sources` | Re-saving a CVE replaces NVD's CWE links without touching other sources' links. |
| `test_kev_cwes_are_linked` | KEV CWE ids are linked to CVEs; re-running does not duplicate them. |
| `test_parse_skips_withdrawn_and_keeps_missing_fix_as_null` | Withdrawn GitHub advisories are skipped; a missing fix stays empty, never invented. |
| `test_sync_stores_rows_sends_token_and_skips_recent_lookups` | GitHub results are stored, the token is sent as a header, and a recently checked CVE is not asked again. |
| `test_rate_limit_stops_cleanly_as_partial` | An exhausted GitHub rate limit stops the run cleanly with status `partial`. |
| `test_parse_packages_git_fixes_and_cpe_ranges` | OSV package ranges, fixing commits and CPE fixed versions are all extracted. |
| `test_404_is_recorded_as_checked_with_nothing_found` | A CVE unknown to OSV is recorded as checked with nothing found. |
| `test_complete_run_reports_ok_and_limit_reports_what_is_left` | A capped run reports how many CVEs are left; a complete run reports `ok`. |
| `test_server_errors_are_retried` | A temporary server error (503) is retried. |
| `test_without_a_token_the_source_is_skipped_not_faked` | Without `OPENCVE_TOKEN`, OpenCVE is skipped and no request is made. |
| `test_parse_vendor_products_and_cwes` | OpenCVE vendors, products and CWEs are parsed. |
| `test_sync_uses_bearer_token_and_stores_record` | The OpenCVE token is sent as a Bearer header and the record is stored. |
| `test_rejected_token_is_reported_as_error` | A rejected OpenCVE token is reported as an error. |
| `test_one_failing_source_does_not_stop_the_others` | One failing source is recorded as `error` and the collector carries on. |
| `test_target_cves_puts_scan_matches_first` | Per-CVE sources ask about lab scan matches first. |
| `test_standalone_run_is_recorded` | A source run from its own command is recorded in the source status table. |
| `test_standalone_failure_is_recorded_and_still_raised` | A failed standalone run is recorded as `error` and the error is still raised. |
| `test_status_write_problem_never_breaks_the_command` | If the status cannot be saved, the command itself still succeeds. |
| `test_kev_command_records_its_run` | `kev_client.py` records its catalogue version and entry count. |
| `test_credentials_report_only_yes_or_no` | Credential status shows only set / not set, never the value. |

### test_api.py - API keys, REST API and new pages - 19 tests

| Test | What it verifies |
|---|---|
| `test_only_a_hash_is_stored` | A key is `vcx_` plus random text; only its SHA-256 hash and a short prefix are stored. |
| `test_keys_are_unique_and_need_a_name` | Keys are unique and a name is required. |
| `test_verify_counts_use_and_revoke_blocks` | A valid key is accepted and counted; wrong keys are refused; a revoked key stops working. |
| `test_environment_hashes_for_hosted_servers` | Key hashes from `VULNCHRONIX_API_KEY_HASHES` are accepted; malformed entries are ignored. |
| `test_health_needs_no_key` | `/api/v1/health` answers without a key. |
| `test_every_data_endpoint_needs_a_key` | Every data endpoint returns 401 without a key or with a wrong key, and 200 with a valid one. |
| `test_bearer_header_works_and_key_in_url_is_refused` | `Authorization: Bearer` works; a key in the URL is refused. |
| `test_revoked_key_is_refused` | A revoked key gets 401. |
| `test_api_is_read_only` | POST, PUT, DELETE and PATCH return 405; there is no scan-launching API route. |
| `test_cve_detail_includes_the_new_sources` | A CVE's API record includes risk, KEV, OWASP, CWE names and fixed versions. |
| `test_cve_errors_are_json` | Invalid and unknown CVE ids and unknown endpoints return JSON errors. |
| `test_list_filters_and_bounded_paging` | List filters (KEV, OWASP) work and page size is capped; bad page values do not crash. |
| `test_rate_limit` | Requests over the per-minute limit get 429. |
| `test_sources_never_expose_secret_values` | The sources endpoint never contains a token value. |
| `test_new_pages_render` | The OWASP page renders, including with an invalid edition. |
| `test_removed_pages_are_gone` | The removed Data sources and API access pages return 404 and are not in the sidebar; the JSON API still works. |
| `test_pages_offer_no_key_or_scan_forms` | The OWASP page contains no forms (keys and scans stay CLI-only). |
| `test_cve_page_shows_owasp_cwe_and_fix` | The CVE page shows the OWASP category, CWE, fixed version and advisory id. |
| `test_intelligence_owasp_filter` | The Intelligence list filters by OWASP category. |

### test_auth.py - Sign-in, sessions and roles - 43 tests

| Test | What it verifies |
|---|---|
| `test_hash_format_and_settings` | Passwords are stored as `scrypt$16384$8$1$<salt>$<hash>` with a 16-byte salt and never as plain text. |
| `test_same_password_gets_a_different_salt` | Hashing the same password twice gives two different hashes. |
| `test_verify` | The right password verifies; a wrong password, a garbage value or another algorithm does not. |
| `test_compare_is_constant_time` | The hash comparison uses `hmac.compare_digest` (no timing leak). |
| `test_file_holds_only_the_agreed_fields_and_no_password` | The user file holds only username, hash, role, password version and dates, never the password, and is readable by the owner only (mode 600). Usernames are stored in lower case. |
| `test_rules` | Usernames must be 3-32 plain characters; passwords at least 8 characters; role admin or analyst; names are unique regardless of case. |
| `test_first_admin_only_once` | The first-admin step can run only once. |
| `test_set_password_bumps_pwv` | Changing a password raises its version number and the new password works. |
| `test_cannot_delete_self` | An admin cannot delete their own account. |
| `test_last_admin_cannot_be_deleted` | The last admin cannot be deleted; with a second admin, one can be removed. |
| `test_success_sets_last_login` | A successful sign-in records the last-login time. |
| `test_wrong_user_and_wrong_password_say_the_same_thing` | A wrong username and a wrong password give the same message, so names cannot be guessed. |
| `test_five_wrong_passwords_lock_for_60_seconds` | Five wrong passwords lock the account for 60 seconds, even against the right password; a success before that resets the count. |
| `test_unknown_usernames_lock_the_same_way` | Unknown usernames lock the same way, so the lock message reveals nothing. |
| `test_claims` | The session token carries username, role and password version, and lasts 8 hours. |
| `test_valid_token` | A valid token identifies the user. |
| `test_expired_token_is_refused` | An expired token is refused. |
| `test_wrong_secret_or_tampered_or_none_alg_is_refused` | Tokens signed with another key, edited, using the unsigned `none` algorithm, or empty are refused. |
| `test_password_change_revokes_old_tokens` | Changing a password makes older tokens invalid. |
| `test_deleted_user_token_is_refused` | A deleted user's token stops working. |
| `test_secret_is_made_once_and_kept_private` | The signing key is created once, reused after, 64 characters long, and owner-readable only. |
| `test_everything_goes_to_setup_until_an_admin_exists` | Until an admin exists, every page sends you to `/setup`. |
| `test_setup_creates_the_first_admin_and_signs_in` | Setup creates the first admin and signs them in; after that it is closed and cannot add another admin. |
| `test_remote_setup_needs_the_setup_token` | Setup from another machine is off unless a setup token is set, and then needs the correct token. |
| `test_login_success_sets_a_strict_httponly_cookie` | Signing in sets a session cookie marked `HttpOnly` and `SameSite=Strict`. |
| `test_login_failure_same_message_and_no_cookie` | A failed sign-in returns 401 with the same message for either mistake and sets no cookie. |
| `test_lockout_through_the_page` | The lockout also works through the sign-in page. |
| `test_pages_redirect_to_login_with_safe_next` | A signed-out visit goes to sign-in and returns to the requested page (with its filters) afterwards. |
| `test_next_cannot_leave_the_app` | The return address cannot point to another site, `javascript:`, an unknown page or `/logout` (open-redirect check). |
| `test_api_without_sign_in_or_key_is_401_json` | The JSON API without a key or sign-in answers 401 in JSON. |
| `test_json_request_without_sign_in_is_401_json` | A JSON request to a page while signed out gets a 401 JSON error, not a redirect. |
| `test_expired_cookie_sends_you_to_login` | An expired session cookie sends you back to sign-in. |
| `test_logout_is_post_only_and_clears_the_cookie` | Sign-out works only by POST and clears the cookie. |
| `test_analyst_gets_403_on_users` | An analyst gets 403 on user management and cannot add, delete or reset users. |
| `test_admin_adds_resets_and_deletes` | An admin can add, reset and delete users. |
| `test_admin_cannot_delete_self_through_the_page` | An admin cannot delete their own account through the page (400). |
| `test_reset_by_admin_ends_the_users_sessions` | When an admin resets a user's password, that user is signed out at once. |
| `test_change_needs_the_current_password` | Changing your password needs the current one. |
| `test_change_ends_other_sessions_but_keeps_this_one` | Changing your password signs out your other sessions but keeps the current one. |
| `test_short_new_password_is_refused` | A new password under 8 characters is refused. |
| `test_post_without_or_with_foreign_origin_is_403` | A form POST with no `Origin` or another site's `Origin` is refused (403). |
| `test_cross_site_admin_action_is_refused_even_when_signed_in` | Another site cannot add a user through a signed-in admin's browser (cross-site request forgery check). |
| `test_same_origin_post_is_allowed` | A POST from the dashboard itself is allowed. |

### test_admin_restore.py - Restoring the admin after a hosted redeploy - 14 tests

The hosted copy runs on a server whose disk is wiped on each deploy, so the user file is lost.
When it is empty, the app recreates one admin from the `VULNCHRONIX_ADMIN_USER` and
`VULNCHRONIX_ADMIN_HASH` settings. These tests cover that step.

| Test | What it verifies |
|---|---|
| `test_restores_admin_into_empty_store` | With an empty user file, the admin is recreated with the given hash and the password works. |
| `test_restored_admin_can_sign_in` | The restored admin can sign in. |
| `test_does_nothing_when_users_exist` | If any user exists, nothing is changed. |
| `test_runs_once_per_empty_store` | Running it twice adds only one admin. |
| `test_nothing_set_does_nothing` | With neither setting present, nothing happens. |
| `test_only_one_setting_is_refused_with_warning` | With only one of the two settings, nothing is created and a warning is printed. |
| `test_plain_password_instead_of_hash_is_refused` | A plain password put where the hash belongs is refused with a warning. |
| `test_malformed_hash_is_refused` | Malformed hashes (wrong field count, algorithm, number or salt) are refused. |
| `test_bad_username_is_refused` | An invalid username is refused. |
| `test_hash_never_printed` | The hash is never printed to the console or logs. |
| `test_app_start_restores_admin_and_skips_setup` | When the app starts with the settings, setup is skipped and the admin can sign in. |
| `test_app_start_without_settings_still_shows_setup` | Without the settings, the first-run setup page still appears. |
| `test_prints_a_hash_that_verifies` | `python auth.py hash-password` prints a hash that verifies against the typed password. |
| `test_mismatch_and_short_password_fail` | The command fails if the two typed passwords differ or are too short. |

### test_recon_closed.py - Ports closed since the previous scan - 8 tests

The Recon page lists ports that were open in the previous successful scan of the same
target but are missing now. This is worked out when the page loads and is never stored.

| Test | What it verifies |
|---|---|
| `test_port_missing_since_previous_scan_is_closed` | A port open in the previous scan but missing now is shown as closed, naming that scan. |
| `test_skips_failed_scan_and_other_target` | Failed scans and scans of other targets are not used for the comparison. |
| `test_first_scan_of_target_has_no_closed_rows_or_note` | A target's first scan shows no closed ports and no comparison note. |
| `test_nothing_closed_shows_note_but_no_closed_rows` | When nothing closed, the note names the scan compared against but no closed rows appear. |
| `test_open_ports_tile_counts_open_only` | The "Open ports" tile counts open ports only. |
| `test_latest_recon_page_uses_latest_scan` | `/recon` compares the latest scan with the one before it. |
| `test_missing_scan_still_404` | An unknown scan id still returns 404. |
| `test_closed_ports_are_not_stored` | Viewing the page writes nothing to the database. |

## 7. Live end-to-end testing (lab)

Beyond the automated suite, the complete pipeline (recon → VAPT → correlation) was run
against the authorised lab target, Metasploitable 2, over the isolated host-only network.

| Measure | Scan 2 | Scan 3 |
|---|---|---|
| Open services (Nmap) | 23 | 23 |
| Web fingerprints (WhatWeb) | - | 15 |
| VAPT findings | 38 | 38 |
| Correlated CVEs | 580 | 602 |
| Confirmed (Nuclei-verified) | 3 | 2 |

Scan 3 confirmed **CVE-2012-1823** (PHP-CGI remote code execution, port 80) and
**CVE-2004-2687** (distcc remote code execution, port 3632).

Scan 3 reported two confirmed CVEs against scan 2's three. The difference is the vsftpd
backdoor, **CVE-2011-2523**, on port 6200: that backdoor port is stateful and only opens
once the FTP banner is tripped, so it was not listening at scan time. This is expected
behaviour and illustrates an important property of the tool - a "confirmed" result is
evidence captured at the moment of the scan, not a permanent property of the target.

## 8. Conclusion

All 306 automated tests pass, covering data collection, risk scoring, the exploitation
timeline, reconnaissance, VAPT, correlation and the Flask dashboard, together with the
five advanced features (time-gap analysis, historical EPSS monitoring, remediation
management, asset-aware risk scoring and the ranking benchmark), the multi-source collector, the key-protected read-only API, the dashboard sign-in with
admin and analyst roles, and the safety controls
that confine scanning to the authorised lab. The new tests specifically verify the
honesty rules - missing dates reported as "Unknown" not 0, EPSS values never invented,
no patch versions fabricated, and findings never auto-resolved. The pipeline has also
been verified live against Metasploitable 2. On the evidence of both the automated suite
and the live runs, VulnChronix behaves correctly and safely for its intended use.
