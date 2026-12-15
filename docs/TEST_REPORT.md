# VulnChronix – Unit Test Report

- Date: 2026-12-15 21:38
- Command: `python -m unittest -v` (project root)
- Python: 3.14.10
- Result: **92 tests, 92 passed, 0 failed, 0 errors**

## Full output

```
test_data_dir_exists (tests.test_config.TestConfig.test_data_dir_exists) ... ok
test_db_path_is_inside_data_dir (tests.test_config.TestConfig.test_db_path_is_inside_data_dir) ... ok
test_delay_with_and_without_key (tests.test_config.TestConfig.test_delay_with_and_without_key) ... ok
test_max_window_days_is_120 (tests.test_config.TestConfig.test_max_window_days_is_120) ... ok
test_cves_table_exists (tests.test_db.TestDb.test_cves_table_exists) ... ok
test_init_db_twice_does_not_crash (tests.test_db.TestDb.test_init_db_twice_does_not_crash) ... ok
test_rows_readable_by_column_name (tests.test_db.TestDb.test_rows_readable_by_column_name) ... ok
test_broken_line_skipped (tests.test_epss_client.TestParse.test_broken_line_skipped) ... ok
test_metadata (tests.test_epss_client.TestParse.test_metadata) ... ok
test_rows (tests.test_epss_client.TestParse.test_rows) ... ok
test_wrong_columns_rejected (tests.test_epss_client.TestParse.test_wrong_columns_rejected) ... ok
test_empty_file_does_not_wipe_table (tests.test_epss_client.TestSync.test_empty_file_does_not_wipe_table) ... ok
test_gives_up_after_max_retries (tests.test_epss_client.TestSync.test_gives_up_after_max_retries) ... ok
test_not_gzip_raises (tests.test_epss_client.TestSync.test_not_gzip_raises) ... ok
test_retries_then_succeeds (tests.test_epss_client.TestSync.test_retries_then_succeeds) ... ok
test_saves_scores (tests.test_epss_client.TestSync.test_saves_scores) ... ok
test_exploitdb_rows (tests.test_exploit_client.TestParsers.test_exploitdb_rows) ... ok
test_find_cves (tests.test_exploit_client.TestParsers.test_find_cves) ... ok
test_metasploit_rows (tests.test_exploit_client.TestParsers.test_metasploit_rows) ... ok
test_missing_file_raises (tests.test_exploit_client.TestParsers.test_missing_file_raises) ... ok
test_missing_source_keeps_old_rows (tests.test_exploit_client.TestSync.test_missing_source_keeps_old_rows) ... ok
test_resync_does_not_duplicate (tests.test_exploit_client.TestSync.test_resync_does_not_duplicate) ... ok
test_sync_both_sources (tests.test_exploit_client.TestSync.test_sync_both_sources) ... ok
test_fields (tests.test_kev_client.TestParseEntry.test_fields) ... ok
test_missing_cwes (tests.test_kev_client.TestParseEntry.test_missing_cwes) ... ok
test_unknown_ransomware_is_zero (tests.test_kev_client.TestParseEntry.test_unknown_ransomware_is_zero) ... ok
test_duplicate_in_feed_is_ignored (tests.test_kev_client.TestSync.test_duplicate_in_feed_is_ignored) ... ok
test_empty_feed_does_not_wipe_table (tests.test_kev_client.TestSync.test_empty_feed_does_not_wipe_table) ... ok
test_gives_up_after_max_retries (tests.test_kev_client.TestSync.test_gives_up_after_max_retries) ... ok
test_retries_network_error (tests.test_kev_client.TestSync.test_retries_network_error) ... ok
test_saves_entries (tests.test_kev_client.TestSync.test_saves_entries) ... ok
test_second_sync_replaces_old_list (tests.test_kev_client.TestSync.test_second_sync_replaces_old_list) ... ok
test_short_range_is_one_window (tests.test_nvd_client.TestBuildWindows.test_short_range_is_one_window) ... ok
test_splits_long_range_into_chunks (tests.test_nvd_client.TestBuildWindows.test_splits_long_range_into_chunks) ... ok
test_bad_request_fails_immediately (tests.test_nvd_client.TestFetch.test_bad_request_fails_immediately) ... ok
test_follows_pages (tests.test_nvd_client.TestFetch.test_follows_pages) ... ok
test_gives_up_after_max_retries (tests.test_nvd_client.TestFetch.test_gives_up_after_max_retries) ... ok
test_retries_then_succeeds (tests.test_nvd_client.TestFetch.test_retries_then_succeeds) ... ok
test_missing_kev_ids (tests.test_nvd_client.TestFetchByIds.test_missing_kev_ids) ... ok
test_one_request_per_id_with_cveid_param (tests.test_nvd_client.TestFetchByIds.test_one_request_per_id_with_cveid_param) ... ok
test_sync_ids_saves (tests.test_nvd_client.TestFetchByIds.test_sync_ids_saves) ... ok
test_unknown_and_failing_ids_are_skipped_and_reported (tests.test_nvd_client.TestFetchByIds.test_unknown_and_failing_ids_are_skipped_and_reported) ... ok
test_valid_cve_ids (tests.test_nvd_client.TestFetchByIds.test_valid_cve_ids) ... ok
test_no_metrics_gives_none (tests.test_nvd_client.TestParseCve.test_no_metrics_gives_none) ... ok
test_v2_severity_read_from_outside_cvss_data (tests.test_nvd_client.TestParseCve.test_v2_severity_read_from_outside_cvss_data) ... ok
test_v31_fields (tests.test_nvd_client.TestParseCve.test_v31_fields) ... ok
test_sync_saves_and_updates_without_duplicates (tests.test_nvd_client.TestSave.test_sync_saves_and_updates_without_duplicates) ... ok
test_bad_xml_raises (tests.test_recon.TestParsers.test_bad_xml_raises) ... ok
test_http_urls (tests.test_recon.TestParsers.test_http_urls) ... ok
test_nmap_command_has_no_shell (tests.test_recon.TestParsers.test_nmap_command_has_no_shell) ... ok
test_nmap_open_ports_only (tests.test_recon.TestParsers.test_nmap_open_ports_only) ... ok
test_whatweb_json (tests.test_recon.TestParsers.test_whatweb_json) ... ok
test_whatweb_one_object_per_line (tests.test_recon.TestParsers.test_whatweb_one_object_per_line) ... ok
test_full_scan_stored (tests.test_recon.TestRunRecon.test_full_scan_stored) ... ok
test_nmap_failure_marks_scan_failed (tests.test_recon.TestRunRecon.test_nmap_failure_marks_scan_failed) ... ok
test_no_lab_configured_never_runs_a_tool (tests.test_recon.TestRunRecon.test_no_lab_configured_never_runs_a_tool) ... ok
test_out_of_scope_never_runs_a_tool (tests.test_recon.TestRunRecon.test_out_of_scope_never_runs_a_tool) ... ok
test_whatweb_skipped_option (tests.test_recon.TestRunRecon.test_whatweb_skipped_option) ... ok
test_rebuild_writes_one_row_per_cve (tests.test_risk.TestRebuild.test_rebuild_writes_one_row_per_cve) ... ok
test_bands (tests.test_risk.TestRiskScore.test_bands) ... ok
test_every_component_has_a_reason (tests.test_risk.TestRiskScore.test_every_component_has_a_reason) ... ok
test_high_cvss_alone_is_medium (tests.test_risk.TestRiskScore.test_high_cvss_alone_is_medium) ... ok
test_kev_and_high_epss_beats_higher_cvss (tests.test_risk.TestRiskScore.test_kev_and_high_epss_beats_higher_cvss) ... ok
test_nothing_known_is_zero_low (tests.test_risk.TestRiskScore.test_nothing_known_is_zero_low) ... ok
test_unreliable_exploit_gets_no_reliability_points (tests.test_risk.TestRiskScore.test_unreliable_exploit_gets_no_reliability_points) ... ok
test_worst_case_is_100_critical (tests.test_risk.TestRiskScore.test_worst_case_is_100_critical) ... ok
test_all_stages (tests.test_risk.TestTimeline.test_all_stages) ... ok
test_exploit_before_publication (tests.test_risk.TestTimeline.test_exploit_before_publication) ... ok
test_exploitdb_date_preferred_over_metasploit (tests.test_risk.TestTimeline.test_exploitdb_date_preferred_over_metasploit) ... ok
test_kev_without_public_exploit_is_s2 (tests.test_risk.TestTimeline.test_kev_without_public_exploit_is_s2) ... ok
test_metasploit_date_is_fallback (tests.test_risk.TestTimeline.test_metasploit_date_is_fallback) ... ok
test_only_published_is_s0 (tests.test_risk.TestTimeline.test_only_published_is_s0) ... ok
test_check_host_rejects_network (tests.test_scope.TestScope.test_check_host_rejects_network) ... ok
test_empty_lab_refuses_everything (tests.test_scope.TestScope.test_empty_lab_refuses_everything) ... ok
test_host_inside_lab_allowed (tests.test_scope.TestScope.test_host_inside_lab_allowed) ... ok
test_hostnames_refused (tests.test_scope.TestScope.test_hostnames_refused) ... ok
test_lab_subnet_allowed (tests.test_scope.TestScope.test_lab_subnet_allowed) ... ok
test_network_bigger_than_lab_refused (tests.test_scope.TestScope.test_network_bigger_than_lab_refused) ... ok
test_outside_refused (tests.test_scope.TestScope.test_outside_refused) ... ok
test_public_lab_network_rejected (tests.test_scope.TestScope.test_public_lab_network_rejected) ... ok
test_bare_apache_like_metasploitable (tests.test_vapt.TestHeaders.test_bare_apache_like_metasploitable) ... ok
test_header_names_are_case_insensitive (tests.test_vapt.TestHeaders.test_header_names_are_case_insensitive) ... ok
test_well_configured_site (tests.test_vapt.TestHeaders.test_well_configured_site) ... ok
test_host_and_port (tests.test_vapt.TestParsing.test_host_and_port) ... ok
test_nuclei_command_is_safe (tests.test_vapt.TestParsing.test_nuclei_command_is_safe) ... ok
test_nuclei_jsonl (tests.test_vapt.TestParsing.test_nuclei_jsonl) ... ok
test_headers_only_keeps_nuclei_findings (tests.test_vapt.TestRunVapt.test_headers_only_keeps_nuclei_findings) ... ok
test_nuclei_failure_raises (tests.test_vapt.TestRunVapt.test_nuclei_failure_raises) ... ok
test_rerun_replaces_findings (tests.test_vapt.TestRunVapt.test_rerun_replaces_findings) ... ok
test_scan_out_of_scope_refused_without_running_tools (tests.test_vapt.TestRunVapt.test_scan_out_of_scope_refused_without_running_tools) ... ok
test_stores_findings_and_drops_out_of_lab_hosts (tests.test_vapt.TestRunVapt.test_stores_findings_and_drops_out_of_lab_hosts) ... ok
test_unknown_scan (tests.test_vapt.TestRunVapt.test_unknown_scan) ... ok

----------------------------------------------------------------------
Ran 92 tests in 0.134s

OK
```
