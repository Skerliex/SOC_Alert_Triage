# Test results

Run on 13 December 2026 on Linux with Python 3.13.18. 31 passed, 0 failed.
Windows and macOS were not tested.

| Minimum test | Actual result |
| --- | --- |
| Valid file imports, count correct | 24 records loaded |
| Missing required field | "Missing required columns: event_type" |
| Filter by host | Only matching alerts returned |
| Saved classification remains after restart | Existing review was still shown when the app started on the saved database (manual) |
| Case with three alerts | A001, A005, A020 in time order |
| Exported case details match the app | PDF case details, alerts, decisions, notes and next action matched the screen (manual) |

## Output

```text
tests/test_alert_filters.py::test_filter_by_severity PASSED
tests/test_alert_filters.py::test_filter_by_source PASSED
tests/test_alert_filters.py::test_filter_by_hostname PASSED
tests/test_alert_filters.py::test_filter_by_username PASSED
tests/test_alert_filters.py::test_filter_by_date_range PASSED
tests/test_alert_filters.py::test_search_description PASSED
tests/test_alert_filters.py::test_combined_filters PASSED
tests/test_alert_filters.py::test_no_filters_returns_all_alerts PASSED
tests/test_data_loader.py::test_valid_alerts PASSED
tests/test_data_loader.py::test_missing_required_column PASSED
tests/test_data_loader.py::test_duplicate_alert_ids PASSED
tests/test_data_loader.py::test_invalid_severity PASSED
tests/test_data_loader.py::test_missing_optional_column PASSED
tests/test_data_loader.py::test_invalid_timestamp PASSED
tests/test_data_loader.py::test_load_csv PASSED
tests/test_data_loader.py::test_summary PASSED
tests/test_database.py::test_database_initialization PASSED
tests/test_database.py::test_save_and_retrieve_review PASSED
tests/test_database.py::test_update_existing_review PASSED
tests/test_database.py::test_invalid_classification PASSED
tests/test_database.py::test_create_incident_case PASSED
tests/test_database.py::test_add_alert_to_case PASSED
tests/test_database.py::test_update_case_status PASSED
tests/test_database.py::test_invalid_case_status PASSED
tests/test_missing_requirements.py::test_valid_file_imports_with_correct_count PASSED
tests/test_missing_requirements.py::test_separate_filter_functions PASSED
tests/test_missing_requirements.py::test_blank_timestamp_is_kept_and_original_preserved PASSED
tests/test_missing_requirements.py::test_invalid_timestamp_still_rejected PASSED
tests/test_missing_requirements.py::test_imported_alerts_are_saved PASSED
tests/test_missing_requirements.py::test_severity_status_and_note_history PASSED
tests/test_missing_requirements.py::test_case_with_three_alerts_and_report PASSED
============================== 31 passed in 0.61s ==============================
```
