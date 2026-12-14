"""Tests for the requirements added to the project."""
from datetime import date
from pathlib import Path

import pytest

from src import database
from src.alert_filters import (
    filter_by_classification, filter_by_date, filter_by_host,
    filter_by_severity, filter_by_user,
)
from src.data_loader import load_alert_file, AlertDataError
from src.report_generator import generate_incident_report
from src.timeline import build_timeline

SAMPLE = Path(__file__).resolve().parents[1] / "data" / "alerts.csv"
HEADER = "alert_id,timestamp,source,event_type,description,severity_hint\n"


@pytest.fixture(autouse=True)
def temporary_database(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DATABASE_PATH", tmp_path / "test.db")
    database.initialize_database()


def test_valid_file_imports_with_correct_count():
    assert len(load_alert_file(SAMPLE)) == 24


def test_separate_filter_functions():
    df = load_alert_file(SAMPLE)
    df["classification"] = "Unreviewed"
    assert set(filter_by_host(df, ["PC-001"])["host"]) == {"PC-001"}
    assert set(filter_by_user(df, ["sara"])["username"]) == {"sara"}
    assert set(filter_by_severity(df, ["Critical"])["severity_hint"]) == {"Critical"}
    assert len(filter_by_classification(df, ["Unreviewed"])) == 24
    assert len(filter_by_date(df, date(2026, 12, 1), date(2026, 12, 1))) == 24
    assert filter_by_date(df, date(2026, 12, 2)).empty


def test_blank_timestamp_is_kept_and_original_preserved(tmp_path):
    path = tmp_path / "blank.csv"
    path.write_text(HEADER + "B1,,IDS,Scan,No time recorded,low\n")
    df = load_alert_file(path)
    assert df["timestamp"].isna().all()
    assert '"severity_hint": "low"' in df.loc[0, "raw_record"]
    assert filter_by_date(df, date(2026, 1, 1)).empty


def test_invalid_timestamp_still_rejected(tmp_path):
    path = tmp_path / "bad.csv"
    path.write_text(HEADER + "B1,yesterday-ish,IDS,Scan,Bad time,Low\n")
    with pytest.raises(AlertDataError):
        load_alert_file(path)


def test_imported_alerts_are_saved():
    database.save_imported_alerts({"B1": '{"alert_id": "B1"}'})
    database.initialize_database()
    assert database.get_imported_alerts() == [{"alert_id": "B1"}]


def test_severity_status_and_note_history():
    database.save_alert_review("A001", "True Positive", "omar", "first", "Critical", "Escalated")
    database.save_alert_review("A001", "True Positive", "omar", "second")
    review = database.get_alert_review("A001")
    assert (review["severity"], review["status"]) == ("Critical", "Escalated")
    case = database.create_incident_case("T", "", "omar")
    database.add_alert_to_case(case, "A001")
    assert [n["note"] for n in database.get_case_notes(case)] == ["first", "second"]


def test_case_with_three_alerts_and_report(tmp_path):
    case = database.create_incident_case("T", "", "omar", "sara")
    for alert_id in ("A020", "A001", "A005"):
        database.add_alert_to_case(case, alert_id)
    database.add_case_note(case, "omar", "checked " * 900)
    # a very long review note also goes into the activity table of the PDF
    database.save_alert_review("A001", "True Positive", "omar", "long " * 900)
    database.update_case_details(case, "sara", "Reset the password")

    df = load_alert_file(SAMPLE)
    alerts = df[df["alert_id"].isin(database.get_case_alerts(case))].to_dict("records")
    events, undated = build_timeline(alerts, database.get_case_notes(case))

    assert [e["reference"] for e in events if e["type"] == "Alert"] == ["A001", "A005", "A020"]
    assert not undated
    details = database.get_all_cases()[0]
    assert (details["owner"], details["next_action"]) == ("sara", "Reset the password")

    path = generate_incident_report(
        details, alerts, database.get_case_timeline(case), tmp_path / "r.pdf",
        notes=database.get_case_notes(case), events=events, undated=undated,
    )
    assert Path(path).read_bytes().startswith(b"%PDF")
