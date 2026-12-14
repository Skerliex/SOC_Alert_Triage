
import pandas as pd
import pytest

from src.data_loader import (
    load_alert_file,
    validate_alerts,
    get_alert_summary,
    AlertDataError
)


@pytest.fixture
def valid_alerts():
    return pd.DataFrame({
        "alert_id": ["A001", "A002"],
        "timestamp": [
            "2026-12-01T08:15:00",
            "2026-12-01T09:15:00"
        ],
        "source": ["IDS", "Firewall"],
        "username": ["ahmed", "sara"],
        "host": ["PC-001", "PC-002"],
        "source_ip": ["192.0.2.10", "192.0.2.11"],
        "event_type": ["Failed Login", "Port Scan"],
        "description": ["Repeated failures", "Port scanning"],
        "severity_hint": ["High", "Medium"]
    })


def test_valid_alerts(valid_alerts):
    result = validate_alerts(valid_alerts)

    assert len(result) == 2
    assert result["alert_id"].tolist() == ["A001", "A002"]


def test_missing_required_column(valid_alerts):
    invalid = valid_alerts.drop(columns=["alert_id"])

    with pytest.raises(AlertDataError):
        validate_alerts(invalid)


def test_duplicate_alert_ids(valid_alerts):
    invalid = valid_alerts.copy()
    invalid.loc[1, "alert_id"] = "A001"

    with pytest.raises(AlertDataError):
        validate_alerts(invalid)


def test_invalid_severity(valid_alerts):
    invalid = valid_alerts.copy()
    invalid.loc[0, "severity_hint"] = "Urgent"

    with pytest.raises(AlertDataError):
        validate_alerts(invalid)


def test_missing_optional_column(valid_alerts):
    invalid = valid_alerts.drop(columns=["username"])

    result = validate_alerts(invalid)

    assert "username" in result.columns
    assert result.loc[0, "username"] == "Unknown"


def test_invalid_timestamp(valid_alerts):
    invalid = valid_alerts.copy()
    invalid.loc[0, "timestamp"] = "not-a-date"

    with pytest.raises(AlertDataError):
        validate_alerts(invalid)


def test_load_csv(tmp_path, valid_alerts):
    file_path = tmp_path / "alerts.csv"
    valid_alerts.to_csv(file_path, index=False)

    result = load_alert_file(file_path)

    assert len(result) == 2


def test_summary(valid_alerts):
    result = validate_alerts(valid_alerts)
    summary = get_alert_summary(result)

    assert summary["total_alerts"] == 2
    assert summary["unique_hosts"] == 2
