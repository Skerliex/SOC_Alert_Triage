
import pandas as pd

from src.alert_filters import filter_alerts


def sample_alerts():
    return pd.DataFrame({
        "alert_id": ["A001", "A002", "A003"],
        "timestamp": pd.to_datetime([
            "2026-12-01T08:00:00Z",
            "2026-12-01T09:00:00Z",
            "2026-12-02T10:00:00Z",
        ]),
        "source": ["Firewall", "IDS", "Firewall"],
        "username": ["ahmed", "abdelrahman", "omar"],
        "host": ["PC-001", "PC-002", "PC-001"],
        "source_ip": ["192.0.2.1", "192.0.2.2", "192.0.2.3"],
        "event_type": ["Failed Login", "Port Scan", "Malware Detection"],
        "description": [
            "Repeated login failures",
            "Suspicious port scanning",
            "Malware detected on endpoint",
        ],
        "severity_hint": ["High", "Medium", "Critical"],
    })


def test_filter_by_severity():
    df = sample_alerts()
    result = filter_alerts(df, severity=["High"])
    assert result["alert_id"].tolist() == ["A001"]


def test_filter_by_source():
    df = sample_alerts()
    result = filter_alerts(df, source=["Firewall"])
    assert set(result["alert_id"]) == {"A001", "A003"}


def test_filter_by_hostname():
    df = sample_alerts()
    result = filter_alerts(df, hostname=["PC-002"])
    assert result["alert_id"].tolist() == ["A002"]


def test_filter_by_username():
    df = sample_alerts()
    result = filter_alerts(df, username=["abdelrahman"])
    assert result["alert_id"].tolist() == ["A002"]


def test_filter_by_date_range():
    df = sample_alerts()
    result = filter_alerts(
        df,
        start_date=pd.Timestamp("2026-12-02").date(),
        end_date=pd.Timestamp("2026-12-02").date(),
    )
    assert result["alert_id"].tolist() == ["A003"]


def test_search_description():
    df = sample_alerts()
    result = filter_alerts(df, search_text="malware")
    assert result["alert_id"].tolist() == ["A003"]


def test_combined_filters():
    df = sample_alerts()
    result = filter_alerts(
        df,
        severity=["Critical"],
        hostname=["PC-001"],
    )
    assert result["alert_id"].tolist() == ["A003"]


def test_no_filters_returns_all_alerts():
    df = sample_alerts()
    result = filter_alerts(df)
    assert len(result) == 3
