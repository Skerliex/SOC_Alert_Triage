import pytest

from src import database


@pytest.fixture
def temporary_database(tmp_path, monkeypatch):
    test_db = tmp_path / "test_soc.db"

    monkeypatch.setattr(
        database,
        "DATABASE_PATH",
        test_db
    )

    database.initialize_database()

    return test_db


def test_database_initialization(temporary_database):
    assert temporary_database.exists()


def test_save_and_retrieve_review(temporary_database):
    database.save_alert_review(
        "A001",
        "True Positive",
        "abdelrahman",
        "Suspicious login activity"
    )

    result = database.get_alert_review("A001")

    assert result["classification"] == "True Positive"
    assert result["analyst"] == "abdelrahman"
    assert result["notes"] == "Suspicious login activity"


def test_update_existing_review(temporary_database):
    database.save_alert_review(
        "A001",
        "Needs Review",
        "abdelrahman"
    )

    database.save_alert_review(
        "A001",
        "False Positive",
        "abdelrahman"
    )

    result = database.get_alert_review("A001")

    assert result["classification"] == "False Positive"


def test_invalid_classification(temporary_database):
    with pytest.raises(ValueError):
        database.save_alert_review(
            "A001",
            "Invalid",
            "abdelrahman"
        )


def test_create_incident_case(temporary_database):
    case_id = database.create_incident_case(
        "Suspicious Login Investigation",
        "Investigating repeated login failures.",
        "abdelrahman"
    )

    cases = database.get_all_cases()

    assert len(cases) == 1
    assert cases[0]["case_id"] == case_id


def test_add_alert_to_case(temporary_database):
    case_id = database.create_incident_case(
        "Test Case",
        "Test description",
        "abdelrahman"
    )

    database.add_alert_to_case(case_id, "A001")
    database.add_alert_to_case(case_id, "A002")

    alerts = database.get_case_alerts(case_id)

    assert set(alerts) == {"A001", "A002"}


def test_update_case_status(temporary_database):
    case_id = database.create_incident_case(
        "Test Case",
        "Test description",
        "abdelrahman"
    )

    database.update_case_status(case_id, "In Progress")

    cases = database.get_all_cases()

    assert cases[0]["status"] == "In Progress"


def test_invalid_case_status(temporary_database):
    case_id = database.create_incident_case(
        "Test Case",
        "Test description",
        "abdelrahman"
    )

    with pytest.raises(ValueError):
        database.update_case_status(case_id, "Unknown")