import json
import sqlite3
from pathlib import Path
from datetime import datetime, timezone


DATABASE_PATH = (
    Path(__file__).parent.parent
    / "database"
    / "soc_alerts.db"
)


def get_connection():
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(DATABASE_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def _current_time():
    return datetime.now(timezone.utc).isoformat()


def _log_event(connection, case_id, event_type, description, analyst):
    connection.execute("""
        INSERT INTO incident_timeline (
            case_id,
            event_type,
            description,
            analyst,
            event_time
        )
        VALUES (?, ?, ?, ?, ?)
    """, (
        case_id,
        event_type,
        description,
        analyst,
        _current_time()
    ))


def initialize_database():
    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS alert_reviews (
                alert_id TEXT PRIMARY KEY,
                classification TEXT NOT NULL
                    CHECK (
                        classification IN (
                            'True Positive',
                            'False Positive',
                            'Needs Review'
                        )
                    ),
                analyst TEXT NOT NULL,
                notes TEXT DEFAULT '',
                reviewed_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_cases (
                case_id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'Open'
                    CHECK (
                        status IN ('Open', 'In Progress', 'Closed')
                    ),
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS case_alerts (
                case_id INTEGER NOT NULL,
                alert_id TEXT NOT NULL,
                PRIMARY KEY (case_id, alert_id),
                FOREIGN KEY (case_id)
                    REFERENCES incident_cases(case_id)
                    ON DELETE CASCADE
            )
        """)

        # New table for chronological incident history
        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_timeline (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                description TEXT NOT NULL,
                analyst TEXT NOT NULL,
                event_time TEXT NOT NULL,
                FOREIGN KEY (case_id)
                    REFERENCES incident_cases(case_id)
                    ON DELETE CASCADE
            )
        """)

        _add_missing_parts(connection)


def _add_missing_parts(connection):
    """Add new columns and tables without touching existing data."""
    for table, column in (
        ("alert_reviews", "severity"),
        ("alert_reviews", "status"),
        ("incident_cases", "owner"),
        ("incident_cases", "next_action"),
    ):
        existing = [
            row["name"] for row in connection.execute(f"PRAGMA table_info({table})")
        ]
        if column not in existing:
            connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")
            if column == "owner":
                connection.execute("UPDATE incident_cases SET owner = created_by")

    connection.execute("""
        CREATE TABLE IF NOT EXISTS imported_alerts (
            alert_id TEXT PRIMARY KEY,
            record TEXT NOT NULL,
            imported_at TEXT NOT NULL
        )
    """)

    has_notes = connection.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'notes'"
    ).fetchone()

    if not has_notes:
        connection.execute("""
            CREATE TABLE notes (
                note_id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT,
                case_id INTEGER,
                analyst TEXT NOT NULL,
                note TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        connection.execute("""
            INSERT INTO notes (alert_id, analyst, note, created_at)
            SELECT alert_id, analyst, notes, reviewed_at
            FROM alert_reviews
            WHERE TRIM(COALESCE(notes, '')) <> ''
        """)


def save_imported_alerts(records):
    """Store original records by alert ID. Existing IDs are not overwritten."""
    with get_connection() as connection:
        for alert_id, record in records.items():
            connection.execute(
                "INSERT OR IGNORE INTO imported_alerts VALUES (?, ?, ?)",
                (alert_id, record, _current_time())
            )


def get_imported_alerts():
    with get_connection() as connection:
        results = connection.execute(
            "SELECT record FROM imported_alerts ORDER BY rowid"
        ).fetchall()

    return [json.loads(row["record"]) for row in results]


def add_case_note(case_id, analyst, note):
    if not analyst or not analyst.strip():
        raise ValueError("Analyst name is required")

    if not note or not note.strip():
        raise ValueError("Note text is required")

    with get_connection() as connection:
        connection.execute(
            "INSERT INTO notes (case_id, analyst, note, created_at) VALUES (?, ?, ?, ?)",
            (case_id, analyst.strip(), note.strip(), _current_time())
        )


def get_case_notes(case_id):
    """Notes on the case and on the alerts attached to it."""
    with get_connection() as connection:
        results = connection.execute("""
            SELECT * FROM notes
            WHERE case_id = ?
               OR alert_id IN (SELECT alert_id FROM case_alerts WHERE case_id = ?)
            ORDER BY created_at, note_id
        """, (case_id, case_id)).fetchall()

    return [dict(row) for row in results]


def update_case_details(case_id, owner, next_action):
    if not owner or not owner.strip():
        raise ValueError("Case owner is required")

    with get_connection() as connection:
        connection.execute(
            "UPDATE incident_cases SET owner = ?, next_action = ? WHERE case_id = ?",
            (owner.strip(), (next_action or "").strip(), case_id)
        )


def save_alert_review(alert_id, classification, analyst, notes="",
                      severity=None, status=None):
    valid_classifications = [
        "True Positive",
        "False Positive",
        "Needs Review"
    ]

    if classification not in valid_classifications:
        raise ValueError("Invalid classification")

    if not analyst or not analyst.strip():
        raise ValueError("Analyst name is required")

    if not alert_id or not alert_id.strip():
        raise ValueError("Alert ID is required")

    reviewed_at = _current_time()

    with get_connection() as connection:

        # Keep a history of notes: add one only when the text has changed.
        previous = connection.execute(
            "SELECT notes FROM alert_reviews WHERE alert_id = ?", (alert_id,)
        ).fetchone()

        if notes and notes.strip() and (not previous or previous["notes"] != notes):
            connection.execute(
                "INSERT INTO notes (alert_id, analyst, note, created_at) "
                "VALUES (?, ?, ?, ?)",
                (alert_id, analyst.strip(), notes.strip(), reviewed_at)
            )

        connection.execute("""
            INSERT INTO alert_reviews (
                alert_id, classification, analyst, notes, reviewed_at
            )
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(alert_id)
            DO UPDATE SET
                classification = excluded.classification,
                analyst = excluded.analyst,
                notes = excluded.notes,
                reviewed_at = excluded.reviewed_at
        """, (
            alert_id,
            classification,
            analyst.strip(),
            notes,
            reviewed_at
        ))

        connection.execute("""
            UPDATE alert_reviews
            SET severity = COALESCE(?, severity), status = COALESCE(?, status)
            WHERE alert_id = ?
        """, (severity, status, alert_id))

        # Record the review in every incident containing this alert.
        related_cases = connection.execute("""
            SELECT case_id
            FROM case_alerts
            WHERE alert_id = ?
        """, (alert_id,)).fetchall()

        for case in related_cases:
            _log_event(
                connection,
                case["case_id"],
                "Alert Reviewed",
                f"Alert {alert_id} classified as {classification}. Notes: {notes or 'No notes'}",
                analyst.strip()
            )


def get_alert_review(alert_id):
    with get_connection() as connection:
        result = connection.execute("""
            SELECT *
            FROM alert_reviews
            WHERE alert_id = ?
        """, (alert_id,)).fetchone()

    return dict(result) if result else None


def get_all_reviews():
    with get_connection() as connection:
        results = connection.execute("""
            SELECT *
            FROM alert_reviews
            ORDER BY reviewed_at DESC
        """).fetchall()

    return [dict(row) for row in results]


def create_incident_case(title, description, created_by, owner=None):
    if not title or not title.strip():
        raise ValueError("Case title is required")

    if not created_by or not created_by.strip():
        raise ValueError("Creator name is required")

    created_at = _current_time()

    with get_connection() as connection:
        cursor = connection.execute("""
            INSERT INTO incident_cases (
                title, description, status, created_by, created_at, owner
            )
            VALUES (?, ?, 'Open', ?, ?, ?)
        """, (
            title.strip(),
            description,
            created_by.strip(),
            created_at,
            (owner or "").strip() or created_by.strip()
        ))

        case_id = cursor.lastrowid

        _log_event(
            connection,
            case_id,
            "Case Created",
            f"Incident case created: {title.strip()}",
            created_by.strip()
        )

        return case_id


def add_alert_to_case(case_id, alert_id):
    with get_connection() as connection:

        case = connection.execute("""
            SELECT case_id, created_by
            FROM incident_cases
            WHERE case_id = ?
        """, (case_id,)).fetchone()

        if not case:
            raise ValueError("Incident case does not exist")

        cursor = connection.execute("""
            INSERT OR IGNORE INTO case_alerts (case_id, alert_id)
            VALUES (?, ?)
        """, (case_id, alert_id))

        if cursor.rowcount > 0:
            _log_event(
                connection,
                case_id,
                "Alert Attached",
                f"Alert {alert_id} attached to the incident.",
                case["created_by"]
            )


def get_all_cases():
    with get_connection() as connection:
        results = connection.execute("""
            SELECT
                incident_cases.*,
                COUNT(case_alerts.alert_id) AS alert_count
            FROM incident_cases
            LEFT JOIN case_alerts
                ON incident_cases.case_id = case_alerts.case_id
            GROUP BY incident_cases.case_id
            ORDER BY incident_cases.created_at DESC
        """).fetchall()

    return [dict(row) for row in results]


def get_case_alerts(case_id):
    with get_connection() as connection:
        results = connection.execute("""
            SELECT alert_id
            FROM case_alerts
            WHERE case_id = ?
            ORDER BY alert_id
        """, (case_id,)).fetchall()

    return [row["alert_id"] for row in results]


def update_case_status(case_id, status):
    valid_statuses = ["Open", "In Progress", "Closed"]

    if status not in valid_statuses:
        raise ValueError("Invalid case status")

    with get_connection() as connection:

        case = connection.execute("""
            SELECT status, created_by
            FROM incident_cases
            WHERE case_id = ?
        """, (case_id,)).fetchone()

        if not case:
            raise ValueError("Incident case does not exist")

        old_status = case["status"]

        connection.execute("""
            UPDATE incident_cases
            SET status = ?
            WHERE case_id = ?
        """, (status, case_id))

        if old_status != status:
            _log_event(
                connection,
                case_id,
                "Status Changed",
                f"Case status changed from {old_status} to {status}.",
                case["created_by"]
            )


def get_case_timeline(case_id):
    """Return all events for a case in chronological order."""

    with get_connection() as connection:
        results = connection.execute("""
            SELECT
                event_id,
                case_id,
                event_type,
                description,
                analyst,
                event_time
            FROM incident_timeline
            WHERE case_id = ?
            ORDER BY event_time ASC, event_id ASC
        """, (case_id,)).fetchall()

    return [dict(row) for row in results]
def get_case_timeline(case_id):
    """Return all events for a case in chronological order."""

    with get_connection() as connection:
        results = connection.execute("""
            SELECT
                event_id,
                case_id,
                event_type,
                description,
                analyst,
                event_time
            FROM incident_timeline
            WHERE case_id = ?
            ORDER BY event_time ASC, event_id ASC
        """, (case_id,)).fetchall()

    return [dict(row) for row in results]