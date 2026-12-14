
import json
from pathlib import Path

import pandas as pd


REQUIRED_COLUMNS = [
    "alert_id",
    "timestamp",
    "source",
    "event_type",
    "description",
    "severity_hint",
]

OPTIONAL_COLUMNS = [
    "username",
    "host",
    "source_ip",
]

VALID_SEVERITIES = [
    "Low",
    "Medium",
    "High",
    "Critical",
]


class AlertDataError(Exception):
    """Raised when alert data is invalid."""
    pass


def load_alert_file(file_path):
    """Load alert data from a CSV or JSON file."""

    path = Path(file_path)

    if not path.exists():
        raise AlertDataError(
            f"File not found: {path}"
        )

    try:
        if path.suffix.lower() == ".csv":
            df = pd.read_csv(path)

        elif path.suffix.lower() == ".json":
            df = pd.read_json(path, dtype=False)

        else:
            raise AlertDataError(
                "Unsupported file format. Use CSV or JSON."
            )

    except pd.errors.EmptyDataError:
        raise AlertDataError("The file is empty.")

    except (
        pd.errors.ParserError,
        ValueError,
        UnicodeDecodeError,
    ) as error:
        raise AlertDataError(
            f"Unable to read the file: {error}"
        )

    except OSError as error:
        raise AlertDataError(
            f"Unable to open the file: {error}"
        )

    if df.empty:
        raise AlertDataError("The dataset contains no alerts.")

    return validate_alerts(df)


def validate_alerts(df):
    """Validate and normalise alert data."""

    df = df.copy()

    df.columns = df.columns.astype(str).str.strip()

    missing_columns = [
        column
        for column in REQUIRED_COLUMNS
        if column not in df.columns
    ]

    if missing_columns:
        raise AlertDataError(
            f"Missing required columns: {', '.join(missing_columns)}"
        )

    # Keep each record as it was read, before normalising it.
    original_records = [
        json.dumps(
            {k: (None if pd.api.types.is_scalar(v) and pd.isna(v) else v)
             for k, v in record.items()},
            default=str,
        )
        for record in df.to_dict("records")
    ]

    for column in OPTIONAL_COLUMNS:
        if column not in df.columns:
            df[column] = "Unknown"

    for column in REQUIRED_COLUMNS:

        df[column] = (
            df[column]
            .astype("string")
            .str.strip()
        )

        invalid_values = (
            df[column].isna()
            | df[column].eq("")
        )

        # A record may have no timestamp; it is kept and listed separately.
        if column != "timestamp" and invalid_values.any():
            raise AlertDataError(
                f"Required field '{column}' contains empty values."
            )

    if df["alert_id"].duplicated().any():
        raise AlertDataError(
            "Duplicate alert IDs were found."
        )

    df["severity_hint"] = (
        df["severity_hint"].str.title()
    )

    invalid_severities = ~df["severity_hint"].isin(
        VALID_SEVERITIES
    )

    if invalid_severities.any():
        raise AlertDataError(
            "Invalid severity values found. "
            "Use Low, Medium, High, or Critical."
        )

    has_timestamp = df["timestamp"].fillna("").ne("")

    timestamps = pd.to_datetime(
        df["timestamp"].where(has_timestamp),
        format="mixed",
        errors="coerce",
        utc=True,
    )

    if (has_timestamp & timestamps.isna()).any():
        raise AlertDataError(
            "Invalid timestamp values were found."
        )

    df["timestamp"] = timestamps


    for column in OPTIONAL_COLUMNS:

        df[column] = (
            df[column]
            .fillna("Unknown")
            .astype("string")
            .str.strip()
            .replace("", "Unknown")
        )

    df["raw_record"] = original_records

    return df


def get_alert_summary(df):
    """Generate a summary of the alert dataset."""

    return {
        "total_alerts": len(df),

        "severity_distribution": (
            df["severity_hint"]
            .value_counts()
            .to_dict()
        ),

        "unique_hosts": df["host"].nunique(),

        "unique_sources": df["source"].nunique(),
    }
