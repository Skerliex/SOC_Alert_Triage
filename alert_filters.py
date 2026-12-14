
def filter_by_severity(df, severity):
    # "severity" is the analyst's current value; otherwise use the source hint.
    column = "severity" if "severity" in df.columns else "severity_hint"
    return df[df[column].isin(severity)] if severity else df


def filter_by_host(df, hostname):
    return df[df["host"].isin(hostname)] if hostname else df


def filter_by_user(df, username):
    return df[df["username"].isin(username)] if username else df


def filter_by_classification(df, classification):
    return df[df["classification"].isin(classification)] if classification else df


def filter_by_date(df, start_date=None, end_date=None):
    """Keep alerts from start_date to end_date. Undated alerts drop out."""
    if start_date is not None:
        df = df[df["timestamp"].notna()]
        df = df[df["timestamp"].dt.date >= start_date]

    if end_date is not None:
        df = df[df["timestamp"].notna()]
        df = df[df["timestamp"].dt.date <= end_date]

    return df


def filter_alerts(
    df,
    severity=None,
    source=None,
    hostname=None,
    username=None,
    start_date=None,
    end_date=None,
    search_text=None,
    classification=None,
):
    filtered = df.copy()

    filtered = filter_by_severity(filtered, severity)

    if source:
        filtered = filtered[filtered["source"].isin(source)]

    filtered = filter_by_host(filtered, hostname)
    filtered = filter_by_user(filtered, username)
    filtered = filter_by_classification(filtered, classification)
    filtered = filter_by_date(filtered, start_date, end_date)

    if search_text and search_text.strip():
        searchable_columns = [
            "alert_id",
            "description",
            "event_type",
            "source_ip",
            "host",
            "username",
        ]

        matches = filtered[searchable_columns].astype(str).apply(
            lambda column: column.str.contains(
                search_text.strip(),
                case=False,
                na=False,
                regex=False,
            )
        )

        filtered = filtered[matches.any(axis=1)]

    return filtered.sort_values("timestamp", ascending=False)
