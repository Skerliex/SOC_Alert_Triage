import pandas as pd


def format_time(value):
    if value is None or pd.isna(value):
        return "Missing"
    return pd.to_datetime(value, utc=True).strftime("%Y-%m-%d %H:%M:%S UTC")


def build_timeline(alerts, notes):
    """Return (alerts and notes in time order, alerts with no timestamp)."""
    events, undated = [], []

    for alert in alerts:
        event = {
            "time": format_time(alert.get("timestamp")),
            "type": "Alert",
            "reference": alert["alert_id"],
            "detail": f"{alert['event_type']}: {alert['description']}",
        }
        (undated if event["time"] == "Missing" else events).append(event)

    for note in notes:
        events.append({
            "time": format_time(note["created_at"]),
            "type": "Note",
            "reference": note["alert_id"] or "Case",
            "detail": f"{note['analyst']}: {note['note']}",
        })

    events.sort(key=lambda event: event["time"])

    return events, undated
