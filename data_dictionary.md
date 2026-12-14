# Data dictionary

| Field | Required | Meaning |
| --- | --- | --- |
| alert_id | Yes | Unique alert identifier |
| timestamp | Column yes, value may be blank | Event time |
| source | Yes | Security tool that raised the alert |
| event_type | Yes | Kind of event |
| description | Yes | Readable detail |
| severity_hint | Yes | Low, Medium, High or Critical, from the source |
| username | No | Account involved |
| host | No | Computer involved |
| source_ip | No | Originating IP address |

## Added by the analyst

| Field | Values |
| --- | --- |
| classification | True Positive, False Positive, Needs Review |
| severity | Low, Medium, High, Critical |
| status (alert) | New, In Progress, Escalated, Closed |
| status (case) | Open, In Progress, Closed |
| owner, next_action | Free text, per case |
| notes | Text with analyst and time, on an alert or a case |

## Database tables

alert_reviews, incident_cases, case_alerts, incident_timeline, notes, imported_alerts.
