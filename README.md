# SOC Alert Triage and Incident Case Manager

A local Streamlit application for triaging synthetic SOC alerts and managing incident cases.
It has no connection to real security systems.

## Run

Needs Python 3.11 or newer.

```bash
python -m venv .venv
.venv\Scripts\activate          # macOS or Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
streamlit run app.py
```

## Test

```bash
python -m pytest -v
```

## Use

1. **Import Alerts**: upload a CSV or JSON file. The sample in `data/alerts.csv` loads automatically.
2. **Alert Review**: filter the alerts, open one, set classification, severity, status and a note.
3. **Incident Cases**: create a case with an owner, attach alerts, add case notes and the next
   review action, then generate the PDF report.

Required columns: alert_id, timestamp, source, event_type, description, severity_hint.
A timestamp may be blank. username, host and source_ip are optional.
