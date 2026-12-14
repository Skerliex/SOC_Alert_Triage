import streamlit as st
import pandas as pd
import tempfile
from pathlib import Path

from src.report_generator import generate_incident_report
from src.data_loader import load_alert_file, validate_alerts, AlertDataError
from src.timeline import build_timeline
from src.alert_filters import filter_alerts

from src.database import (
    initialize_database,
    save_alert_review,
    get_alert_review,
    get_all_reviews,
    create_incident_case,
    add_alert_to_case,
    get_all_cases,
    get_case_alerts,
    update_case_status,
    get_case_timeline,
    save_imported_alerts,
    get_imported_alerts,
    add_case_note,
    get_case_notes,
    update_case_details,
)


# --------------------------------------------------
# PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="SOC Alert Manager",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SOC Alert Triage and Incident Case Manager")

st.caption(
    "Security Operations Center | Alert Monitoring "
    "and Incident Management"
)


# --------------------------------------------------
# INITIALIZE DATABASE AND LOAD ALERTS
# --------------------------------------------------

try:
    initialize_database()

    DATA_FILE = Path(__file__).parent / "data" / "alerts.csv"

    if not DATA_FILE.exists():
        st.error(f"Dataset not found: {DATA_FILE}")
        st.stop()

    alerts_df = load_alert_file(str(DATA_FILE))

    # Add the alerts imported through the application.
    imported_records = get_imported_alerts()

    if imported_records:
        imported_df = validate_alerts(pd.DataFrame(imported_records))
        imported_df = imported_df[
            ~imported_df["alert_id"].isin(alerts_df["alert_id"])
        ]
        alerts_df = pd.concat([alerts_df, imported_df], ignore_index=True)

    alerts_df = alerts_df.drop(columns="raw_record")

except Exception as error:
    st.error(f"Application initialization failed: {error}")
    st.stop()


# --------------------------------------------------
# LOAD DATABASE INFORMATION
# --------------------------------------------------

reviews = get_all_reviews()
cases = get_all_cases()

review_lookup = {
    review["alert_id"]: review
    for review in reviews
}

# Current decisions for each alert
def current_value(alert_id, field, default):
    return (review_lookup.get(alert_id) or {}).get(field) or default


alerts_df["severity"] = [
    current_value(alert_id, "severity", hint)
    for alert_id, hint in zip(alerts_df["alert_id"], alerts_df["severity_hint"])
]
alerts_df["status"] = [
    current_value(alert_id, "status", "New")
    for alert_id in alerts_df["alert_id"]
]
alerts_df["classification"] = [
    current_value(alert_id, "classification", "Unreviewed")
    for alert_id in alerts_df["alert_id"]
]

true_positives = sum(
    1 for review in reviews
    if review["classification"] == "True Positive"
)

false_positives = sum(
    1 for review in reviews
    if review["classification"] == "False Positive"
)

needs_review = sum(
    1 for alert_id in alerts_df["alert_id"]
    if (
        alert_id not in review_lookup
        or review_lookup[alert_id]["classification"] == "Needs Review"
    )
)

open_cases = sum(
    1 for case in cases
    if case["status"] == "Open"
)


# --------------------------------------------------
# SIDEBAR NAVIGATION
# --------------------------------------------------

st.sidebar.title("🛡️ SOC Navigation")

page = st.sidebar.radio(
    "Select a section",
    [
        "Dashboard",
        "Import Alerts",
        "Alert Review",
        "Incident Cases"
    ]
)

st.sidebar.divider()
st.sidebar.caption("SOC Alert Triage System")


# ==================================================
# DASHBOARD
# ==================================================

if page == "Dashboard":

    st.header("Security Operations Dashboard")

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Total Alerts", len(alerts_df))
    col2.metric("Open Cases", open_cases)
    col3.metric("Needs Review", needs_review)
    col4.metric("True Positives", true_positives)

    st.divider()

    left, right = st.columns(2)

    with left:
        st.subheader("Alert Severity Distribution")

        severity_counts = (
            alerts_df["severity"]
            .value_counts()
            .reindex(
                ["Critical", "High", "Medium", "Low"],
                fill_value=0
            )
        )

        st.bar_chart(severity_counts)

    with right:
        st.subheader("Review Classification")

        classification_counts = pd.Series({
            "True Positive": true_positives,
            "False Positive": false_positives,
            "Needs Review": needs_review
        })

        st.bar_chart(classification_counts)

    st.divider()

    st.subheader("Recent Security Alerts")

    recent_alerts = alerts_df.sort_values(
        "timestamp",
        ascending=False
    ).head(10).copy()

    recent_alerts["classification"] = (
        recent_alerts["alert_id"]
        .map(
            lambda alert_id:
            review_lookup[alert_id]["classification"]
            if alert_id in review_lookup
            else "Unreviewed"
        )
    )

    st.dataframe(
        recent_alerts,
        use_container_width=True,
        hide_index=True
    )


# ==================================================
# IMPORT ALERTS
# ==================================================

elif page == "Import Alerts":

    st.header("📥 Import Alerts")

    upload = st.file_uploader(
        "Upload a synthetic CSV or JSON alert file",
        type=["csv", "json"]
    )

    if upload is not None and st.button("Import"):

        try:
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / f"upload{Path(upload.name).suffix.lower()}"
                path.write_bytes(upload.getvalue())
                new_df = load_alert_file(path)

            added = new_df[~new_df["alert_id"].isin(alerts_df["alert_id"])]
            save_imported_alerts(
                dict(zip(added["alert_id"], added["raw_record"]))
            )

            st.success(
                f"Read {len(new_df)} records: {len(added)} imported, "
                f"{len(new_df) - len(added)} skipped because the ID already exists."
            )

            undated = added[added["timestamp"].isna()]["alert_id"].tolist()

            if undated:
                st.warning(f"Missing timestamp: {', '.join(undated)}")

        except AlertDataError as error:
            st.error(f"Import failed: {error}")


# ==================================================
# ALERT REVIEW
# ==================================================

elif page == "Alert Review":

    st.header("🔍 Alert Review")

    st.write(
        "Search, filter, investigate and classify security alerts."
    )

    col1, col2, col3 = st.columns(3)

    with col1:
        selected_severity = st.multiselect(
            "Filter by severity",
            sorted(alerts_df["severity"].dropna().unique())
        )

    with col2:
        selected_source = st.multiselect(
            "Filter by source",
            sorted(alerts_df["source"].dropna().unique())
        )

    with col3:
        selected_host = st.multiselect(
            "Filter by host",
            sorted(alerts_df["host"].dropna().unique())
        )

    col4, col5, col6 = st.columns(3)

    with col4:
        selected_user = st.multiselect(
            "Filter by user",
            sorted(alerts_df["username"].dropna().unique())
        )

    with col5:
        selected_classification = st.multiselect(
            "Filter by classification",
            ["True Positive", "False Positive", "Needs Review", "Unreviewed"]
        )

    with col6:
        date_range = st.date_input("Filter by date (UTC)", value=())

    search_text = st.text_input(
        "Search alerts",
        placeholder="Search ID, username, IP, description..."
    )

    filtered_alerts = filter_alerts(
        alerts_df,
        severity=selected_severity or None,
        source=selected_source or None,
        hostname=selected_host or None,
        username=selected_user or None,
        classification=selected_classification or None,
        start_date=date_range[0] if len(date_range) > 0 else None,
        end_date=date_range[1] if len(date_range) > 1 else None,
        search_text=search_text or None
    )

    st.write(f"**Matching alerts: {len(filtered_alerts)}**")

    st.dataframe(
        filtered_alerts,
        use_container_width=True,
        hide_index=True
    )

    st.divider()

    st.subheader("Investigate an Alert")

    if filtered_alerts.empty:
        st.warning("No alerts match your filters.")

    else:
        alert_ids = filtered_alerts["alert_id"].tolist()

        selected_alert_id = st.selectbox(
            "Select an alert",
            alert_ids
        )

        selected_alert = alerts_df[
            alerts_df["alert_id"] == selected_alert_id
        ].iloc[0]

        st.subheader(f"Alert: {selected_alert_id}")

        detail_col1, detail_col2 = st.columns(2)

        with detail_col1:
            st.write(f"**Event:** {selected_alert['event_type']}")
            st.write(f"**Severity:** {selected_alert['severity']}")
            st.write(f"**Source:** {selected_alert['source']}")
            st.write(f"**Username:** {selected_alert['username']}")

        with detail_col2:
            st.write(f"**Host:** {selected_alert['host']}")
            st.write(f"**Source IP:** {selected_alert['source_ip']}")
            st.write(
                "**Timestamp:** "
                + ("Missing" if pd.isna(selected_alert["timestamp"])
                   else str(selected_alert["timestamp"]))
            )
            st.write(f"**Status:** {selected_alert['status']}")

        st.write("**Description:**")
        st.info(selected_alert["description"])

        existing_review = get_alert_review(selected_alert_id)

        if existing_review:
            st.success(
                "This alert has already been reviewed. "
                "You can update its classification below."
            )

        classifications = [
            "True Positive",
            "False Positive",
            "Needs Review"
        ]

        default_classification = (
            existing_review["classification"]
            if existing_review
            else "Needs Review"
        )

        with st.form("alert_review_form"):

            classification = st.selectbox(
                "Classification",
                classifications,
                index=classifications.index(default_classification)
            )

            severities = ["Low", "Medium", "High", "Critical"]
            severity = st.selectbox(
                "Severity",
                severities,
                index=severities.index(selected_alert["severity"]),
                key=f"severity_{selected_alert_id}"
            )

            statuses = ["New", "In Progress", "Escalated", "Closed"]
            status = st.selectbox(
                "Investigation status",
                statuses,
                index=statuses.index(selected_alert["status"]),
                key=f"status_{selected_alert_id}"
            )

            analyst = st.text_input(
                "Analyst name",
                value=(
                    existing_review["analyst"]
                    if existing_review
                    else "abdelrahman"
                )
            )

            notes = st.text_area(
                "Investigation notes",
                value=(
                    (existing_review["notes"] or "")
                    if existing_review
                    else ""
                ),
                placeholder="Enter your investigation findings..."
            )

            save_review = st.form_submit_button(
                "Save Alert Review"
            )

            if save_review:
                try:
                    save_alert_review(
                        selected_alert_id,
                        classification,
                        analyst,
                        notes,
                        severity=severity,
                        status=status
                    )

                    st.success("Alert review saved successfully!")
                    st.rerun()

                except Exception as error:
                    st.error(f"Could not save review: {error}")

    st.divider()

    st.subheader("Saved Reviews")

    if reviews:
        st.dataframe(
            pd.DataFrame(reviews),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.info("No alerts have been reviewed yet.")


# ==================================================
# INCIDENT CASE MANAGEMENT
# ==================================================

elif page == "Incident Cases":

    st.header("📁 Incident Case Management")

    st.write(
        "Create incident cases, attach related alerts "
        "and track investigation progress."
    )

    # --------------------------------------------------
    # CREATE INCIDENT CASE
    # --------------------------------------------------

    st.subheader("Create a New Incident Case")

    with st.form("create_incident_form"):

        case_title = st.text_input(
            "Incident title",
            placeholder="Example: Suspicious Login Investigation"
        )

        case_description = st.text_area(
            "Incident description",
            placeholder="Describe the incident..."
        )

        created_by = st.text_input(
            "Created by",
            value="abdelrahman"
        )

        case_owner = st.text_input(
            "Case owner",
            value="abdelrahman"
        )

        available_alerts = alerts_df["alert_id"].tolist()

        selected_case_alerts = st.multiselect(
            "Attach alerts to this case",
            available_alerts
        )

        create_case = st.form_submit_button(
            "Create Incident Case"
        )

        if create_case:

            if not case_title.strip():
                st.error("Please enter an incident title.")

            else:
                try:
                    new_case_id = create_incident_case(
                        case_title,
                        case_description,
                        created_by,
                        case_owner
                    )

                    for alert_id in selected_case_alerts:
                        add_alert_to_case(
                            new_case_id,
                            alert_id
                        )

                    st.success(
                        f"Incident case #{new_case_id} created successfully!"
                    )

                    st.rerun()

                except Exception as error:
                    st.error(f"Could not create case: {error}")

    st.divider()

    # --------------------------------------------------
    # EXISTING INCIDENT CASES
    # --------------------------------------------------

    st.subheader("Existing Incident Cases")

    cases = get_all_cases()

    if not cases:

        st.info("No incident cases have been created yet.")

    else:

        cases_df = pd.DataFrame(cases)

        st.dataframe(
            cases_df,
            use_container_width=True,
            hide_index=True
        )

        st.divider()

        st.subheader("Manage an Incident")

        selected_case_id = st.selectbox(
            "Select an incident case",
            [case["case_id"] for case in cases],
            format_func=lambda case_id: next(
                (
                    f"#{case['case_id']} - {case['title']}"
                    for case in cases
                    if case["case_id"] == case_id
                ),
                str(case_id)
            )
        )

        selected_case = next(
            case for case in cases
            if case["case_id"] == selected_case_id
        )

        st.write(f"**Title:** {selected_case['title']}")
        st.write(f"**Description:** {selected_case['description']}")
        st.write(f"**Created by:** {selected_case['created_by']}")
        st.write(f"**Current status:** {selected_case['status']}")
        st.write(f"**Owner:** {selected_case['owner']}")
        st.write(
            f"**Next review action:** {selected_case['next_action'] or '-'}"
        )

        # --------------------------------------------------
        # ATTACHED ALERTS
        # --------------------------------------------------

        st.divider()

        st.subheader("🚨 Attached Alerts")

        attached_alert_ids = get_case_alerts(selected_case_id)

        if attached_alert_ids:
            st.write(", ".join(attached_alert_ids))
        else:
            st.info("No alerts attached to this case.")

        # --------------------------------------------------
        # CASE TIMELINE (alerts and notes)
        # --------------------------------------------------

        st.divider()

        st.subheader("🗓️ Chronological Case Timeline")

        case_alert_records = alerts_df[
            alerts_df["alert_id"].isin(attached_alert_ids)
        ].to_dict(orient="records")

        case_notes = get_case_notes(selected_case_id)

        case_events, undated_events = build_timeline(
            case_alert_records, case_notes
        )

        if case_events:
            st.dataframe(
                pd.DataFrame(case_events),
                use_container_width=True,
                hide_index=True
            )
        else:
            st.info("No alerts or notes for this incident yet.")

        if undated_events:
            st.warning("Alerts with missing timestamps:")
            st.dataframe(
                pd.DataFrame(undated_events),
                use_container_width=True,
                hide_index=True
            )

        # --------------------------------------------------
        # INCIDENT TIMELINE
        # --------------------------------------------------

        st.divider()

        st.subheader("🕒 Incident Activity Timeline")

        timeline = get_case_timeline(selected_case_id)

        if timeline:

            for event in timeline:

                with st.container(border=True):

                    event_col1, event_col2 = st.columns([1, 4])

                    with event_col1:
                        st.caption(event["event_time"])

                    with event_col2:
                        st.markdown(f"**{event['event_type']}**")
                        st.write(event["description"])
                        st.caption(
                            f"Recorded by: {event['analyst']}"
                        )

        else:
            st.info(
                "No timeline events recorded for this incident yet."
            )

        # --------------------------------------------------
        # PDF INCIDENT REPORT EXPORT
        # --------------------------------------------------

        st.divider()

        st.subheader("📄 Export Incident Report")

        if st.button(
            "Generate PDF Report",
            key="generate_pdf_report"
        ):

            try:

                # Convert attached alert IDs into full alert records.
                report_alerts = alerts_df[
                    alerts_df["alert_id"].isin(attached_alert_ids)
                ].to_dict(orient="records")

                report_timeline = get_case_timeline(selected_case_id)

                report_path = generate_incident_report(
                    case=selected_case,
                    alerts=report_alerts,
                    timeline=report_timeline,
                    notes=case_notes,
                    events=case_events,
                    undated=undated_events
                )

                st.success("Incident report generated successfully!")

                with open(report_path, "rb") as pdf_file:

                    st.download_button(
                        label="⬇️ Download Incident Report",
                        data=pdf_file.read(),
                        file_name=f"incident_report_{selected_case_id}.pdf",
                        mime="application/pdf",
                        key=f"download_report_{selected_case_id}"
                    )

            except Exception as error:
                st.error(f"Could not generate report: {error}")

        # --------------------------------------------------
        # UPDATE INCIDENT
        # --------------------------------------------------

        st.divider()

        st.subheader("Update Incident")

        unattached_alerts = [
            alert_id
            for alert_id in alerts_df["alert_id"].tolist()
            if alert_id not in attached_alert_ids
        ]

        with st.form("update_incident_form"):

            new_alerts = st.multiselect(
                "Add additional alerts",
                unattached_alerts
            )

            new_status = st.selectbox(
                "Update case status",
                ["Open", "In Progress", "Closed"],
                index=[
                    "Open",
                    "In Progress",
                    "Closed"
                ].index(selected_case["status"])
            )

            update_case = st.form_submit_button(
                "Update Incident Case"
            )

            if update_case:

                try:

                    for alert_id in new_alerts:
                        add_alert_to_case(
                            selected_case_id,
                            alert_id
                        )

                    update_case_status(
                        selected_case_id,
                        new_status
                    )

                    st.success("Incident case updated successfully!")
                    st.rerun()

                except Exception as error:
                    st.error(f"Could not update case: {error}")

        # --------------------------------------------------
        # OWNER, NEXT ACTION AND CASE NOTES
        # --------------------------------------------------

        with st.form(f"case_details_{selected_case_id}"):

            new_owner = st.text_input(
                "Case owner",
                value=selected_case["owner"] or "",
                key=f"owner_{selected_case_id}"
            )

            next_action = st.text_area(
                "Next review action",
                value=selected_case["next_action"] or "",
                key=f"next_{selected_case_id}"
            )

            if st.form_submit_button("Save Case Details"):
                try:
                    update_case_details(
                        selected_case_id, new_owner, next_action
                    )
                    st.rerun()

                except Exception as error:
                    st.error(f"Could not save case details: {error}")

        with st.form(f"case_note_{selected_case_id}", clear_on_submit=True):

            note_analyst = st.text_input(
                "Analyst name",
                value="abdelrahman",
                key=f"note_analyst_{selected_case_id}"
            )

            case_note = st.text_area(
                "Case note",
                key=f"note_text_{selected_case_id}"
            )

            if st.form_submit_button("Add Case Note"):
                try:
                    add_case_note(selected_case_id, note_analyst, case_note)
                    st.rerun()

                except Exception as error:
                    st.error(f"Could not add note: {error}")
