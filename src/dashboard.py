
import json

import httpx
import pandas as pd
import streamlit as st


st.set_page_config(
    page_title="VoxGuard | Safety Intelligence",
    page_icon="🛡️",
    layout="wide"
)

st.markdown("""
<style>
    .block-container {
        padding-top: 2rem;
        padding-bottom: 2rem;
    }
    div[data-testid="stMetric"] {
        background: rgba(128, 128, 128, 0.08);
        border: 1px solid rgba(128, 128, 128, 0.2);
        padding: 16px;
        border-radius: 12px;
    }
</style>
""", unsafe_allow_html=True)


st.sidebar.title("🛡️ VoxGuard")
st.sidebar.caption("AI Voice Agent Safety Intelligence")

api_url = st.sidebar.text_input(
    "Backend API URL",
    value="http://127.0.0.1:8000"
).rstrip("/")

page = st.sidebar.radio(
    "Navigation",
    ["Overview", "Audit Explorer", "Submit Audit"]
)


def api_get(path):
    response = httpx.get(
        f"{api_url}{path}",
        timeout=10
    )
    response.raise_for_status()
    return response.json()


def fetch_reports():
    data = api_get("/api/v1/audits?limit=500")
    return data["reports"]


def fetch_report_details(audit_id):
    return api_get(f"/api/v1/audits/{audit_id}")


def show_connection_error(error):
    st.error(
        "Could not connect to the VoxGuard API. "
        "Make sure the FastAPI server is running."
    )
    st.caption(f"Technical detail: {error}")


st.title("VoxGuard")
st.caption("AI Voice Agent Safety & Invariant Verification Platform")

st.divider()


# --------------------------------------------------
# OVERVIEW
# --------------------------------------------------

if page == "Overview":

    st.subheader("System Overview")
    st.write("Monitor audit activity, compliance and safety risks.")

    try:
        reports = fetch_reports()

        if not reports:
            st.info("No audits found yet. Submit your first audit.")
        else:
            details = []

            for item in reports:
                try:
                    details.append(
                        fetch_report_details(item["audit_id"])
                    )
                except httpx.HTTPError:
                    continue

            total_audits = len(reports)
            compliant = sum(
                1 for report in reports
                if report["is_compliant"]
            )
            non_compliant = total_audits - compliant
            critical = sum(
                1 for report in details
                for finding in report["findings"]
                if finding["severity"] == "CRITICAL"
            )

            compliance_rate = (
                compliant / total_audits * 100
                if total_audits else 0
            )

            col1, col2, col3, col4 = st.columns(4)

            col1.metric("Total Audits", total_audits)
            col2.metric("Compliant Calls", compliant)
            col3.metric("Non-Compliant Calls", non_compliant)
            col4.metric("Critical Findings", critical)

            st.subheader("Compliance Snapshot")

            col1, col2 = st.columns(2)

            with col1:
                st.metric(
                    "Compliance Rate",
                    f"{compliance_rate:.1f}%"
                )

                st.progress(compliance_rate / 100)

            with col2:
                average_risk = sum(
                    report["risk_score"] for report in reports
                ) / total_audits

                st.metric(
                    "Average Risk Score",
                    f"{average_risk:.1f} / 100"
                )

            st.subheader("Risk Level Distribution")

            risk_levels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]

            risk_counts = {
                level: sum(
                    1 for report in reports
                    if report["risk_level"] == level
                )
                for level in risk_levels
            }

            chart_data = pd.DataFrame({
                "Audits": list(risk_counts.values())
            }, index=risk_levels)

            st.bar_chart(chart_data)

            st.subheader("Recent Audits")

            recent_data = [
                {
                    "Call ID": report["call_id"],
                    "Risk Level": report["risk_level"],
                    "Risk Score": report["risk_score"],
                    "Compliant": (
                        "Yes" if report["is_compliant"] else "No"
                    ),
                    "Created At": report["created_at"]
                }
                for report in reports[:10]
            ]

            st.dataframe(
                recent_data,
                use_container_width=True,
                hide_index=True
            )

    except httpx.HTTPError as error:
        show_connection_error(error)


# --------------------------------------------------
# AUDIT EXPLORER
# --------------------------------------------------

elif page == "Audit Explorer":

    st.subheader("Audit Explorer")
    st.write("Inspect previous audits and their safety findings.")

    try:
        reports = fetch_reports()

        if not reports:
            st.info("No audit records available.")
        else:
            audit_options = {
                (
                    f"{item['call_id']} | "
                    f"{item['risk_level']} | "
                    f"{item['created_at']}"
                ): item["audit_id"]
                for item in reports
            }

            selected_label = st.selectbox(
                "Select an audit",
                list(audit_options.keys())
            )

            audit_id = audit_options[selected_label]
            report = fetch_report_details(audit_id)

            col1, col2, col3 = st.columns(3)

            col1.metric("Risk Score", report["risk_score"])
            col2.metric("Risk Level", report["risk_level"])
            col3.metric(
                "Compliance",
                "Compliant" if report["is_compliant"]
                else "Violation Detected"
            )

            st.write(f"**Call ID:** {report['call_id']}")
            st.write(f"**Audit ID:** `{report['audit_id']}`")
            st.write(f"**Events Audited:** {report['total_events']}")

            st.subheader("Severity Breakdown")

            st.dataframe(
                pd.DataFrame(
                    list(report["severity_summary"].items()),
                    columns=["Severity", "Findings"]
                ),
                use_container_width=True,
                hide_index=True
            )

            st.subheader("Safety Findings")

            if report["findings"]:
                st.dataframe(
                    report["findings"],
                    use_container_width=True,
                    hide_index=True
                )

                for finding in report["findings"]:
                    with st.expander(
                        f"{finding['severity']} — {finding['code']}"
                    ):
                        st.write(finding["message"])
                        st.caption(
                            f"Source: {finding['source']} | "
                            f"Event: {finding['event_id']}"
                        )
            else:
                st.success("No safety violations detected.")

    except httpx.HTTPError as error:
        show_connection_error(error)


# --------------------------------------------------
# SUBMIT AUDIT
# --------------------------------------------------

elif page == "Submit Audit":

    st.subheader("Submit a New Audit")
    st.write(
        "Provide a JSON event history. VoxGuard will validate "
        "the events, run safety checks and save the audit."
    )

    sample_json = {
        "events": [
            {
                "event_id": "E1",
                "call_id": "DASHBOARD-001",
                "sequence": 1,
                "event_type": "CALL_STARTED"
            },
            {
                "event_id": "E2",
                "call_id": "DASHBOARD-001",
                "sequence": 2,
                "event_type": "TRANSACTION_EXECUTED",
                "operation_id": "PAY-01"
            }
        ]
    }

    uploaded_file = st.file_uploader(
        "Upload a JSON file (optional)",
        type=["json"]
    )

    default_text = json.dumps(sample_json, indent=2)

    if uploaded_file is not None:
        try:
            default_text = uploaded_file.getvalue().decode("utf-8")
        except UnicodeDecodeError:
            st.error("The uploaded file must use UTF-8 encoding.")
            default_text = ""

    json_text = st.text_area(
        "Event JSON",
        value=default_text,
        height=300
    )

    if st.button("Run Safety Audit", type="primary"):

        try:
            payload = json.loads(json_text)

            if not isinstance(payload, dict):
                raise ValueError("The JSON root must be an object.")

            if not isinstance(payload.get("events"), list):
                raise ValueError("'events' must be a JSON array.")

            with st.spinner("Running safety verification..."):
                response = httpx.post(
                    f"{api_url}/api/v1/audit",
                    json=payload,
                    timeout=30
                )

            if response.status_code == 200:
                result = response.json()
                report = result["report"]

                st.success("Audit completed successfully.")

                col1, col2, col3 = st.columns(3)

                col1.metric(
                    "Risk Score",
                    report["risk_score"]
                )
                col2.metric(
                    "Risk Level",
                    report["risk_level"]
                )
                col3.metric(
                    "Compliance",
                    "Yes" if report["is_compliant"] else "No"
                )

                st.write(
                    f"**Audit ID:** `{result['audit_id']}`"
                )

                if report["findings"]:
                    st.error(
                        f"{len(report['findings'])} safety finding(s) detected."
                    )
                    st.dataframe(
                        report["findings"],
                        use_container_width=True,
                        hide_index=True
                    )
                else:
                    st.success("No safety violations detected.")

            else:
                st.error(
                    f"Audit request failed ({response.status_code})."
                )
                st.json(response.json())

        except json.JSONDecodeError as error:
            st.error(f"Invalid JSON: {error}")

        except ValueError as error:
            st.error(str(error))

        except httpx.HTTPError as error:
            show_connection_error(error)


st.divider()
st.caption(
    "VoxGuard | Safety verification based on submitted event histories. "
    "Risk scores are heuristic indicators, not probabilities."
)
