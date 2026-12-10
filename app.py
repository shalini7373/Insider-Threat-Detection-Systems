
from flask import (
    Flask, render_template, request,
    send_file, redirect, url_for
)

from detection import analyze_logs
from database import (
    initialize_database,
    update_incident,
    get_incident
)

from io import BytesIO
from pathlib import Path
from werkzeug.utils import secure_filename
from xml.sax.saxutils import escape

from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, PageBreak
)
from reportlab.lib.styles import getSampleStyleSheet


app = Flask(__name__)

initialize_database()


# LOAD AND IDENTIFY ACTIVITIES
def load_incidents():

    df = analyze_logs("activity_logs.csv")
    df = df.reset_index(drop=True)

    df["incident_id"] = [
        f"INC-{i + 1:04d}"
        for i in range(len(df))
    ]

    return df


# DASHBOARD
@app.route("/", methods=["GET"])
def home():

    df = load_incidents()

    total = len(df)
    high = int((df["status"] == "High Risk").sum())
    medium = int((df["status"] == "Medium Risk").sum())
    low = int((df["status"] == "Low Risk").sum())

    # Employee-wise summary
    employee_summary = (
        df.groupby("username")
        .agg(
            total_events=("event", "count"),
            high_risk_events=(
                "status",
                lambda x: (x == "High Risk").sum()
            ),
            medium_risk_events=(
                "status",
                lambda x: (x == "Medium Risk").sum()
            ),
            total_files_accessed=("files_accessed", "sum"),
            total_failed_logins=("failed_logins", "sum"),
            max_risk_score=("risk_score", "max")
        )
        .reset_index()
    )

    employee_summary["review_status"] = (
        employee_summary.apply(
            lambda row: "Needs Review"
            if row["high_risk_events"] > 0
            else "Monitor"
            if row["medium_risk_events"] > 0
            else "Normal",
            axis=1
        )
    )

    employee_summary = employee_summary.to_dict(
        orient="records"
    )

    # Search and risk filter
    search_query = request.args.get("search", "").strip()
    risk_filter = request.args.get("risk", "All")

    filtered_df = df.copy()

    if search_query:
        filtered_df = filtered_df[
            filtered_df["username"].astype(str).str.contains(
                search_query,
                case=False,
                na=False
            )
        ]

    if risk_filter in [
        "High Risk", "Medium Risk", "Low Risk"
    ]:
        filtered_df = filtered_df[
            filtered_df["status"] == risk_filter
        ]

    records = filtered_df.to_dict(orient="records")

    # Load saved incident status and notes
    for record in records:

        saved_status, admin_note = get_incident(
            record["incident_id"]
        )

        record["incident_status"] = saved_status
        record["admin_note"] = admin_note

    return render_template(
        "index.html",
        records=records,
        total=total,
        high=high,
        medium=medium,
        low=low,
        employee_summary=employee_summary,
        search_query=search_query,
        risk_filter=risk_filter
    )


# UPDATE INCIDENT STATUS AND NOTES
@app.route("/update-incident", methods=["POST"])
def update_incident_status():

    incident_id = request.form.get("incident_id", "")
    status = request.form.get("incident_status", "")
    admin_note = request.form.get("admin_note", "").strip()

    allowed_statuses = [
        "Pending",
        "Under Investigation",
        "Resolved"
    ]

    valid_ids = load_incidents()["incident_id"].tolist()

    if incident_id not in valid_ids:
        return "Invalid incident ID", 400

    if status not in allowed_statuses:
        return "Invalid incident status", 400

    update_incident(incident_id, status, admin_note)

    return redirect(url_for("home"))


# DOWNLOAD ALL ACTIVITIES AS CSV
@app.route("/download-report")
def download_report():

    df = load_incidents()

    df["incident_status"] = [
        get_incident(i)[0] for i in df["incident_id"]
    ]

    df["admin_note"] = [
        get_incident(i)[1] for i in df["incident_id"]
    ]

    output = BytesIO()
    output.write(df.to_csv(index=False).encode("utf-8"))
    output.seek(0)

    return send_file(
        output,
        mimetype="text/csv",
        as_attachment=True,
        download_name="security_report.csv"
    )


# DOWNLOAD HIGH-RISK ACTIVITIES AS CSV
@app.route("/download-high-risk")
def download_high_risk():

    df = load_incidents()
    df = df[df["status"] == "High Risk"].copy()

    df["incident_status"] = [
        get_incident(i)[0] for i in df["incident_id"]
    ]

    df["admin_note"] = [
        get_incident(i)[1] for i in df["incident_id"]
    ]

    output = BytesIO()
    output.write(df.to_csv(index=False).encode("utf-8"))
    output.seek(0)

    return send_file(
        output,
        mimetype="text/csv",
        as_attachment=True,
        download_name="high_risk_report.csv"
    )


# INDIVIDUAL INCIDENT PDF
@app.route("/incident-report/<incident_id>")
def incident_report(incident_id):

    df = load_incidents()

    incident = df[df["incident_id"] == incident_id]

    if incident.empty:
        return "Incident not found", 404

    record = incident.iloc[0]

    incident_status, admin_note = get_incident(incident_id)

    output = BytesIO()

    pdf = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=45,
        leftMargin=45,
        topMargin=45,
        bottomMargin=45
    )

    styles = getSampleStyleSheet()
    content = []

    content.append(
        Paragraph(
            "INSIDER THREAT DETECTION SYSTEM",
            styles["Title"]
        )
    )

    content.append(Spacer(1, 15))

    content.append(
        Paragraph(
            "INDIVIDUAL INCIDENT REPORT",
            styles["Heading1"]
        )
    )

    content.append(Spacer(1, 15))

    details = [
        ("Incident ID", incident_id),
        ("Employee", record["username"]),
        ("Timestamp", record["timestamp"]),
        ("Event", record["event"]),
        ("Files Accessed", record["files_accessed"]),
        ("Failed Logins", record["failed_logins"]),
        ("Risk Score", f'{record["risk_score"]}/100'),
        ("Risk Level", record["status"]),
        ("Detection Reason", record["reason"]),
        ("Incident Status", incident_status)
    ]

    for label, value in details:
        content.append(
            Paragraph(
                f"<b>{escape(str(label))}:</b> "
                f"{escape(str(value))}",
                styles["Normal"]
            )
        )
        content.append(Spacer(1, 8))

    content.append(Spacer(1, 12))

    content.append(
        Paragraph(
            "RECOMMENDED MITIGATION STEPS",
            styles["Heading2"]
        )
    )

    for step in str(record["mitigation_steps"]).split("\n"):
        content.append(
            Paragraph(escape(step), styles["Normal"])
        )
        content.append(Spacer(1, 6))

    content.append(Spacer(1, 12))

    content.append(
        Paragraph(
            "ADMIN INVESTIGATION NOTES",
            styles["Heading2"]
        )
    )

    content.append(
        Paragraph(
            escape(str(admin_note or "No investigation notes recorded.")),
            styles["Normal"]
        )
    )

    content.append(Spacer(1, 18))

    content.append(
        Paragraph(
            "Note: This report contains rule-based security alerts. "
            "An administrator should verify the activity before "
            "taking any action.",
            styles["Italic"]
        )
    )

    pdf.build(content)
    output.seek(0)

    return send_file(
        output,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{incident_id}_report.pdf"
    )


# EMPLOYEE-WISE COMPLETE PDF REPORT
@app.route("/employee-report/<employee_name>")
def employee_report(employee_name):

    df = load_incidents()

    employee_df = df[
        df["username"].astype(str) == employee_name
    ].copy()

    if employee_df.empty:
        return "Employee not found", 404

    total = len(employee_df)
    high = int((employee_df["status"] == "High Risk").sum())
    medium = int((employee_df["status"] == "Medium Risk").sum())
    low = int((employee_df["status"] == "Low Risk").sum())

    output = BytesIO()

    pdf = SimpleDocTemplate(
        output,
        pagesize=A4,
        rightMargin=45,
        leftMargin=45,
        topMargin=45,
        bottomMargin=45
    )

    styles = getSampleStyleSheet()
    content = []

    content.append(
        Paragraph(
            "INSIDER THREAT DETECTION SYSTEM",
            styles["Title"]
        )
    )

    content.append(Spacer(1, 15))

    content.append(
        Paragraph(
            "EMPLOYEE-WISE COMPLETE INCIDENT REPORT",
            styles["Heading1"]
        )
    )

    content.append(Spacer(1, 15))

    content.append(
        Paragraph(
            f"Employee: {escape(employee_name)}",
            styles["Heading2"]
        )
    )

    content.append(Spacer(1, 10))

    # Employee summary
    content.append(
        Paragraph("EMPLOYEE ACTIVITY SUMMARY", styles["Heading2"])
    )

    summary = [
        f"Total Activities: {total}",
        f"High Risk Activities: {high}",
        f"Medium Risk Activities: {medium}",
        f"Low Risk Activities: {low}"
    ]

    for item in summary:
        content.append(Paragraph(item, styles["Normal"]))
        content.append(Spacer(1, 6))

    content.append(Spacer(1, 15))

    # All employee incidents
    for index, (_, record) in enumerate(employee_df.iterrows()):

        incident_id = str(record["incident_id"])

        incident_status, admin_note = get_incident(
            incident_id
        )

        content.append(
            Paragraph(
                f"INCIDENT {escape(incident_id)}",
                styles["Heading2"]
            )
        )

        details = [
            ("Timestamp", record["timestamp"]),
            ("Event", record["event"]),
            ("Files Accessed", record["files_accessed"]),
            ("Failed Logins", record["failed_logins"]),
            ("Risk Score", f'{record["risk_score"]}/100'),
            ("Risk Level", record["status"]),
            ("Detection Reason", record["reason"]),
            ("Incident Status", incident_status)
        ]

        for label, value in details:
            content.append(
                Paragraph(
                    f"<b>{escape(str(label))}:</b> "
                    f"{escape(str(value))}",
                    styles["Normal"]
                )
            )
            content.append(Spacer(1, 5))

        content.append(Spacer(1, 8))

        content.append(
            Paragraph(
                "RECOMMENDED MITIGATION STEPS",
                styles["Heading3"]
            )
        )

        for step in str(record["mitigation_steps"]).split("\n"):
            content.append(
                Paragraph(escape(step), styles["Normal"])
            )
            content.append(Spacer(1, 5))

        content.append(Spacer(1, 8))

        content.append(
            Paragraph(
                "ADMIN INVESTIGATION NOTES",
                styles["Heading3"]
            )
        )

        note = admin_note or "No investigation notes recorded."

        content.append(
            Paragraph(
                escape(str(note)),
                styles["Normal"]
            )
        )

        content.append(Spacer(1, 18))

    content.append(
        Paragraph(
            "Note: These alerts are rule-based. "
            "An administrator should verify each activity "
            "before taking action.",
            styles["Italic"]
        )
    )

    pdf.build(content)
    output.seek(0)

    safe_name = secure_filename(employee_name) or "employee"

    return send_file(
        output,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"{safe_name}_complete_report.pdf"
    )


if __name__ == "__main__":
    app.run(debug=True)
