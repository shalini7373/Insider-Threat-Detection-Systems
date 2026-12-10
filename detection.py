
import pandas as pd


def analyze_logs(csv_path="activity_logs.csv"):

    # Read employee activity logs
    df = pd.read_csv(csv_path)

    # Clean column names
    df.columns = df.columns.str.strip().str.lower()

    # Required CSV columns
    required_columns = [
        "username",
        "timestamp",
        "event",
        "files_accessed",
        "failed_logins"
    ]

    # Validate CSV columns
    missing = [
        col for col in required_columns
        if col not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Missing CSV columns: {missing}"
        )

    # Convert numeric fields
    df["files_accessed"] = pd.to_numeric(
        df["files_accessed"],
        errors="coerce"
    ).fillna(0)

    df["failed_logins"] = pd.to_numeric(
        df["failed_logins"],
        errors="coerce"
    ).fillna(0)

    # Detection function
    def detect(row):

        score = 0
        reasons = []
        mitigation = []

        timestamp = pd.to_datetime(
            row["timestamp"],
            errors="coerce"
        )

        hour = (
            timestamp.hour
            if pd.notna(timestamp)
            else 12
        )

        # Rule 1: Unusual login time
        if hour < 6 or hour >= 22:

            score += 30

            reasons.append(
                "Unusual login time"
            )

            mitigation.append(
                "Verify whether the activity was authorized."
            )

        # Rule 2: Excessive file access
        if row["files_accessed"] > 20:

            score += 40

            reasons.append(
                "Excessive file access"
            )

            mitigation.append(
                "Review file-access logs and verify permissions."
            )

        # Rule 3: Multiple failed login attempts
        if row["failed_logins"] >= 5:

            score += 30

            reasons.append(
                "Multiple failed logins"
            )

            mitigation.append(
                "Review authentication logs and investigate suspicious attempts."
            )

        # Risk classification
        if score >= 60:

            status = "High Risk"

        elif score >= 30:

            status = "Medium Risk"

        else:

            status = "Low Risk"

        # Default mitigation
        if not mitigation:

            mitigation.append(
                "Continue routine monitoring and retain activity records."
            )

        # Combine detection results
        reason = (
            ", ".join(reasons)
            if reasons
            else "Normal activity"
        )

        mitigation_steps = "\n".join(
            f"{i + 1}. {step}"
            for i, step in enumerate(mitigation)
        )

        return pd.Series([
            score,
            status,
            reason,
            mitigation_steps
        ])

    # Apply detection to every employee activity
    df[
        [
            "risk_score",
            "status",
            "reason",
            "mitigation_steps"
        ]
    ] = df.apply(
        detect,
        axis=1
    )

    return df
