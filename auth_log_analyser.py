from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, List, Set


@dataclass
class LoginEvent:
    timestamp: datetime
    username: str
    status: str


@dataclass
class IpSummary:
    failed_attempts: int = 0
    successful_attempts: int = 0
    usernames: Set[str] = field(default_factory=set)
    events: List[LoginEvent] = field(default_factory=list)


def detect_failed_burst(
    events: List[LoginEvent],
    window_minutes: int = 5,
) -> int:
    """
    Find the largest number of failed login attempts made
    within any five-minute period.
    """

    failed_times = sorted(
        event.timestamp
        for event in events
        if event.status == "FAILED"
    )

    if not failed_times:
        return 0

    max_attempts = 0
    left = 0
    window = timedelta(minutes=window_minutes)

    for right in range(len(failed_times)):
        while failed_times[right] - failed_times[left] > window:
            left += 1

        attempts_in_window = right - left + 1
        max_attempts = max(max_attempts, attempts_in_window)

    return max_attempts


def classify_alert(
    failed_attempts: int,
    unique_usernames: int,
    max_failures_in_window: int,
) -> tuple[int, str, str, str]:
    """
    Calculate the risk score, risk level, alert category,
    and human-readable reason.
    """

    score = failed_attempts

    if unique_usernames >= 3:
        score += 5

    if max_failures_in_window >= 5:
        score += 5

    if failed_attempts >= 10:
        score += 5

    if unique_usernames >= 3 and max_failures_in_window >= 5:
        alert_category = "Possible password spraying"

    elif max_failures_in_window >= 5:
        alert_category = "Rapid repeated login failures"

    elif failed_attempts >= 3:
        alert_category = "Repeated login failures"

    else:
        alert_category = "Normal or low-volume activity"

    if score >= 15:
        risk_level = "HIGH"

    elif score >= 7:
        risk_level = "MEDIUM"

    else:
        risk_level = "LOW"

    reasons = []

    if unique_usernames >= 3:
        reasons.append(f"{unique_usernames} accounts targeted")

    if max_failures_in_window >= 5:
        reasons.append(
            f"{max_failures_in_window} failures within 5 minutes"
        )

    if failed_attempts >= 10:
        reasons.append("high total failure volume")

    if not reasons:
        reasons.append("no strong suspicious pattern detected")

    reason = "; ".join(reasons)

    return score, risk_level, alert_category, reason




def parse_timestamp(
    raw_timestamp: str,
    row_number: int,
) -> datetime:
    """
    Convert the timestamp text from the CSV into a Python datetime.
    """

    try:
        return datetime.fromisoformat(raw_timestamp.strip())

    except ValueError as error:
        raise ValueError(
            f"Invalid timestamp on row {row_number}: "
            f"{raw_timestamp}"
        ) from error


def analyse_logs(
    input_file: Path,
) -> Dict[str, IpSummary]:
    """
    Read the CSV file and group login activity by source IP.
    """

    summaries: Dict[str, IpSummary] = defaultdict(IpSummary)

    with input_file.open(
        "r",
        newline="",
        encoding="utf-8",
    ) as file:

        reader = csv.DictReader(file)

        required_columns = {
            "timestamp",
            "source_ip",
            "username",
            "status",
        }

        if not reader.fieldnames or not required_columns.issubset(
            reader.fieldnames
        ):
            raise ValueError(
                "CSV must contain: timestamp, source_ip, "
                "username, status"
            )

        for row_number, row in enumerate(reader, start=2):
            timestamp = parse_timestamp(
                row["timestamp"],
                row_number,
            )

            source_ip = row["source_ip"].strip()
            username = row["username"].strip()
            status = row["status"].strip().upper()

            if not source_ip or not username:
                print(
                    f"Skipping row {row_number}: "
                    f"missing IP or username"
                )
                continue

            if status not in {"FAILED", "SUCCESS"}:
                print(
                    f"Skipping row {row_number}: "
                    f"unknown status '{status}'"
                )
                continue

            summary = summaries[source_ip]

            summary.usernames.add(username)

            summary.events.append(
                LoginEvent(
                    timestamp=timestamp,
                    username=username,
                    status=status,
                )
            )

            if status == "FAILED":
                summary.failed_attempts += 1

            else:
                summary.successful_attempts += 1

    return summaries


def write_report(
    summaries: Dict[str, IpSummary],
    output_file: Path,
) -> None:
    """
    Create the final CSV report.
    """

    rows = []

    for source_ip, summary in summaries.items():
        unique_usernames = len(summary.usernames)

        max_failures_in_window = detect_failed_burst(
            summary.events
        )

        (
            risk_score,
            risk_level,
            alert_category,
            reason,
        ) = classify_alert(
            summary.failed_attempts,
            unique_usernames,
            max_failures_in_window,
        )

        rows.append(
            {
                "source_ip": source_ip,
                "failed_attempts": summary.failed_attempts,
                "successful_attempts":
                    summary.successful_attempts,
                "unique_usernames_targeted":
                    unique_usernames,
                "max_failures_in_5_minutes":
                    max_failures_in_window,
                "alert_category": alert_category,
                "risk_score": risk_score,
                "risk_level": risk_level,
                "reason": reason,
            }
        )

    rows.sort(
        key=lambda row: row["risk_score"],
        reverse=True,
    )

    fieldnames = [
        "source_ip",
        "failed_attempts",
        "successful_attempts",
        "unique_usernames_targeted",
        "max_failures_in_5_minutes",
        "alert_category",
        "risk_score",
        "risk_level",
        "reason",
    ]

    with output_file.open(
        "w",
        newline="",
        encoding="utf-8",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fieldnames,
        )

        writer.writeheader()
        writer.writerows(rows)

    print(
        f"\nAnalysed {len(summaries)} "
        f"unique IP addresses."
    )

    print(
        f"Report written to: {output_file}\n"
    )

    print("Top findings:")

    for row in rows[:5]:
        print(
            f"- {row['source_ip']}: "
            f"{row['risk_level']} | "
            f"{row['alert_category']} | "
            f"score={row['risk_score']} | "
            f"failures={row['failed_attempts']} | "
            f"accounts="
            f"{row['unique_usernames_targeted']} | "
            f"max_5_min="
            f"{row['max_failures_in_5_minutes']}"
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Analyse authentication logs and create "
            "a time-aware security report."
        )
    )

    parser.add_argument(
        "--input",
        default="sample_auth_logs.csv",
        help="Path to the authentication log CSV file.",
    )

    parser.add_argument(
        "--output",
        default="security_report.csv",
        help="Path for the generated security report.",
    )

    args = parser.parse_args()

    input_file = Path(args.input)
    output_file = Path(args.output)

    if not input_file.exists():
        raise FileNotFoundError(
            f"Input file not found: {input_file}"
        )

    summaries = analyse_logs(input_file)

    write_report(
        summaries,
        output_file,
    )


if __name__ == "__main__":
    main()