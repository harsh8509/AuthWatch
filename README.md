# AuthWatch

AuthWatch is a Python-based authentication log triage tool that identifies suspicious login behaviour and converts raw login events into a clear, risk-ranked security report.

The project demonstrates how simple automation can help reduce repetitive manual review and support faster investigation of potentially suspicious authentication activity.

## Problem

Authentication systems can generate a large number of login events every day.

Most of these events are harmless, such as:

- a user entering the wrong password
- a successful login
- a small number of failed attempts
- an employee retrying after forgetting credentials

The challenge is that suspicious activity may be hidden inside this normal behaviour.

For example, one IP address may attempt to access several different user accounts within a short period. This can indicate a password-spraying attempt.

Reviewing every login event manually is slow, repetitive, and inefficient.

## Solution

AuthWatch automates the first stage of authentication-log triage.

The script reads login events from a CSV file and groups them by source IP address.

It then calculates:

- total failed login attempts
- total successful login attempts
- number of unique usernames targeted
- maximum failed attempts within a five-minute window
- alert category
- risk score
- risk level
- a human-readable reason for the result

The final output is written to a CSV report and sorted from the highest-risk IP address to the lowest.

## Detection Logic

AuthWatch uses simple and explainable detection rules.

### Possible Password Spraying

This alert is triggered when:

- one IP address targets at least three different accounts
- at least five failed login attempts occur within five minutes

Example:

```text
One IP attempts to access Alice, Bob, Charlie, and David within a short period.
```

### Rapid Repeated Login Failures

This alert is triggered when:

- at least five failed login attempts occur within five minutes
- fewer than three accounts are targeted

Example:

```text
One IP repeatedly attempts to access the same user account.
```

### Repeated Login Failures

This alert is triggered when:

- at least three failed login attempts are detected
- the activity does not meet the stronger rapid-attack conditions

### Normal or Low-Volume Activity

This category is used when no strong suspicious pattern is detected.

## Risk Scoring

The risk score is calculated using the following rules:

- one point for each failed login attempt
- five additional points if three or more accounts are targeted
- five additional points if five or more failures occur within five minutes
- five additional points if the total number of failed attempts reaches ten or more

Risk levels are assigned as follows:

- `HIGH` for scores of 15 or above
- `MEDIUM` for scores between 7 and 14
- `LOW` for scores below 7

## Sample Output

Example terminal output:

```text
Analysed 4 unique IP addresses.
Report written to: security_report.csv

Top findings:
- 203.0.113.10: HIGH | Possible password spraying | score=25 | failures=10 | accounts=4 | max_5_min=10
- 198.51.100.22: MEDIUM | Rapid repeated login failures | score=10 | failures=5 | accounts=1 | max_5_min=5
- 192.0.2.15: LOW | Normal or low-volume activity | score=2 | failures=2 | accounts=1 | max_5_min=2
- 192.0.2.30: LOW | Normal or low-volume activity | score=0 | failures=0 | accounts=1 | max_5_min=0
```

## Project Structure

```text
AuthWatch/
├── auth_log_analyser.py
├── sample_auth_logs.csv
├── security_report.csv
├── README.md
└── .gitignore
```

## Input Format

The input CSV file must contain the following columns:

```text
timestamp
source_ip
username
status
```

Example:

```csv
timestamp,source_ip,username,status
2026-07-18T09:00:01,203.0.113.10,alice,FAILED
2026-07-18T09:00:12,203.0.113.10,bob,FAILED
2026-07-18T09:00:25,203.0.113.10,charlie,FAILED
```

Allowed status values are:

```text
FAILED
SUCCESS
```

## How to Run

Make sure Python 3 is installed.

Open the project folder in PyCharm, VS Code, or another code editor.

Run:

```bash
python auth_log_analyser.py
```

On some systems, use:

```bash
python3 auth_log_analyser.py
```

The script reads:

```text
sample_auth_logs.csv
```

and generates:

```text
security_report.csv
```

No external Python packages are required.

## Output Report

The generated `security_report.csv` contains:

- source IP address
- failed login attempts
- successful login attempts
- unique usernames targeted
- maximum failures within five minutes
- alert category
- risk score
- risk level
- reason for the result

The report is sorted by risk score so that the most suspicious activity appears first.

## What I Learned

This project helped me understand how to:

- read and process CSV data with Python
- group security events by source IP address
- work with timestamps and rolling time windows
- translate suspicious behaviour into detection rules
- create simple and explainable risk scoring
- generate structured security reports
- think about automation from a SOC analyst perspective
- distinguish normal login activity from suspicious patterns

## Limitations

This project is intentionally simple and educational.

It does not currently include:

- real-time log ingestion
- threat-intelligence enrichment
- IP geolocation
- device analysis
- user-behaviour analysis
- account lockout information
- false-positive tuning
- database storage
- dashboards or visualisations
- SIEM integration
- automated blocking
- automated incident response

The detection thresholds are fixed and may not be suitable for every environment.

A production-ready solution would require more context, testing, tuning, and continuous monitoring.

## Future Improvements

Possible next steps include:

- making the five-minute window configurable
- adding command-line thresholds
- detecting successful login after repeated failures
- adding threat-intelligence checks
- adding IP geolocation
- generating charts or dashboards
- supporting JSON output
- connecting the tool to live authentication logs
- integrating the detection logic with a SIEM platform
- sending alerts for high-risk findings

## Author

**Harsh Bhavsar**

Software Development | DevSecOps | Information Security | AI

This project was developed as part of my practical learning and professional portfolio.

## Project Status

Actively maintained and developed as a portfolio project.

## Disclaimer

AuthWatch is an educational project created for learning and portfolio demonstration.

It should not be treated as a production intrusion-detection system without further testing, validation, and tuning.

## Copyright

Copyright © 2026 Harsh Bhavsar.