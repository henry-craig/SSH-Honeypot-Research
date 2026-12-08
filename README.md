# Team Honeypot Research Project

A high-interaction SSH honeypot research project using LXC containers to investigate how varying amounts of synthetic personally identifiable information (PII) influence attacker behavior.

**Data Collection Period:** November 13 – December 7, 2026

## Scripts

- `recycle.py` — Archives collected data, recreates honeypot containers, randomly assigns PII configurations, and restarts monitoring services.

- `gen_pii.py` — Generates synthetic PII records in JSON format based on the assigned experimental configuration.

- `data_collect.py` — Processes session events and audit logs to calculate session durations and track PII file access before archiving the collected data.

- `monitor_sessions.py` — Monitors active attacker sessions, enforces session timeouts, and triggers container recycling.

- `export.py` — Consolidates archived session data and MITM logs into an Excel workbook containing session measurements, command frequencies, and summary statistics for analysis.

## Dataset

- `honeypot_results.xlsx` — Contains processed data from 16,897 SSH honeypot sessions, including session durations, PII file accesses, command counts, and command frequencies across all four PII configurations (0, 10, 50, and 100 records).

Attacker IP addresses have been replaced with consistent anonymous identifiers to protect privacy while preserving the ability to identify repeated connections. All numerical measurements remain unchanged.