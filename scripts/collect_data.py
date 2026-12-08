#!/usr/bin/env python3

import sys
import csv
import shutil
import subprocess
import re
from datetime import datetime, timezone
from pathlib import Path

MITM_DIR = Path("/root/MITM_data")
RAW_DIR = Path("/root/honeypots/data/raw")
HONEYPOTS = ["hp1", "hp2", "hp3", "hp4"]

def read_session_events(hp):
  """Read START and END events recorded by the MITM."""

  log_file = MITM_DIR / hp / "logins" / "session_events.csv"

  if not log_file.exists():
    print(f"[{hp}] No session events found.")
    return []

  events = []

  with log_file.open("r", encoding="utf-8", newline="") as file:
    reader = csv.reader(file, delimiter=";")

    for row in reader:
      if len(row) != 4:
        continue

      timestamp, event_type, session_id, attacker_ip = row

      events.append({
        "timestamp": datetime.fromisoformat(timestamp.replace("Z", "+00:00")),
        "event": event_type,
        "session_id": session_id,
        "attacker_ip": attacker_ip
      })

  return events

def read_audit_events(hp, run_id):
  """Retrieve audit events for one specific experiment run."""

  result = subprocess.run(
    ["ausearch", "-k", run_id, "--raw"],
    capture_output=True,
    text=True
  )

  if result.returncode == 1 and not result.stdout.strip():
    return ""

  if result.returncode != 0:
    raise RuntimeError(
      f"[{hp}] ausearch failed: {result.stderr.strip()}"
    )

  return result.stdout

def process_audit_events(audit_events):
  """Extract successful PII file reads from raw auditd logs."""

  file_accesses = []

  for line in audit_events.splitlines():
    if not line.startswith("type=SYSCALL"):
      continue

    if "success=yes" not in line:
      continue

    syscall = re.search(r"\bsyscall=(\d+)", line)

    if syscall is None or syscall.group(1) not in ("2", "257", "437"):
      continue

    timestamp = re.search(
      r"msg=audit\((\d+(?:\.\d+)?):(\d+)\)",
      line
    )

    if timestamp is None:
      continue

    event_id = timestamp.group(2)

    path = re.search(
      rf'type=PATH msg=audit\([\d.]+:{event_id}\):.*?name="([^"]*CUST-\d+\.json)"',
      audit_events
    )

    if path is None:
      continue

    process = re.search(r'\bcomm="([^"]+)"', line)
    pid = re.search(r"\bpid=(\d+)", line)

    file_accesses.append({
      "timestamp": datetime.fromtimestamp(
        float(timestamp.group(1)),
        tz=timezone.utc
      ).isoformat(),
      "event_id": event_id,
      "filename": Path(path.group(1)).name,
      "process": process.group(1) if process else "",
      "pid": pid.group(1) if pid else ""
    })

  return file_accesses

def match_file_accesses(sessions, file_accesses):
  """Count unique PII files accessed during each session."""

  for session in sessions:
    start = datetime.fromisoformat(session["start_time"])
    end = datetime.fromisoformat(session["end_time"])

    accessed_files = set()

    for access in file_accesses:
      timestamp = datetime.fromisoformat(access["timestamp"])

      if start <= timestamp <= end:
        accessed_files.add(access["filename"])

    session["files_accessed"] = len(accessed_files)

  return sessions

def process_sessions(events):
  """Match START and END events and calculate session durations."""

  active_sessions = {}
  completed_sessions = []

  for event in events:
    session_id = event["session_id"]

    if event["event"] == "START":
      active_sessions[session_id] = event

    elif event["event"] == "END":
      start_event = active_sessions.pop(session_id, None)

      if start_event is None:
        continue

      duration = (
        event["timestamp"] - start_event["timestamp"]
      ).total_seconds()

      completed_sessions.append({
        "session_id": session_id,
        "attacker_ip": start_event["attacker_ip"],
        "start_time": start_event["timestamp"].isoformat(),
        "end_time": event["timestamp"].isoformat(),
        "duration_seconds": round(duration, 3)
      })

  return completed_sessions

def get_current_assignment(hp):
  """Read the latest PII assignment for a honeypot."""

  history_file = RAW_DIR / hp / "experiment_history.csv"

  if not history_file.exists():
    raise FileNotFoundError(f"No experiment history for {hp}")

  with history_file.open("r", newline="", encoding="utf-8") as file:
    rows = list(csv.DictReader(file))

  if not rows:
    raise ValueError(f"No experiment assignments found for {hp}")

  latest = rows[-1]

  return {
    "profile": latest["profile"],
    "pii_count": int(latest["pii_count"]),
    "timestamp": latest["timestamp"]
  }

def get_current_run(hp):
  """Read the current deployment metadata."""

  run_file = RAW_DIR / hp / "current_run.csv"

  if not run_file.exists():
    print(f"[{hp}] No current run metadata found.")
    return None

  with run_file.open("r", newline="", encoding="utf-8") as file:
    reader = csv.DictReader(file)
    return next(reader, None)

def archive_session_events(hp, run):
  """Archive the MITM session events for one experiment run."""

  pii_count = run["pii_count"]
  run_id = run["run_id"]

  source = MITM_DIR / hp / "logins" / "session_events.csv"

  archive_dir = Path("/root/HP_data") / f"pii_{pii_count}" / run_id
  archive_dir.mkdir(parents=True, exist_ok=True)

  destination = archive_dir / "session_events.csv"

  if not source.exists():
    raise FileNotFoundError(f"Missing MITM session log: {source}")

  shutil.copy2(source, destination)

  print(f"[{hp}] Archived session events to {destination}")

def archive_audit_events(hp, run, audit_events):
  """Archive raw auditd events for the current experiment run."""

  archive_dir = (
    Path("/root/HP_data")
    / f"pii_{run['pii_count']}"
    / run["run_id"]
  )

  archive_dir.mkdir(parents=True, exist_ok=True)

  output_file = archive_dir / "audit_events.log"

  with output_file.open("w", encoding="utf-8") as file:
    file.write(audit_events)

  print(f"[{hp}] Archived audit events to {output_file}")

def save_processed_sessions(hp, run, sessions):
  """Save completed sessions for the current experiment run."""

  archive_dir = (
    Path("/root/HP_data")
    / f"pii_{run['pii_count']}"
    / run["run_id"]
  )

  archive_dir.mkdir(parents=True, exist_ok=True)

  output_file = archive_dir / "sessions.csv"

  fields = [
    "session_id",
    "attacker_ip",
    "start_time",
    "end_time",
    "duration_seconds",
    "files_accessed"
  ]

  with output_file.open("w", newline="", encoding="utf-8") as file:
    writer = csv.DictWriter(file, fieldnames=fields)
    writer.writeheader()
    writer.writerows(sessions)

  print(f"[{hp}] Saved {len(sessions)} sessions to {output_file}")

def save_file_accesses(hp, run, file_accesses):
  """Save parsed PII file-access events for one experiment run."""

  archive_dir = (
    Path("/root/HP_data")
    / f"pii_{run['pii_count']}"
    / run["run_id"]
  )

  archive_dir.mkdir(parents=True, exist_ok=True)

  output_file = archive_dir / "file_accesses.csv"

  fields = [
    "timestamp",
    "event_id",
    "filename",
    "process",
    "pid"
  ]

  with output_file.open("w", newline="", encoding="utf-8") as file:
    writer = csv.DictWriter(file, fieldnames=fields)
    writer.writeheader()
    writer.writerows(file_accesses)

  print(f"[{hp}] Saved {len(file_accesses)} file accesses to {output_file}")

def main():
  if len(sys.argv) != 2 or sys.argv[1] not in HONEYPOTS:
    print("Usage: python3 collect_data.py <hp1|hp2|hp3|hp4>")
    sys.exit(1)

  hp = sys.argv[1]

  run = get_current_run(hp)

  if not run:
    raise RuntimeError(f"[{hp}] Current run metadata missing")

  audit_events = read_audit_events(hp, run["run_id"])

  print(f"[{hp}] Retrieved {len(audit_events)} characters of audit data.")
  file_accesses = process_audit_events(audit_events)

  print(f"[{hp}] Found {len(file_accesses)} PII file access events.")

  for access in file_accesses:
    print(
      f"File: {access['filename']} | "
      f"Process: {access['process']} | "
      f"PID: {access['pid']}"
    )

  events = read_session_events(hp)
  sessions = process_sessions(events)
  sessions = match_file_accesses(sessions, file_accesses)

  assignment = get_current_assignment(hp)

  print(f"[{hp}] PII condition: {assignment['pii_count']}")
  print(f"[{hp}] Assignment timestamp: {assignment['timestamp']}")

  print(f"[{hp}] Found {len(sessions)} completed sessions.")

  for session in sessions:
    print(
      f"Session: {session['session_id']} | "
      f"IP: {session['attacker_ip']} | "
      f"Duration: {session['duration_seconds']} seconds | "
      f"Files accessed: {session['files_accessed']}"
    )

  if run:
    print(f"[{hp}] Run ID: {run['run_id']}")
    archive_session_events(hp, run)
    save_processed_sessions(hp, run, sessions)
    archive_audit_events(hp, run, audit_events)
    save_file_accesses(hp, run, file_accesses)

if __name__ == "__main__":
  main()
