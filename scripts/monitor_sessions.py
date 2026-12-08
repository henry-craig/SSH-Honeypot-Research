#!/usr/bin/env python3

import sys
import csv
import time
import threading
import subprocess
from pathlib import Path
from datetime import datetime, timezone

PROJECT_DIR = Path("/root/honeypots")
MITM_DIR = Path("/root/MITM_data")

RECYCLE_SCRIPT = PROJECT_DIR / "scripts/recycle.py"

SESSION_TIMEOUT = 60 * 60  # 1 hour
CHECK_INTERVAL = 2         # Check every 2 seconds


def parse_timestamp(value):
    value = value.replace("Z", "+00:00")
    timestamp = datetime.fromisoformat(value)

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    return timestamp


def read_sessions(hp):
    log_file = MITM_DIR / hp / "logins" / "session_events.csv"

    active_sessions = {}
    seen_sessions = set()

    if not log_file.exists():
        return active_sessions, seen_sessions

    with open(log_file, "r") as file:
        reader = csv.reader(file, delimiter=";")

        for row in reader:
            if len(row) < 4:
                continue

            timestamp, event, session_id, attacker_ip = row[:4]

            try:
                event_time = parse_timestamp(timestamp)
            except ValueError:
                continue

            if event == "START":
                active_sessions[session_id] = {
                    "start": event_time,
                    "ip": attacker_ip
                }
                seen_sessions.add(session_id)

            elif event == "END":
                active_sessions.pop(session_id, None)
                seen_sessions.add(session_id)

    return active_sessions, seen_sessions


def recycle_honeypot(hp, reason):
  print(f"[{hp}] {reason}", flush=True)
  print(f"[{hp}] Recycling honeypot...", flush=True)

  while True:
    result = subprocess.run(
      ["python3", str(RECYCLE_SCRIPT), hp],
      capture_output=True,
      text=True
    )

    if result.stdout:
      print(result.stdout, end="", flush=True)

    if result.stderr:
      print(result.stderr, end="", file=sys.stderr, flush=True)

    if result.returncode == 0:
      print(f"[{hp}] Recycle complete. Monitoring restarted.", flush=True)
      return

    # A temporary lock conflict is not a fatal error.
    if "already being recycled" in result.stdout + result.stderr:
      print(f"[{hp}] Recycling lock busy. Retrying in 5 seconds...", flush=True)
      time.sleep(5)
      continue

    # Other failures still need investigation.
    print(f"[{hp}] Recycling failed. Stopping monitoring for {hp}.", flush=True)
    sys.exit(1)

def monitor(hp):
    print(f"Monitoring {hp}...")

    while True:
        active, seen = read_sessions(hp)

        # Check whether any attacker has been connected for one hour.
        now = datetime.now(timezone.utc)

        for session_id, session in active.items():
            duration = (now - session["start"]).total_seconds()

            if duration >= SESSION_TIMEOUT:
                recycle_honeypot(
                    hp,
                    f"Session {session_id} reached the one-hour limit."
                )
                break
        else:
            # Recycle after all attackers have disconnected.
            if seen and not active:
                recycle_honeypot(
                    hp,
                    "All attacker sessions have ended."
                )

            else:
                time.sleep(CHECK_INTERVAL)
                continue

        # Wait for the new experiment to start.
        time.sleep(CHECK_INTERVAL)


if __name__ == "__main__":
  honeypots = ["hp1", "hp2", "hp3", "hp4"]

  threads = []

  for hp in honeypots:
    thread = threading.Thread(target=monitor, args=(hp,))
    thread.start()
    threads.append(thread)

  for thread in threads:
    thread.join()
