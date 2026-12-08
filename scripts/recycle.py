#!/usr/bin/env python3

import csv
import fcntl
import os
import random
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

PROJECT_DIR = Path("/root/honeypots")
RAW_BASE = PROJECT_DIR / "data/raw"
GENERATED_BASE = PROJECT_DIR / "data/generated"
ARCHIVE_BASE = Path("/root/HP_data")
MITM_DATA_BASE = Path("/root/MITM_data")

BASE = "hp-base"

PROFILES = {
  "hp1": "172-20-0-2",
  "hp2": "172-20-0-3",
  "hp3": "172-20-0-4",
  "hp4": "172-20-0-5"
}

PII_OPTIONS = [0, 10, 50, 100]
RECORDS_DIR = "/srv/customer-data/records"

# Adjust this to match the actual MITM startup command.
MITM_DIR = PROJECT_DIR / "MITM/mitm"
MITM_COMMAND = ["node", "index.js", "mitm_hp1.js"]

# The LXD storage pool path within its mount namespace.
LXD_STORAGE = Path(
  "/var/snap/lxd/common/lxd/storage-pools/default/containers"
)

AUDITCTL_HOST = "/proc/1/root/usr/sbin/auditctl"
AUDIT_LIBS = (
  "/proc/1/root/lib/x86_64-linux-gnu:"
  "/proc/1/root/usr/lib/x86_64-linux-gnu"
)


def run(command, check=True, capture=False, cwd=None):
  print("+", " ".join(map(str, command)), flush=True)

  return subprocess.run(
    list(map(str, command)),
    check=check,
    text=True,
    capture_output=capture,
    cwd=cwd
  )


def container_exists(name):
  result = run(
    ["lxc", "info", name],
    check=False,
    capture=True
  )
  return result.returncode == 0


def container_running(name):
  result = run(
    ["lxc", "info", name],
    capture=True
  )
  return bool(re.search(
    r"^Status:\s+Running",
    result.stdout,
    re.MULTILINE
  ))


def session_log(hp):
  return MITM_DATA_BASE / hp / "logins/session_events.csv"


def active_sessions(hp):
  path = session_log(hp)

  if not path.exists():
    return 0

  active = set()

  with path.open(newline="") as f:
    reader = csv.reader(f, delimiter=";")

    for row in reader:
      if len(row) < 4:
        raise RuntimeError("Malformed MITM session log")

      event = row[1].strip()
      session_id = row[2].strip()

      if event == "START":
        active.add(session_id)
      elif event == "END":
        active.discard(session_id)

  return len(active)


def screen_name(hp):
  return f"mitm_{hp}"


def stop_mitm(hp):
  name = screen_name(hp)

  result = run(
    ["screen", "-ls"],
    check=False,
    capture=True
  )

  if re.search(rf"\d+\.{re.escape(name)}\s", result.stdout):
    print(f"[{hp}] Stopping MITM...")
    run(["screen", "-S", name, "-X", "quit"])

    time.sleep(2)

def finalize_interrupted_sessions(hp):
  log_file = session_log(hp)

  if not log_file.exists():
    return

  active = {}

  for line in log_file.read_text().splitlines():
    parts = line.strip().split(";")

    if len(parts) != 4:
      continue

    timestamp, event, session_id, attacker_ip = parts

    if event == "START":
      active[session_id] = attacker_ip

    elif event == "END":
      active.pop(session_id, None)

  if not active:
    return

  end_time = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

  with log_file.open("a") as file:
    for session_id, attacker_ip in active.items():
      file.write(
        f"{end_time};END;{session_id};{attacker_ip}\n"
      )

  print(f"[{hp}] Finalized {len(active)} interrupted session(s)")

def start_mitm(hp):
  name = screen_name(hp)

  mitm_dir = PROJECT_DIR / "MITM/mitm"
  config = f"mitm_{hp}.js"
  log_dir = MITM_DATA_BASE / hp
  log_dir.mkdir(parents=True, exist_ok=True)

  command = (
    f"cd {mitm_dir} && "
    f"node index.js {config} >> {log_dir}/mitm.log 2>&1"
  )

  run([
    "screen", "-dmS", name,
    "bash", "-c", command
  ])

  time.sleep(2)

  result = run(
    ["screen", "-ls"],
    check=False,
    capture=True
  )

  if not re.search(rf"\d+\.{re.escape(name)}\s", result.stdout):
    raise RuntimeError(f"[{hp}] MITM failed to start")

  print(f"[{hp}] MITM started in Screen: {name}")


def archive_data(hp):
  print(f"[{hp}] Archiving existing deployment...")

  run([
    "python3",
    PROJECT_DIR / "scripts/collect_data.py",
    hp
  ])

  raw_dir = RAW_BASE / hp
  metadata = raw_dir / "current_run.csv"

  if not metadata.exists():
    raise RuntimeError("Current run metadata missing")

  with metadata.open(newline="") as f:
    rows = list(csv.DictReader(f))

  if len(rows) != 1:
    raise RuntimeError("Invalid current run metadata")

  run_id = rows[0]["run_id"]
  pii_count = rows[0]["pii_count"]

  archive = ARCHIVE_BASE / f"pii_{pii_count}" / run_id

  required = [
    "session_events.csv",
    "sessions.csv",
    "audit_events.log",
    "file_accesses.csv"
  ]

  for filename in required:
    if not (archive / filename).exists():
      raise RuntimeError(
        f"Archival incomplete: {archive / filename}"
      )

  print(f"[{hp}] Archive verified: {archive}")


def lxd_mount_pid():
  result = run(
    [
      "systemctl", "show",
      "snap.lxd.daemon.service",
      "-p", "MainPID", "--value"
    ],
    capture=True
  )

  pid = int(result.stdout.strip())

  storage = Path(
    f"/proc/{pid}/root/var/snap/lxd/common/lxd/storage-pools/default/containers"
  )

  namespace = Path(f"/proc/{pid}/ns/mnt")

  if pid > 0 and namespace.exists() and storage.is_dir():
    return pid

  raise RuntimeError("Cannot locate LXD storage mount namespace")

def audit_path(hp):
  return str(
    LXD_STORAGE / hp / "rootfs" /
    RECORDS_DIR.lstrip("/")
  )


def audit_command(hp, run_id, add):
  pid = lxd_mount_pid()
  operation = "-a" if add else "-d"

  return [
    "nsenter",
    f"--mount=/proc/{pid}/ns/mnt",
    "--",
    "env",
    f"LD_LIBRARY_PATH={AUDIT_LIBS}",
    AUDITCTL_HOST,
    operation,
    "always,exit",
    "-F", "arch=b64",
    "-F", f"dir={audit_path(hp)}",
    "-F", "perm=r",
    "-k", run_id
  ]


def remove_audit_rule(hp, run_id):
  result = run(["auditctl", "-l"], capture=True)

  if run_id not in result.stdout:
    print(f"[{hp}] No audit rule found for {run_id}")
    return

  print(f"[{hp}] Removing audit rule for {run_id}...")

  run(audit_command(hp, run_id, add=False))

  result = run(["auditctl", "-l"], capture=True)

  if run_id in result.stdout:
    raise RuntimeError(
      f"[{hp}] Audit rule removal failed: {run_id}"
    )

  print(f"[{hp}] Audit rule removed successfully")


def install_audit_rule(hp, run_id):
  print(f"[{hp}] Installing audit rule for {run_id}...")

  result = run(["auditctl", "-l"], capture=True)

  if run_id in result.stdout:
    raise RuntimeError(f"[{hp}] Audit rule already exists: {run_id}")

  run(audit_command(hp, run_id, add=True))

  result = run(["auditctl", "-l"], capture=True)

  if run_id not in result.stdout:
    raise RuntimeError(f"[{hp}] Audit rule verification failed")

  print(f"[{hp}] Audit rule installed successfully")


def delete_container(hp):
  print(f"[{hp}] Deleting old container...")
  run(["lxc", "delete", hp, "--force"])


def create_container(hp, profile):
  print(f"[{hp}] Creating new container...")

  run([
    "lxc", "init", BASE, hp,
    "-p", profile
  ])

  run(["lxc", "start", hp])

  print(f"[{hp}] Waiting for systemd to initialize...")

  for attempt in range(120):
    result = subprocess.run(
      ["lxc", "exec", hp, "--", "systemctl", "is-system-running"],
      capture_output=True,
      text=True
    )

    if result.stdout.strip() in ("running", "degraded"):
      print(f"[{hp}] Systemd is ready.")
      break

    time.sleep(1)
  else:
    raise RuntimeError(f"[{hp}] Systemd did not become ready within 120 attempts")
  run(["lxc", "exec", hp, "--", "hostnamectl", "set-hostname", "records-srv"])
  for attempt in range(5):
    result = subprocess.run(
      ["lxc", "exec", hp, "--", "systemctl", "stop", "ssh"],
      capture_output=True,
      text=True
    )

    if result.returncode == 0:
      break

    print(
      f"[{hp}] SSH stop attempt {attempt + 1} failed: "
      f"{result.stderr.strip()}",
      flush=True
    )

    time.sleep(2)
  else:
    raise RuntimeError(f"[{hp}] Failed to stop SSH after 5 attempts")

def generate_pii(hp):
  pii_count = random.choice(PII_OPTIONS)
  generated = GENERATED_BASE / hp

  generated.mkdir(parents=True, exist_ok=True)

  for file in generated.glob("CUST-*.json"):
    file.unlink()

  print(f"[{hp}] PII condition: {pii_count}")

  run([
    "python3",
    PROJECT_DIR / "scripts/gen_pii.py",
    "--count", str(pii_count),
    "--output", generated
  ])

  files = sorted(generated.glob("CUST-*.json"))

  if len(files) != pii_count:
    raise RuntimeError(
      f"Expected {pii_count} JSON files, found {len(files)}"
    )

  run([
    "lxc", "exec", hp, "--",
    "mkdir", "-p", RECORDS_DIR
  ])

  run([
    "lxc", "exec", hp, "--",
    "bash", "-c",
    f"rm -f {RECORDS_DIR}/CUST-*.json"
  ])

  for file in files:
    subprocess.run(
      ["lxc", "file", "push", str(file), f"{hp}{RECORDS_DIR}/"],
      check=True,
      capture_output=True,
      text=True
    )

  print(f"[{hp}] Pushed {len(files)} PII records into container")

  run([
    "lxc", "exec", hp, "--",
    "chown", "-R", "ubuntu:ubuntu",
    "/srv/customer-data"
  ])

  run([
    "lxc", "exec", hp, "--",
    "chmod", "755",
    "/srv/customer-data",
    RECORDS_DIR
  ])

  run([
    "lxc", "exec", hp, "--",
    "find", RECORDS_DIR,
    "-type", "f",
    "-name", "CUST-*.json",
    "-exec", "chmod", "644", "{}", ";"
  ])

  return pii_count

def generate_run_id(hp):
  return (
    f"{hp}_"
    f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}_"
    f"{random.randrange(10000, 99999)}"
  )

def save_metadata(hp, profile, pii_count, run_id):
  raw_dir = RAW_BASE / hp
  raw_dir.mkdir(parents=True, exist_ok=True)

  timestamp = datetime.now(timezone.utc).isoformat()

  history = raw_dir / "experiment_history.csv"

  if not history.exists():
    with history.open("w", newline="") as f:
      csv.writer(f).writerow([
        "timestamp", "honeypot", "profile", "pii_count"
      ])

  with history.open("a", newline="") as f:
    csv.writer(f).writerow([
      timestamp, hp, profile, pii_count
    ])

  metadata = raw_dir / "current_run.csv"

  with metadata.open("w", newline="") as f:
    writer = csv.writer(f)

    writer.writerow([
      "run_id", "honeypot", "profile",
      "pii_count", "timestamp"
    ])

    writer.writerow([
      run_id, hp, profile, pii_count, timestamp
    ])

  print(f"[{hp}] Run ID: {run_id}")


def clear_old_session_log(hp):
  path = session_log(hp)
  path.parent.mkdir(parents=True, exist_ok=True)
  path.write_text("")

def get_current_run_id(hp):
  metadata = RAW_BASE / hp / "current_run.csv"

  if not metadata.exists():
    raise RuntimeError(f"[{hp}] Current run metadata missing")

  with metadata.open(newline="") as f:
    rows = list(csv.DictReader(f))

  if len(rows) != 1 or not rows[0].get("run_id"):
    raise RuntimeError(f"[{hp}] Invalid current run metadata")

  return rows[0]["run_id"]

def recycle(hp):
  profile = PROFILES[hp]

  lock_path = Path(f"/tmp/recycle-{hp}.lock")

  with lock_path.open("w") as lock:
    try:
      fcntl.flock(
        lock.fileno(),
        fcntl.LOCK_EX | fcntl.LOCK_NB
      )
    except BlockingIOError:
      raise RuntimeError(f"{hp} is already being recycled")

    if not container_exists(BASE):
      raise RuntimeError(f"Base container {BASE} missing")

    run(["lxc", "profile", "show", profile], capture=True)

    if container_running(BASE):
      run(["lxc", "stop", BASE, "--timeout", "30"])

    exists = container_exists(hp)

    if exists:
      old_run_id = get_current_run_id(hp)

      stop_mitm(hp)
      finalize_interrupted_sessions(hp)
      archive_data(hp)
      remove_audit_rule(hp, old_run_id)
      delete_container(hp)

    else:
      print(f"[{hp}] Container missing; creating new deployment")

    create_container(hp, profile)

    pii_count = generate_pii(hp)
    new_run_id = generate_run_id(hp)

    install_audit_rule(hp, new_run_id)

    run([
      "lxc", "exec", hp, "--",
      "systemctl", "start", "ssh"
    ])

    clear_old_session_log(hp)

    save_metadata(hp, profile, pii_count, new_run_id)

    start_mitm(hp)

    print("--------------------------------")
    print(f"Deployment completed: {hp}")
    print(f"Profile: {profile}")
    print(f"PII condition: {pii_count}")
    print(f"Records: {pii_count} JSON files")
    print("--------------------------------")


def main():
  if len(sys.argv) != 2 or sys.argv[1] not in PROFILES:
    print("Usage: python3 recycle.py hp1|hp2|hp3|hp4")
    sys.exit(1)

  hp = sys.argv[1]

  try:
    recycle(hp)
  except (RuntimeError, subprocess.CalledProcessError) as error:
    print(f"[{hp}] ERROR: {error}", file=sys.stderr)
    sys.exit(1)


if __name__ == "__main__":
  main()
