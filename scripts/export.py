#!/usr/bin/env python3

import csv
import json
import re
import sys
from bisect import bisect_left, bisect_right
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter

HP_DATA = Path('/root/HP_data')
MITM_DATA = Path('/root/MITM_data')
PII_LEVELS = (0, 10, 50, 100)

TIMEOUT = 3600

EXCLUDED_INPUTS = {
  'fbsn-WVNdHuaE4uS!GT7mEJa'
}

STAMP = re.compile(
  r'^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3} - '
)

AUTH = '[LXC-Auth] Attacker authenticated and is inside container'
END = '[Connection] Attacker closed connection'

SHELL_COMMAND = '[SHELL] line from reader:'
EXEC_COMMAND = '[EXEC] Noninteractive mode attacker command:'

HEADERS = [
  'run_id',
  'session_id',
  'honeypot',
  'pii_count',
  'attacker_ip',
  'start_time',
  'end_time',
  'duration_seconds',
  'files_accessed',
  'command_count',
  'commands',
  'timed_out'
]


def read_mitm(hp):
  """Read successful logins and MITM session data."""

  base = MITM_DATA / hp
  logins = {}

  for path in (base / 'logins').glob('*.txt'):
    with path.open(encoding='utf-8', errors='replace') as file:
      for row in csv.reader(file, delimiter=';'):
        if len(row) != 3:
          continue

        try:
          stamp = datetime.fromisoformat(row[0])
        except ValueError:
          continue

        logins[row[2]] = (stamp, row[1])

  sessions = []
  active = None
  path = base / 'mitm.log'

  if path.is_file():
    with path.open(encoding='utf-8', errors='replace') as file:
      for line in file:
        if not STAMP.match(line):
          continue

        stamp = datetime.fromisoformat(line[:23])
        message = line[26:].rstrip('\r\n')

        if message.startswith('[Debug] '):
          message = message[len('[Debug] '):]

        # Start of an authenticated session
        if message == AUTH:
          if active is not None:
            sessions.append(active)

          active = {
            'start': stamp,
            'end': None,
            'commands': []
          }

        # Extract interactive and noninteractive commands
        elif active is not None and (
          message.startswith(SHELL_COMMAND)
          or message.startswith(EXEC_COMMAND)
        ):

          if message.startswith(SHELL_COMMAND):
            command = message[len(SHELL_COMMAND):]
          else:
            command = message[len(EXEC_COMMAND):]

          if command.startswith(' '):
            command = command[1:]

          # Ignore empty inputs
          if not command.strip():
            continue

          # Ignore confirmed non-command inputs
          if command.strip() in EXCLUDED_INPUTS:
            continue

          active['commands'].append({
            'timestamp': stamp,
            'command': command
          })

        # Normal session closure
        elif active is not None and message == END:
          active['end'] = stamp
          sessions.append(active)
          active = None

    # Preserve sessions without normal closure markers
    if active is not None:
      sessions.append(active)

  sessions.sort(key=lambda s: s['start'])

  return logins, sessions, [s['start'] for s in sessions]


def local_time(value):
  """Convert archived UTC timestamps to host-local time."""

  stamp = datetime.fromisoformat(
    value.replace('Z', '+00:00')
  )

  if stamp.tzinfo is None:
    raise ValueError(
      'Archived session timestamp has no timezone: ' + value
    )

  return stamp.astimezone().replace(tzinfo=None)


def match_commands(row, index):
  """Match archived sessions with MITM command data."""

  logins, sessions, starts = index

  login = logins.get(row['session_id'])

  if login is None:
    return None

  login_time, login_ip = login

  if login_ip != row['attacker_ip']:
    return None

  start = local_time(row['start_time'])
  end = local_time(row['end_time'])

  duration = float(row['duration_seconds'])
  timed_out = duration >= TIMEOUT

  # Verify that the login and archived timestamps agree
  if abs((login_time - start).total_seconds()) > 1:
    return None

  # Find the corresponding MITM authentication event
  lo = bisect_left(
    starts,
    login_time - timedelta(seconds=1)
  )

  hi = bisect_right(
    starts,
    login_time
  )

  candidates = [
    s for s in sessions[lo:hi]
    if abs((s['start'] - start).total_seconds()) <= 1
  ]

  if len(candidates) != 1:
    return None

  session = candidates[0]

  # Verify closure for normally completed sessions
  if session['end'] is not None:
    if abs((session['end'] - end).total_seconds()) > 1:
      return None

  # Allow missing closure markers for timed-out sessions
  elif not timed_out:
    return None

  # Do not accept a session if another authenticated session
  # started before its archived end time
  next_index = bisect_right(starts, session['start'])

  if next_index < len(starts):
    if starts[next_index] < end - timedelta(seconds=1):
      return None

  # Only include commands within the archived session interval
  commands = [
    entry['command']
    for entry in session['commands']
    if session['start'] <= entry['timestamp'] <= end
  ]

  # For a timed-out session without a closure marker,
  # require observed command data rather than assuming zero
  if session['end'] is None and not commands:
    return None

  return commands


def command_name(command):
  """Extract the first whitespace-delimited command name."""

  return Path(command.split()[0].rstrip(";")).name


def append_text_safe(sheet, values):
  """Prevent attacker-controlled strings from becoming formulas."""

  sheet.append(values)

  for cell in sheet[sheet.max_row]:
    if isinstance(cell.value, str):
      cell.data_type = 's'


def finish_sheet(sheet, widths):
  """Format the Excel worksheet."""

  sheet.freeze_panes = 'A2'
  sheet.auto_filter.ref = sheet.dimensions

  for cell in sheet[1]:
    cell.font = Font(
      bold=True,
      color='FFFFFF'
    )

    cell.fill = PatternFill(
      'solid',
      fgColor='25465C'
    )

  for i, width in enumerate(widths, 1):
    sheet.column_dimensions[
      get_column_letter(i)
    ].width = width


def main():
  if len(sys.argv) != 2 or sys.argv[1] in ('-h', '--help'):
    print('Usage: python3 export.py <output.xlsx>')
    return 0 if len(sys.argv) == 2 else 1

  output = Path(sys.argv[1])

  if output.suffix.lower() != '.xlsx':
    raise ValueError('Output must end in .xlsx')

  if not HP_DATA.is_dir() or not MITM_DATA.is_dir():
    raise FileNotFoundError('Check HP_DATA and MITM_DATA paths')

  paths = sorted(
    HP_DATA.glob('pii_*/*/sessions.csv')
  )

  if not paths:
    raise FileNotFoundError(
      'No archived sessions.csv files found'
    )

  # Create workbook and PII worksheets
  wb = Workbook()
  wb.remove(wb.active)

  sheets = {
    p: wb.create_sheet(f'pii_{p}')
    for p in PII_LEVELS
  }

  for sheet in sheets.values():
    sheet.append(HEADERS)

  # Create command frequency worksheet
  freq_sheet = wb.create_sheet('Command Frequency')

  freq_sheet.append([
    'command',
    *[f'pii_{p}' for p in PII_LEVELS],
    'total'
  ])

  # Create summary worksheet
  summary = wb.create_sheet('Summary')

  summary.append([
    'pii_count',
    'total_sessions',
    'total_commands',
    'mean_commands_per_session',
    'timed_out_sessions'
  ])

  # Create detailed command worksheet
  details = wb.create_sheet('Command Details')

  details.append([
    'pii_count',
    'run_id',
    'session_id',
    'command_number',
    'command_name',
    'part_number',
    'command_text_json_fragment'
  ])

  frequencies = {
    p: Counter()
    for p in PII_LEVELS
  }

  totals = Counter()
  timeouts = Counter()
  indexes = {}
  seen = set()

  # Process all archived session files
  for path in paths:
    pii = int(
      path.parent.parent.name.split('_')[1]
    )

    if pii not in sheets:
      raise ValueError(
        f'Unexpected PII condition: {pii}'
      )

    run_id = path.parent.name
    hp = run_id.split('_', 1)[0]

    if hp not in ('hp1', 'hp2', 'hp3', 'hp4'):
      raise ValueError(
        f'Unexpected honeypot in {run_id}'
      )

    # Parse each honeypot's MITM logs only once
    if hp not in indexes:
      print(
        f'Reading MITM logs for {hp}...',
        flush=True
      )

      indexes[hp] = read_mitm(hp)

    with path.open(encoding='utf-8', newline='') as file:
      for row in csv.DictReader(file):
        sid = row['session_id']

        if sid in seen:
          raise ValueError(
            f'Duplicate archived session UUID: {sid}'
          )

        seen.add(sid)

        commands = match_commands(
          row,
          indexes[hp]
        )

        # Exclude sessions without reliable MITM data
        if commands is None:
          continue

        totals[pii] += 1

        duration = float(row['duration_seconds'])
        timed_out = duration >= TIMEOUT

        if timed_out:
          timeouts[pii] += 1

        count = len(commands)

        command_list = json.dumps(
          commands,
          ensure_ascii=True
        )

        # Excel has a maximum cell length
        if len(command_list) > 30000:
          command_list = (
            '[Full list in Command Details tab]'
          )

        # Record individual commands and frequencies
        for number, command in enumerate(commands, 1):
          name = command_name(command)

          frequencies[pii][name] += 1

          encoded = json.dumps(
            command,
            ensure_ascii=True
          )

          safe_name = json.dumps(
            name,
            ensure_ascii=True
          )[1:-1][:30000]

          # Split long commands across multiple rows
          for offset in range(0, len(encoded), 30000):
            append_text_safe(details, [
              pii,
              run_id,
              sid,
              number,
              safe_name,
              offset // 30000 + 1,
              encoded[offset:offset + 30000]
            ])

        # Write session into its assigned PII worksheet
        append_text_safe(sheets[pii], [
          run_id,
          sid,
          hp,
          pii,
          row['attacker_ip'],
          row['start_time'],
          row['end_time'],
          duration,
          int(row['files_accessed']),
          count,
          command_list,
          timed_out
        ])

  # Combine all command names
  all_commands = set().union(
    *(set(c) for c in frequencies.values())
  )

  # Sort commands by total frequency
  for name in sorted(
    all_commands,
    key=lambda n: (
      -sum(c[n] for c in frequencies.values()),
      n
    )
  ):
    counts = [
      frequencies[p][name]
      for p in PII_LEVELS
    ]

    append_text_safe(freq_sheet, [
      json.dumps(name, ensure_ascii=True)[1:-1][:30000],
      *counts,
      sum(counts)
    ])

  # Generate summary statistics
  for p in PII_LEVELS:
    total_commands = sum(
      frequencies[p].values()
    )

    summary.append([
      p,
      totals[p],
      total_commands,
      total_commands / totals[p] if totals[p] else None,
      timeouts[p]
    ])

    for cell in sheets[p]['H'][1:]:
      cell.number_format = '0.000'

    finish_sheet(
      sheets[p],
      [35, 39, 12, 12, 20, 32, 32, 19, 17, 18, 45, 15]
    )

  for cell in summary['D'][1:]:
    cell.number_format = '0.00'

  finish_sheet(
    summary,
    [14, 22, 22, 30, 22]
  )

  finish_sheet(
    freq_sheet,
    [32, 13, 13, 13, 13, 13]
  )

  finish_sheet(
    details,
    [14, 35, 39, 19, 25, 15, 65]
  )

  # Save Excel workbook
  output.parent.mkdir(
    parents=True,
    exist_ok=True
  )

  print(
    'Saving Excel workbook...',
    flush=True
  )

  wb.save(output)

  # Display final session counts
  for p in PII_LEVELS:
    print(
      f'pii_{p}: {totals[p]} sessions, '
      f'{sum(frequencies[p].values())} commands, '
      f'{timeouts[p]} timeouts'
    )

  print(f'Saved {output}')

  return 0


if __name__ == '__main__':
  sys.exit(main())
