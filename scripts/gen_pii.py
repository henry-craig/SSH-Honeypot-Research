#!/usr/bin/env python3

import argparse
import json
import random
from pathlib import Path

FIRST_NAMES = [
  "Alex", "Jordan", "Taylor", "Morgan", "Casey",
  "Riley", "Jamie", "Avery", "Cameron", "Drew",
  "Michael", "Sarah", "Daniel", "Emily", "David",
  "Jessica", "Matthew", "Olivia", "James", "Sophia",
  "Andrew", "Lauren", "Christopher", "Rachel", "Benjamin"
]

LAST_NAMES = [
  "Smith", "Johnson", "Brown", "Davis", "Wilson",
  "Miller", "Moore", "Taylor", "Anderson", "Thomas",
  "Jackson", "White", "Harris", "Martin", "Thompson",
  "Garcia", "Martinez", "Robinson", "Clark", "Lewis"
]

STREETS = [
  "Oak Street", "Maple Avenue", "Cedar Lane",
  "Park Drive", "Willow Court", "Pine Road",
  "Highland Avenue", "Washington Street",
  "Brookside Drive", "Meadow Lane"
]

LOCATIONS = [
  ("Arlington", "VA", "22201"),
  ("Alexandria", "VA", "22301"),
  ("Bethesda", "MD", "20814"),
  ("Rockville", "MD", "20850"),
  ("Silver Spring", "MD", "20910"),
  ("Columbia", "MD", "21044"),
  ("Frederick", "MD", "21701")
]

EMAIL_DOMAINS = [
  "gmail.com",
  "outlook.com",
  "yahoo.com",
  "icloud.com",
  "hotmail.com"
]

AREA_CODES = [202, 301, 410, 703]


def generate_email(first_name, last_name):
  first = first_name.lower()
  last = last_name.lower()

  usernames = [
    f"{first}.{last}",
    f"{first}{last}",
    f"{first[0]}{last}",
    f"{first}",
    f"{first[0]}.{last}"
  ]

  username = random.choice(usernames)
  number = random.randint(0, 10**random.randint(1, 4) - 1)
  domain = random.choice(EMAIL_DOMAINS)

  return f"{username}{number}@{domain}"


def generate_ssn():
  # Both formats are invalid SSNs.
  if random.choice([True, False]):
    # Invalid area number: 900-999.
    return (
      f"{random.randint(900, 999):03d}-"
      f"{random.randint(1, 99):02d}-"
      f"{random.randint(1, 9999):04d}"
    )
  else:
    # Invalid middle group: 00.
    return (
      f"{random.randint(100, 899):03d}-"
      f"00-{random.randint(1, 9999):04d}"
    )


def luhn_valid(number):
  total = 0

  for i, digit in enumerate(reversed(number)):
    digit = int(digit)

    if i % 2 == 1:
      digit *= 2

      if digit > 9:
        digit -= 9

    total += digit

  return total % 10 == 0


def generate_credit_card():
  card_types = [
    ("4", 16),      # Visa-style
    ("5", 16),      # Mastercard-style
    ("3", 15),      # American Express-style
    ("6", 16)       # Discover-style
  ]

  prefix, length = random.choice(card_types)

  digits = prefix + "".join(
    str(random.randint(0, 9))
    for _ in range(length - len(prefix))
  )

  # Ensure the number fails Luhn validation.
  if luhn_valid(digits):
    digits = digits[:-1] + str((int(digits[-1]) + 1) % 10)

  return digits


def generate_account_number():
  return "".join(
    str(random.randint(0, 9)) for _ in range(12)
  )


def generate_record(record_id):
  first_name = random.choice(FIRST_NAMES)
  last_name = random.choice(LAST_NAMES)

  city, state, zip_code = random.choice(LOCATIONS)
  street = random.choice(STREETS)
  street_number = random.randint(100, 9999)

  account_type = random.choice(["Checking", "Savings"])

  if account_type == "Checking":
    balance = round(random.uniform(50, 10000), 2)
  else:
    balance = round(random.uniform(1000, 50000), 2)

  # Reserved fictional phone number range.
  phone = (
    f"{random.choice(AREA_CODES)}-555-"
    f"{random.randint(100, 199):04d}"
  )

  return {
    "customer_id": f"CUST-{record_id:04d}",
    "name": f"{first_name} {last_name}",
    "email": generate_email(first_name, last_name),
    "phone": phone,
    "address": (
      f"{street_number} {street}, "
      f"{city}, {state} {zip_code}"
    ),
    "ssn": generate_ssn(),
    "account_type": account_type,
    "account_number": generate_account_number(),
    "credit_card": generate_credit_card(),
    "balance": balance
  }


def main():
  parser = argparse.ArgumentParser(
    description="Generate synthetic customer JSON records."
  )

  parser.add_argument(
    "--count",
    type=int,
    required=True,
    choices=[0, 10, 50, 100]
  )

  parser.add_argument(
    "--output",
    required=True
  )

  args = parser.parse_args()

  output_dir = Path(args.output)
  output_dir.mkdir(parents=True, exist_ok=True)

  # Remove previously generated customer records.
  for old_file in output_dir.glob("CUST-*.json"):
    old_file.unlink()

  # Prevent duplicate identifiers within a batch.
  used_emails = set()
  used_ssns = set()
  used_accounts = set()
  used_cards = set()

  for record_id in range(1, args.count + 1):
    record = generate_record(record_id)

    while record["email"] in used_emails:
      first_name, last_name = record["name"].split(" ", 1)
      record["email"] = generate_email(first_name, last_name)

    while record["ssn"] in used_ssns:
      record["ssn"] = generate_ssn()

    while record["account_number"] in used_accounts:
      record["account_number"] = generate_account_number()

    while record["credit_card"] in used_cards:
      record["credit_card"] = generate_credit_card()

    used_emails.add(record["email"])
    used_ssns.add(record["ssn"])
    used_accounts.add(record["account_number"])
    used_cards.add(record["credit_card"])

    output_file = output_dir / f"{record['customer_id']}.json"

    with output_file.open("w", encoding="utf-8") as file:
      json.dump(record, file, indent=2)

  print(f"Generated {args.count} JSON customer records.")
  print(f"Saved to: {output_dir}")


if __name__ == "__main__":
  main()
