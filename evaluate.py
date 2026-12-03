"""Score the labelled sample file without contacting the network.

Usage: python evaluate.py

A scam is "caught" when the verdict is suspicious or dangerous.
A scam is "missed" when the verdict is safe.
A genuine message is a false alarm when it is not safe.
"""

import csv
import os

import app

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SAMPLE_PATH = os.path.join(BASE_DIR, "data", "test_samples.csv")


def read_rows():
    """Load text,label rows. Blank lines are skipped."""
    rows = []
    with open(SAMPLE_PATH, "r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            text = (row.get("text") or "").strip()
            label = (row.get("label") or "").strip().lower()
            if not text or not label:
                continue
            rows.append({"text": text, "label": label})
    return rows


def main():
    rows = read_rows()
    caught = []
    missed = []
    false_alarms = []
    for row in rows:
        result = app.analyse_text(row["text"], offline=True)
        looks_bad = result["verdict"] != "safe"
        if row["label"] == "scam" and looks_bad:
            caught.append(row)
        elif row["label"] == "scam" and not looks_bad:
            missed.append(row)
        elif row["label"] == "genuine" and looks_bad:
            false_alarms.append(row)
        elif row["label"] not in ("scam", "genuine"):
            print("Skipped a row with an unknown label: " + row["label"])

    print("Caught scams: " + str(len(caught)))
    print("Missed scams: " + str(len(missed)))
    print("False alarms: " + str(len(false_alarms)))
    print("")
    print("Misses:")
    if not missed:
        print("(none)")
    else:
        for row in missed:
            print("- " + row["text"])


if __name__ == "__main__":
    main()
