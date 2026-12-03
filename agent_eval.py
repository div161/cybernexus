import csv
import re
import time

from app import analyse_text
import agent

# Two misses, plus two genuine messages to check the agent does not cry wolf.
PICKS = [
    "Earn Rs 5,000 daily",
    "Dear consumer, your meter reading",
    "Your OTP is 482913",
    "Your Amazon order has shipped",
]

with open("data/test_samples.csv", newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))

for start in PICKS:
    row = next((r for r in rows if r["text"].startswith(start)), None)
    if row is None:
        print("NOT FOUND:", start)
        continue
    rule = analyse_text(row["text"], offline=True)
    out = agent.run_investigation(row["text"], rule)
    print("=" * 70)
    print("MESSAGE:", row["text"][:100])
    print("TRUE LABEL:", row["label"], "| RULES SAY:", rule.get("verdict"), rule.get("score"))
    if out.get("ok"):
        m = re.search(r"Verdict:\s*\**\s*(\w+)", out["answer"], re.I)
        print("AGENT SAYS:", m.group(1) if m else "unreadable",
              "| tools used:", [s["tool"] for s in out["trace"]])
    else:
        print("AGENT FAILED:", out.get("error"))
    time.sleep(2)