import csv
import re
import time

from app import analyse_text
import agent

with open("data/test_samples_run2_synthetic.csv", newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))


def flagged(verdict):
    return verdict in ("suspicious", "dangerous")


results = []
for i, row in enumerate(rows, 1):
    text = row["text"]
    label = row["label"].strip().lower()
    rule = analyse_text(text, offline=True)
    start = time.time()
    out = agent.run_investigation(text, rule)
    seconds = round(time.time() - start, 1)
    verdict = "failed"
    if out.get("ok"):
        m = re.search(r"Verdict:\s*\**\s*(safe|suspicious|dangerous)", out["answer"], re.I)
        verdict = m.group(1).lower() if m else "unreadable"
    results.append((label, flagged(rule.get("verdict")), flagged(verdict), verdict))
    print(i, label, "| rules:", rule.get("verdict"), "| agent:", verdict, "|", seconds, "s",
          "(saved)" if out.get("cached") else "")
    time.sleep(1)

scams = [r for r in results if r[0] == "scam"]
genuine = [r for r in results if r[0] == "genuine"]
print()
print("Scams flagged by rules alone:", sum(r[1] for r in scams), "of", len(scams))
print("Scams flagged by the agent:", sum(r[2] for r in scams), "of", len(scams))
print("Scams flagged by rules or agent:", sum(1 for r in scams if r[1] or r[2]), "of", len(scams))
print("Genuine flagged by rules alone:", sum(r[1] for r in genuine), "of", len(genuine))
print("Genuine flagged by the agent:", sum(r[2] for r in genuine), "of", len(genuine))
print("Genuine flagged by rules or agent:", sum(1 for r in genuine if r[1] or r[2]), "of", len(genuine))
print("Agent failures (not counted as flags):", sum(1 for r in results if r[3] in ("failed", "unreadable")))