import csv
from app import analyse_text

with open("data/test_samples.csv", newline="", encoding="utf-8") as f:
    rows = list(csv.DictReader(f))

print("GENUINE MESSAGES THAT WERE NOT SAFE:")
for r in rows:
    if r["label"].strip().lower() == "genuine":
        out = analyse_text(r["text"], offline=True)
        if out.get("verdict") != "safe":
            print("-", out.get("verdict"), out.get("score"), "|", r["text"][:90])
            for reason in out.get("reasons", []):
                print("     ", reason.get("text"), reason.get("points"))

print()
print("SCAMS THAT CAME OUT SAFE:")
for r in rows:
    if r["label"].strip().lower() == "scam":
        out = analyse_text(r["text"], offline=True)
        if out.get("verdict") == "safe":
            print("-", out.get("score"), "|", r["text"][:90])
            for reason in out.get("reasons", []):
                print("     ", reason.get("text"), reason.get("points"))