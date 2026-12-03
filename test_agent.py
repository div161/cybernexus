import sys
from app import analyse_text
import agent

SAMPLES = {
    "a": "BESCOM: Your power will be disconnected tonight 9:30 PM due to unpaid bill. Update now: http://bescom-bill-update.in",
    "e": "Your OTP is 482913 for your HDFC Bank transaction of Rs 1,200. Do not share this OTP with anyone.",
    "c": "Hi, please read the notes at https://www.wikipedia.org before tomorrow morning.",
}

choice = sys.argv[1] if len(sys.argv) > 1 else "a"
text = SAMPLES[choice]

rule = analyse_text(text)
print("RULE ENGINE:", rule.get("verdict"), rule.get("score"))
print("RULE KEYS:", list(rule.keys()))

out = agent.run_investigation(text, rule)
print("\nAGENT OK:", out.get("ok"), "| model:", out.get("model"), "| cached:", out.get("cached"))
print("\nSTEPS:")
for step in out.get("trace", []):
    print(" -", step["tool"], step["input"], "->", step["output"])
print("\nANSWER:\n", out.get("answer") or out.get("error"))