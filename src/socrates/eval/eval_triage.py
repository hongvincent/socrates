"""Evaluate triage quality: MITRE technique classification accuracy.

Objective metric (works offline): for every TRUE attack session the pipeline
alerted on, compare the predicted ATT&CK technique to ground truth. Reports
overall accuracy, per-technique accuracy, and a confusion table. When a real
LLM backend is configured (SOCRATES_LLM=openai|bedrock) the same harness scores
that model instead of the MockLLM.
"""
from __future__ import annotations
import json, os, sys
from collections import defaultdict, Counter
sys.path.insert(0, "src")

def main():
    if not os.path.exists("results/alerts.json"):
        from socrates.copilot.pipeline import main as run; run()
    alerts = json.load(open("results/alerts.json"))
    atk = [a for a in alerts if a["_truth"]["label"] != "normal"]
    correct = 0; per = defaultdict(lambda: [0,0]); conf = Counter()
    for a in atk:
        truth = a["_truth"]["mitre"]; pred = a["mitre"]["technique_id"]
        ok = (truth == pred); correct += ok
        per[truth][0] += ok; per[truth][1] += 1
        conf[(truth, pred)] += 1
    n = len(atk)
    print(f"Triaged attack alerts: {n}")
    print(f"MITRE technique accuracy: {correct/n:.3f} ({correct}/{n})\n")
    print("Per-technique accuracy:")
    for t in sorted(per):
        c, tot = per[t]; print(f"  {t}: {c/tot:.3f} ({c}/{tot})")
    print("\nConfusion (truth -> pred : count):")
    for (t,p), c in sorted(conf.items()):
        flag = "" if t==p else "   <-- miss"
        print(f"  {t} -> {p}: {c}{flag}")
    summary = {"n_alerts": n, "mitre_accuracy": correct/n,
               "per_technique": {t: per[t][0]/per[t][1] for t in per}}
    json.dump(summary, open("results/triage_eval.json","w"), indent=2)
    print("\nsaved results/triage_eval.json")

if __name__ == "__main__":
    main()
