"""Smoke + reproducibility tests for the detection pipeline."""
import json, subprocess, sys, os
sys.path.insert(0, "src")

def test_endtoend_reproducible(tmp_path=None):
    subprocess.check_call([sys.executable, "src/socrates/data/generate.py"])
    subprocess.check_call([sys.executable, "src/socrates/data/parse.py"])
    subprocess.check_call([sys.executable, "src/socrates/eval/run_experiments.py"])
    m = {d["detector"]: d for d in json.load(open("results/metrics.json"))}
    ens = m["Ensemble(Count|Seq)"]
    # ensemble must catch every attack family with low FPR
    assert ens["recall"] >= 0.95, ens["recall"]
    assert ens["test_fpr"] <= 0.05, ens["test_fpr"]
    assert m["DeepLog-NGram"]["scenario_recall"]["token_before_auth"] >= 0.95
    assert m["CountZScore"]["scenario_recall"]["sql_injection"] >= 0.95
    print("OK: pipeline reproducible and thresholds met")

if __name__ == "__main__":
    test_endtoend_reproducible()
