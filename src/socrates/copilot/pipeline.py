"""End-to-end: detect anomalies, then triage them into analyst-ready alerts."""
from __future__ import annotations
import csv, json, os, sys
from collections import OrderedDict, defaultdict
import numpy as np
sys.path.insert(0, "src")
from socrates.detect.features import load_sequences, count_matrix, split_normal_only
from socrates.detect.baselines import CountZScoreDetector
from socrates.detect.deeplog import NGramPredictor, SequenceDetector
from socrates.copilot.llm import get_llm
from socrates.copilot.triage import SOCTriageAgent, load_templates

def load_sessions_raw(path="data/raw/events.csv"):
    s = OrderedDict()
    with open(path) as f:
        for r in csv.DictReader(f):
            d = s.setdefault(r["session_id"], {"msgs":[], "host":r["host"],
                              "label":r["session_label"], "scenario":r["scenario"], "mitre":r["mitre"]})
            d["msgs"].append(r["message"])
    return s

def main(limit_examples=7):
    sids, seqs, y, scen, vocab = load_sequences()
    X = count_matrix(seqs, vocab)
    tr, te = split_normal_only(y, seed=42)
    seqs_tr = [seqs[i] for i in tr]
    seq_by_sid = {sid: sq for sid, sq in zip(sids, seqs)}
    # detectors
    cz = CountZScoreDetector().fit(X[tr]); cz_thr = np.quantile(cz.score(X[tr]), 0.99)
    ng = SequenceDetector(NGramPredictor(h=3, g=3)).fit(seqs_tr, vocab)
    ng_thr = np.quantile(ng.score(seqs_tr), 0.99)
    templates = load_templates()
    raw = load_sessions_raw()
    llm = get_llm(); agent = SOCTriageAgent(llm)
    print(f"[pipeline] LLM backend = {llm.name}")

    # flag anomalies on the test set (ensemble)
    alerts = []; per_scen = defaultdict(list)
    for i in te:
        sid = sids[i]; sq = seq_by_sid[sid]
        flagged = (cz.score(X[i:i+1])[0] > cz_thr) or (ng.score([sq])[0] > ng_thr)
        if not flagged: continue
        det = "CountZScore+Seq"
        a = agent.triage(sid, raw[sid]["host"], raw[sid]["msgs"], sq, templates, det, ngram=ng)
        a["_truth"] = {"label": raw[sid]["label"], "scenario": raw[sid]["scenario"], "mitre": raw[sid]["mitre"]}
        alerts.append(a); per_scen[raw[sid]["scenario"]].append(a)

    os.makedirs("results", exist_ok=True)
    json.dump(alerts, open("results/alerts.json","w"), indent=2)
    # one worked example per attack scenario -> markdown
    lines = ["# SOCRATES — Sample Triaged Alerts\n",
             f"_LLM backend: **{llm.name}** · {len(alerts)} alerts generated on the test set._\n"]
    shown = 0
    for scn in ["sql_injection","data_exfil","persistence","priv_esc","brute_force","token_before_auth","access_before_token"]:
        if not per_scen.get(scn): continue
        a = per_scen[scn][0]; shown += 1
        lines += [f"## {scn}  →  predicted {a['mitre']['technique_id']} ({a['mitre']['technique_name']})",
                  f"- **verdict**: {a['verdict']} · **severity**: {a['severity']} · **confidence**: {a['confidence']}",
                  f"- **ground truth**: {a['_truth']['mitre']} ({a['_truth']['scenario']})",
                  f"- **summary**: {a['summary']}",
                  f"- **indicators**: {', '.join(a['evidence']['indicators']) or '—'}; "
                  f"login_failures={a['evidence']['login_failures']}; IOCs={a['evidence']['iocs'] or '—'}",
                  (f"- **order violations**: `{a['evidence']['order_violations'][0]}`" if a['evidence']['order_violations'] else "- **order violations**: —"),
                  f"- **enrichment**: {json.dumps(a['enrichment'])}",
                  f"- **recommended actions**: " + "; ".join(a['recommended_actions'][:3]), ""]
    open("results/sample_alerts.md","w").write("\n".join(lines))
    print(f"[pipeline] alerts={len(alerts)} scenarios_shown={shown} -> results/alerts.json, results/sample_alerts.md")

if __name__ == "__main__":
    main()
