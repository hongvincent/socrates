"""
Drain-based log parser: raw messages -> event templates -> session sequences.

Uses the Drain3 online log-template miner to convert each free-text log
message into a stable EventId (E1, E2, ...). Sessions are then represented
as ordered sequences of EventIds -- the input to both the count-based and
sequence-based anomaly detectors.

Outputs (under data/parsed/):
  templates.csv   : EventId, count, template
  structured.csv  : line_id, session_id, session_label, scenario, mitre, EventId
  sequences.json  : { session_id: {"label":0/1,"scenario":..,"mitre":..,"seq":[...] } }
"""
from __future__ import annotations
import csv, json, os, argparse
from collections import defaultdict, OrderedDict
from drain3 import TemplateMiner
from drain3.template_miner_config import TemplateMinerConfig

def build_miner():
    cfg = TemplateMinerConfig()
    cfg.drain_sim_th = 0.4          # similarity threshold
    cfg.drain_depth = 4
    cfg.drain_max_children = 100
    cfg.drain_max_clusters = 1000
    cfg.mask_prefix = "<"; cfg.mask_suffix = ">"
    # regex masking so volatile params collapse before clustering
    cfg.masking_instructions = []
    return TemplateMiner(config=cfg)

import re
MASKS = [
    (re.compile(r"\bS\d{6}\b"), "<SID>"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "<IP>"),
    (re.compile(r"\buser\d+\b|\b(?:bd|svc|sys)_\w+\b|\badmin\b|\bops\b"), "<USER>"),
    (re.compile(r"/[\w/.\-]+"), "<PATH>"),
    (re.compile(r"\b\d+\b"), "<NUM>"),
    (re.compile(r"\bk\d+\b"), "<KEY>"),
]
def premask(msg: str) -> str:
    for rx, rep in MASKS:
        msg = rx.sub(rep, msg)
    return msg

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", default="data/raw/events.csv")
    ap.add_argument("--outdir", default="data/parsed")
    args = ap.parse_args()
    os.makedirs(args.outdir, exist_ok=True)

    miner = build_miner()
    # pass 1: learn templates
    rows = []
    with open(args.inp) as f:
        for r in csv.DictReader(f):
            masked = premask(r["message"])
            res = miner.add_log_message(masked)
            rows.append((r, res["cluster_id"]))

    # stable EventId ordering by cluster_id
    cl_ids = sorted({cid for _, cid in rows})
    eid_map = {cid: f"E{i+1}" for i, cid in enumerate(cl_ids)}
    tmpl = {}
    for c in miner.drain.clusters:
        tmpl[c.cluster_id] = c.get_template()

    # write templates
    counts = defaultdict(int)
    for _, cid in rows: counts[cid] += 1
    with open(os.path.join(args.outdir, "templates.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["EventId","count","template"])
        for cid in cl_ids:
            w.writerow([eid_map[cid], counts[cid], tmpl.get(cid,"?")])

    # structured + sequences
    seqs = OrderedDict()
    with open(os.path.join(args.outdir, "structured.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["line_id","session_id","session_label","scenario","mitre","EventId"])
        for r, cid in rows:
            eid = eid_map[cid]
            w.writerow([r["line_id"], r["session_id"], r["session_label"], r["scenario"], r["mitre"], eid])
            s = seqs.setdefault(r["session_id"], {"label": 0, "scenario": r["scenario"], "mitre": r["mitre"], "seq": []})
            s["seq"].append(eid)
            if r["session_label"] != "normal":
                s["label"] = 1; s["scenario"] = r["scenario"]; s["mitre"] = r["mitre"]

    with open(os.path.join(args.outdir, "sequences.json"), "w") as f:
        json.dump(seqs, f)

    n = len(seqs); a = sum(v["label"] for v in seqs.values())
    print(f"[parse] templates={len(cl_ids)} sessions={n} anomalies={a} "
          f"-> {args.outdir}/(templates.csv, structured.csv, sequences.json)")
    print("[parse] discovered templates:")
    with open(os.path.join(args.outdir,"templates.csv")) as f:
        for line in list(f)[1:]:
            print("   ", line.strip())

if __name__ == "__main__":
    main()
