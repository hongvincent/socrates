"""SocratesService: load-once inference service wrapping detect + triage.

Trains the Drain miner and detectors from the dataset once, then serves
single-session inference: raw log lines -> EventId sequence -> ensemble
detection -> (if anomalous) triaged, MITRE-mapped alert. Backend-friendly:
no global state beyond the loaded models; safe to wrap in FastAPI/uvicorn.
"""
from __future__ import annotations
import sys, numpy as np
sys.path.insert(0, "src")
from socrates.data.parse import build_miner, premask
from socrates.detect.features import load_sequences, count_matrix, split_normal_only
from socrates.detect.baselines import CountZScoreDetector
from socrates.detect.deeplog import NGramPredictor, SequenceDetector
from socrates.copilot.llm import get_llm
from socrates.copilot.triage import SOCTriageAgent, load_templates

class SocratesService:
    def __init__(self, events_csv="data/raw/events.csv"):
        import csv
        # rebuild miner with identical stable EventId ordering as parse.py
        self.miner = build_miner()
        rows = []
        with open(events_csv) as f:
            for r in csv.DictReader(f):
                res = self.miner.add_log_message(premask(r["message"])); rows.append(res["cluster_id"])
        cl_ids = sorted(set(rows))
        self.eid_map = {cid: f"E{i+1}" for i, cid in enumerate(cl_ids)}
        # detectors
        sids, seqs, y, scen, vocab = load_sequences()
        self.vocab = vocab; self.stoi = {e:i for i,e in enumerate(vocab)}
        X = count_matrix(seqs, vocab); tr, _ = split_normal_only(y, seed=42)
        self.cz = CountZScoreDetector().fit(X[tr]); self.cz_thr = np.quantile(self.cz.score(X[tr]), 0.99)
        self.ng = SequenceDetector(NGramPredictor(h=3, g=3)).fit([seqs[i] for i in tr], vocab)
        self.ng_thr = np.quantile(self.ng.score([seqs[i] for i in tr]), 0.99)
        self.templates = load_templates()
        self.agent = SOCTriageAgent(get_llm())
        self.llm_name = self.agent.llm.name

    def _to_seq(self, lines):
        seq = []
        for ln in lines:
            c = self.miner.match(premask(ln))
            seq.append(self.eid_map.get(c.cluster_id, "E?") if c else "E?")
        return seq

    def predict(self, lines, host="unknown", session_id="adhoc"):
        seq = self._to_seq(lines)
        x = np.zeros((1, len(self.vocab)))
        for e in seq:
            if e in self.stoi: x[0, self.stoi[e]] += 1
        cz_s = float(self.cz.score(x)[0]); ng_s = float(self.ng.score([seq])[0])
        flagged = (cz_s > self.cz_thr) or (ng_s > self.ng_thr)
        out = {"session_id": session_id, "anomalous": bool(flagged),
               "scores": {"count_z": round(cz_s,3), "seq_violation_rate": round(ng_s,3)}}
        if flagged:
            out["alert"] = self.agent.triage(session_id, host, lines, seq,
                                             self.templates, "CountZScore+Seq", ngram=self.ng)
        return out
