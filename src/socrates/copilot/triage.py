"""SOC triage agent: detection evidence -> enriched, MITRE-mapped alert.

Flow: extract structured evidence from the flagged session (indicators, login
failures, illegal-order transitions) -> retrieve relevant ATT&CK cards (RAG) ->
call the LLM for a structured verdict -> attach agentic enrichment + IOCs.
Works identically with a real LLM or the offline MockLLM.
"""
from __future__ import annotations
import csv, re, json
from socrates.copilot.knowledge import KBRetriever
from socrates.copilot.tools import TOOLS

SYSTEM_PROMPT = (
    "You are a Tier-2 SOC analyst copilot. Given structured evidence from a log "
    "anomaly detector and retrieved MITRE ATT&CK context, return a STRICT JSON "
    "object with keys: verdict (malicious|suspicious|benign), severity "
    "(critical|high|medium|low), confidence (0-1), mitre {technique_id, "
    "technique_name, tactic}, summary (<=3 sentences), recommended_actions (list). "
    "Ground every claim in the evidence; do not invent indicators.")

IND = [
    ("malicious_query", "malicious query"),
    ("waf_block", "waf blocked"),
    ("outbound_external", "outbound connection"),
    ("large_transfer", "large data transfer"),
    ("scheduled_task", "scheduled task created"),
    ("new_admin", "new admin account"),
    ("privilege_escalation", "privilege escalation attempt"),
    ("sensitive_file", "sensitive file"),
]
EXT_IP = re.compile(r"\b(?!10\.)(\d{1,3}(?:\.\d{1,3}){3})\b")

def load_templates(path="data/parsed/templates.csv"):
    out = {}
    with open(path) as f:
        for r in csv.DictReader(f):
            out[r["EventId"]] = r["template"]
    return out

def extract_evidence(session_id, msgs, seq, templates, detector_name, ngram=None):
    text = " ".join(m.lower() for m in msgs)
    indicators = [name for name, kw in IND if kw in text]
    login_failures = sum(1 for m in msgs if "login failed" in m.lower())
    iocs = sorted(set(EXT_IP.findall(" ".join(msgs))))
    # order violations via the sequence model
    order_viol = []
    if ngram is not None:
        idx = [ngram.p.vocab.stoi.get(e) for e in seq]
        h = ngram.h
        for i in range(h, len(idx)):
            if None in idx[i-h:i+1]:
                continue
            tg = ngram.p.top_g(idx[i-h:i])
            if tg is None or idx[i] not in tg:
                prev_t = templates.get(seq[i-1], seq[i-1])
                cur_t = templates.get(seq[i], seq[i])
                order_viol.append(f"{prev_t}  ->  {cur_t}")
    return dict(session_id=session_id, detector=detector_name, indicators=indicators,
                login_failures=login_failures, order_violations=order_viol[:3], iocs=iocs)

class SOCTriageAgent:
    def __init__(self, llm, retriever: KBRetriever | None = None):
        self.llm = llm
        self.kb = retriever or KBRetriever()
    def _enrich(self, host, msgs):
        out = {"asset": TOOLS["asset_lookup"](host)}
        ips = sorted(set(EXT_IP.findall(" ".join(msgs))))
        if ips:
            out["ip_reputation"] = [TOOLS["ip_reputation"](ip) for ip in ips[:3]]
        users = re.findall(r"\b(admin|ops|svc_api|svc_batch)\b", " ".join(msgs).lower())
        if users:
            out["user_risk"] = TOOLS["user_risk"](users[0])
        return out
    def triage(self, session_id, host, msgs, seq, templates, detector_name, ngram=None):
        ev = extract_evidence(session_id, msgs, seq, templates, detector_name, ngram)
        query = " ".join(ev["indicators"]) + (" failed logins" if ev["login_failures"]>=8 else "") \
                + (" illegal order " + " ".join(ev["order_violations"]) if ev["order_violations"] else "")
        retrieved = self.kb.retrieve(query or "anomalous session", k=3)
        ev["retrieved_attack"] = [{"id": i, "score": round(s,3), "name": c["name"]} for i,s,c in retrieved]
        raw = self.llm.complete(SYSTEM_PROMPT, json.dumps(ev))
        try:
            verdict = json.loads(raw)
        except Exception:
            verdict = {"verdict":"suspicious","severity":"medium","confidence":0.5,
                       "mitre":{"technique_id":"?","technique_name":"?","tactic":"?"},
                       "summary":"LLM output unpar's-able; manual review.","recommended_actions":[]}
        return {"alert_id": f"ALRT-{session_id}", "session_id": session_id, "host": host,
                "detector": detector_name, "evidence": ev,
                "enrichment": self._enrich(host, msgs), **verdict}
