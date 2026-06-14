"""Pluggable LLM backend with an offline deterministic fallback.

get_llm() returns:
  * BedrockLLM  if SOCRATES_LLM=bedrock and boto3 + creds are available
  * OpenAILLM   if SOCRATES_LLM=openai  and OPENAI_API_KEY is set
  * MockLLM     otherwise (default) — deterministic, rule+KB-grounded, so the
                whole pipeline runs in CI/air-gapped environments with no keys.

This mirrors how a production SOC copilot would run on-prem (e.g., a local /
air-gapped model) vs. a hosted model, behind one interface.
"""
from __future__ import annotations
import os, json

class LLMClient:
    def complete(self, system: str, user: str) -> str:  # returns JSON string
        raise NotImplementedError

class MockLLM(LLMClient):
    """Deterministic triage 'reasoner': classifies the alert from structured
    evidence using the same signatures a human analyst / prompt would use.
    Lets us measure triage quality offline and gives reproducible demos."""
    name = "mock"
    def complete(self, system: str, user: str) -> str:
        ev = json.loads(user)                 # we pass structured evidence as JSON
        ind = set(ev.get("indicators", []))
        order = ev.get("order_violations", [])
        fail = ev.get("login_failures", 0)
        tech, conf = "T1078", 0.55
        if {"malicious_query", "waf_block"} & ind:      tech, conf = "T1190", 0.92
        elif {"outbound_external", "large_transfer"} & ind: tech, conf = "T1041", 0.90
        elif {"scheduled_task"} & ind or ({"new_admin"} & ind and "privilege_escalation" not in ind):
            tech, conf = "T1053", 0.85
        elif {"privilege_escalation", "sensitive_file"} & ind: tech, conf = "T1068", 0.88
        elif fail >= 8:                                   tech, conf = "T1110", 0.87
        elif order:                                       tech, conf = "T1078", 0.80
        sev = {"T1190":"high","T1041":"critical","T1053":"high",
               "T1068":"critical","T1110":"medium","T1078":"high"}[tech]
        from socrates.copilot.knowledge import KB
        card = KB[tech]
        summary = (f"Session {ev.get('session_id')} flagged by the {ev.get('detector')} detector. "
                   f"Evidence is consistent with {card['name']} ({tech}, {card['tactic']}). "
                   + (f"{fail} failed logins observed. " if fail>=8 else "")
                   + (f"Illegal state ordering: {order[0]}. " if order else ""))
        return json.dumps({
            "verdict": "malicious" if conf>=0.75 else "suspicious",
            "severity": sev, "confidence": conf,
            "mitre": {"technique_id": tech, "technique_name": card["name"], "tactic": card["tactic"]},
            "summary": summary,
            "recommended_actions": card["playbook"],
        })

class OpenAILLM(LLMClient):
    name = "openai"
    def __init__(self, model="gpt-4o-mini"):
        from openai import OpenAI
        self.client = OpenAI(); self.model = model
    def complete(self, system, user):
        r = self.client.chat.completions.create(
            model=self.model, response_format={"type":"json_object"},
            messages=[{"role":"system","content":system},{"role":"user","content":user}])
        return r.choices[0].message.content

class BedrockLLM(LLMClient):
    name = "bedrock"
    def __init__(self, model_id=None):
        import boto3
        self.rt = boto3.client("bedrock-runtime")
        self.model_id = model_id or os.getenv("SOCRATES_BEDROCK_MODEL","amazon.nova-lite-v1:0")
    def complete(self, system, user):
        body = {"messages":[{"role":"user","content":[{"text":user}]}],
                "system":[{"text":system}], "inferenceConfig":{"temperature":0}}
        r = self.rt.converse(modelId=self.model_id,
                             messages=body["messages"], system=body["system"],
                             inferenceConfig=body["inferenceConfig"])
        return r["output"]["message"]["content"][0]["text"]

def get_llm() -> LLMClient:
    backend = os.getenv("SOCRATES_LLM", "mock").lower()
    try:
        if backend == "openai" and os.getenv("OPENAI_API_KEY"): return OpenAILLM()
        if backend == "bedrock": return BedrockLLM()
    except Exception as e:
        print(f"[llm] backend '{backend}' unavailable ({e}); falling back to MockLLM")
    return MockLLM()
