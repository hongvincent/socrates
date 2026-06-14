"""Mock agentic enrichment tools (deterministic).

In production these would call CTI / asset-inventory / IAM APIs. Here they are
deterministic stand-ins so the agent loop runs offline and reproducibly.
"""
from __future__ import annotations
import hashlib

def _h(x, mod):  # stable pseudo-random from string
    return int(hashlib.md5(x.encode()).hexdigest(), 16) % mod

def ip_reputation(ip: str) -> dict:
    external = not ip.startswith("10.")
    score = _h(ip, 100)
    return {"ip": ip, "external": external,
            "reputation": ("malicious" if external and score>40 else
                           "suspicious" if external else "internal"),
            "threat_score": score if external else 0}

def asset_lookup(host: str) -> dict:
    crit = {"db-01":"crown-jewel","db-02":"crown-jewel","edge-01":"dmz"}
    return {"host": host, "criticality": crit.get(host, "standard"),
            "owner_team": "platform" if host.startswith("db") else "app"}

def user_risk(user: str) -> dict:
    return {"user": user, "privileged": user in {"admin","ops","svc_api","svc_batch"},
            "risk": "high" if user in {"admin","ops"} else "normal"}

TOOLS = {"ip_reputation": ip_reputation, "asset_lookup": asset_lookup, "user_risk": user_risk}
