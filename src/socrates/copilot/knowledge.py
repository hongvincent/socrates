"""MITRE ATT&CK knowledge base + lightweight RAG retriever.

A curated KB for the techniques this system reasons about. The retriever uses
TF-IDF cosine similarity so the triage agent can pull the most relevant
technique cards + response playbooks as grounding context (RAG), instead of
hard-coding them into the prompt.
"""
from __future__ import annotations
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

KB = {
    "T1190": dict(name="Exploit Public-Facing Application", tactic="Initial Access",
        description="Adversaries exploit a weakness in an Internet-facing application "
                    "(e.g., SQL injection) to gain initial access.",
        signatures=["malicious SQL query detected", "WAF blocked request",
                    "UNION SELECT / OR 1=1 / DROP TABLE patterns"],
        playbook=["Block source IP at WAF/edge", "Patch/parameterize the vulnerable endpoint",
                  "Review DB audit logs for data access", "Rotate exposed DB credentials"]),
    "T1041": dict(name="Exfiltration Over C2 Channel", tactic="Exfiltration",
        description="Adversaries steal data by transferring it over an existing command "
                    "and control channel or an unusual outbound connection.",
        signatures=["outbound connection to external IP on unusual port",
                    "large data transfer to external host", "burst of resource reads before egress"],
        playbook=["Isolate host / cut egress to the destination IP", "Identify exfiltrated datasets",
                  "Engage DLP and legal/IR", "Hunt for the same C2 IP across the fleet"]),
    "T1053": dict(name="Scheduled Task/Job", tactic="Persistence",
        description="Adversaries abuse task scheduling and create privileged accounts to "
                    "maintain persistence.",
        signatures=["scheduled task created", "new admin account created", "config reloaded by user"],
        playbook=["Remove unauthorized scheduled task", "Disable rogue admin account",
                  "Review change-management approvals", "Audit other persistence mechanisms"]),
    "T1068": dict(name="Exploitation for Privilege Escalation", tactic="Privilege Escalation",
        description="Adversaries exploit flaws to elevate privileges, then access sensitive "
                    "resources and create backdoor accounts.",
        signatures=["privilege escalation attempt", "sensitive file accessed", "new admin account created"],
        playbook=["Suspend the affected account session", "Verify privilege model & recent grants",
                  "Restore least privilege", "Forensically image the host"]),
    "T1110": dict(name="Brute Force", tactic="Credential Access",
        description="Adversaries systematically guess credentials, producing a burst of "
                    "authentication failures before a successful login.",
        signatures=["many login failed invalid credentials in one session",
                    "high ratio of failed to successful logins"],
        playbook=["Lock/throttle the targeted account(s)", "Force password reset + enable MFA",
                  "Block source IP", "Review what the post-compromise session did"]),
    "T1078": dict(name="Valid Accounts", tactic="Defense Evasion / Persistence",
        description="Adversaries use legitimate credentials/sessions in anomalous ways — "
                    "out-of-order authentication, sessions acting before a token exists, or "
                    "access without authentication — to blend in.",
        signatures=["token issued before login success", "resources accessed before token issued",
                    "illegal session-state ordering with otherwise normal events"],
        playbook=["Invalidate the suspicious session token", "Re-authenticate with step-up MFA",
                  "Correlate with impossible-travel / geo signals", "Review session-management logic"]),
}

class KBRetriever:
    def __init__(self, kb=KB):
        self.kb = kb
        self.ids = list(kb.keys())
        docs = [f"{kb[i]['name']} {kb[i]['tactic']} {kb[i]['description']} "
                f"{' '.join(kb[i]['signatures'])}" for i in self.ids]
        self.vec = TfidfVectorizer().fit(docs)
        self.mat = self.vec.transform(docs)
    def retrieve(self, query: str, k: int = 3):
        q = self.vec.transform([query])
        sims = cosine_similarity(q, self.mat)[0]
        order = sims.argsort()[::-1][:k]
        return [(self.ids[i], float(sims[i]), self.kb[self.ids[i]]) for i in order]
