"""FastAPI service exposing the SOCRATES detect+triage pipeline.

Run:  uvicorn socrates.serve.app:app --reload   (from repo root, after `make all`)
POST /triage  {"events": ["<log line>", ...], "host": "db-01"}  -> alert JSON
GET  /healthz
"""
from __future__ import annotations
from fastapi import FastAPI
from pydantic import BaseModel
from socrates.serve.service import SocratesService

app = FastAPI(title="SOCRATES SOC Copilot", version="1.0")
_svc: SocratesService | None = None

def svc() -> SocratesService:
    global _svc
    if _svc is None: _svc = SocratesService()
    return _svc

class TriageRequest(BaseModel):
    events: list[str]
    host: str = "unknown"
    session_id: str = "adhoc"

@app.get("/healthz")
def healthz():
    return {"status": "ok", "llm_backend": svc().llm_name}

@app.post("/triage")
def triage(req: TriageRequest):
    return svc().predict(req.events, host=req.host, session_id=req.session_id)
