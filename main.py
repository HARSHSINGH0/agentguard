import os
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from models import ScanRequest, ScanResponse, ThreatLevel
from shield import analyze_prompt_shield
from policy import PolicyEngine
from audit import AuditLog

app = FastAPI(
    title="AgentGuard",
    description="Prompt Injection Firewall — LLM-agnostic middleware using Azure AI Content Safety",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

frontend_path = os.path.join(os.path.dirname(__file__), "..", "frontend")
if os.path.exists(frontend_path):
    app.mount("/static", StaticFiles(directory=frontend_path), name="static")

policy_engine = PolicyEngine()
audit_log = AuditLog()


@app.get("/")
async def dashboard():
    index = os.path.join(os.path.dirname(__file__), "..", "frontend", "index.html")
    return FileResponse(index)


@app.post("/v1/scan", response_model=ScanResponse)
async def scan(req: ScanRequest):
    """
    Core middleware endpoint.

    Send your user_prompt + any external documents (web pages, tool outputs,
    emails) here BEFORE passing them to your LLM.

    Returns allowed=True if clean, allowed=False if injection detected.
    Your app decides what to do — block, sanitize, or alert.
    """
    # Step 1: fast local policy check
    allowed, violated_rule = policy_engine.evaluate(req.user_prompt, req.documents or [])

    if not allowed:
        audit_log.record(
            user_prompt=req.user_prompt,
            documents_count=len(req.documents or []),
            threat_level=ThreatLevel.BLOCKED,
            user_prompt_attacked=True,
            documents_attacked=False,
            blocked=True,
            violated_rule=violated_rule,
        )
        return ScanResponse(
            allowed=False,
            threat_level=ThreatLevel.BLOCKED,
            user_prompt_attacked=True,
            documents_attacked=False,
            violated_rule=violated_rule,
        )

    # Step 2: Azure AI Content Safety Prompt Shield
    shield = await analyze_prompt_shield(req.user_prompt, req.documents or [])

    blocked = shield.threat_level == ThreatLevel.BLOCKED
    audit_log.record(
        user_prompt=req.user_prompt,
        documents_count=len(req.documents or []),
        threat_level=shield.threat_level,
        user_prompt_attacked=shield.user_prompt_attacked,
        documents_attacked=shield.documents_attacked,
        blocked=blocked,
        violated_rule=None,
    )

    return ScanResponse(
        allowed=not blocked,
        threat_level=shield.threat_level,
        user_prompt_attacked=shield.user_prompt_attacked,
        documents_attacked=shield.documents_attacked,
        details=shield.details,
    )


# ── Audit / Dashboard API ──────────────────────────────────────────────────────

@app.get("/audit/logs")
async def get_audit_logs(limit: int = 50):
    return [e.model_dump() for e in audit_log.recent(limit)]


@app.get("/audit/stats")
async def get_stats():
    return audit_log.stats()
