from pydantic import BaseModel
from typing import Optional, List
from enum import Enum
from datetime import datetime


class ThreatLevel(str, Enum):
    SAFE = "safe"
    BLOCKED = "blocked"


class ScanRequest(BaseModel):
    user_prompt: str
    documents: Optional[List[str]] = []  # tool outputs, web pages, emails, file contents


class ScanResponse(BaseModel):
    allowed: bool
    threat_level: ThreatLevel
    user_prompt_attacked: bool
    documents_attacked: bool
    violated_rule: Optional[str] = None
    details: dict = {}


class AuditEntry(BaseModel):
    id: str
    timestamp: datetime
    user_prompt: str
    documents_count: int
    threat_level: ThreatLevel
    user_prompt_attacked: bool
    documents_attacked: bool
    blocked: bool
    violated_rule: Optional[str] = None
