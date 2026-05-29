import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

from models import AuditEntry, ThreatLevel


LOG_FILE = Path(__file__).parent / "audit_log.jsonl"
MAX_IN_MEMORY = 500


class AuditLog:
    def __init__(self):
        self._entries: deque[AuditEntry] = deque(maxlen=MAX_IN_MEMORY)
        LOG_FILE.touch(exist_ok=True)

    def record(
        self,
        user_prompt: str,
        documents_count: int,
        threat_level: ThreatLevel,
        user_prompt_attacked: bool,
        documents_attacked: bool,
        blocked: bool,
        violated_rule: str | None = None,
    ) -> AuditEntry:
        entry = AuditEntry(
            id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc),
            user_prompt=user_prompt[:200],
            documents_count=documents_count,
            threat_level=threat_level,
            user_prompt_attacked=user_prompt_attacked,
            documents_attacked=documents_attacked,
            blocked=blocked,
            violated_rule=violated_rule,
        )
        self._entries.appendleft(entry)
        with LOG_FILE.open("a") as f:
            f.write(entry.model_dump_json() + "\n")
        return entry

    def recent(self, limit: int = 50) -> list[AuditEntry]:
        return list(self._entries)[:limit]

    def stats(self) -> dict:
        entries = list(self._entries)
        total = len(entries)
        blocked = sum(1 for e in entries if e.blocked)
        injections = sum(1 for e in entries if e.user_prompt_attacked or e.documents_attacked)
        return {
            "total_requests": total,
            "blocked_requests": blocked,
            "injections_detected": injections,
            "safe_requests": total - blocked,
        }
