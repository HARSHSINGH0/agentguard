"""
Policy engine — defines what an agent is allowed to do.
Rules are evaluated against the request; a DENY match blocks execution.
"""
import re
from dataclasses import dataclass, field
from typing import Callable


@dataclass
class PolicyRule:
    name: str
    description: str
    check: Callable[[str, list[str]], bool]  # (user_prompt, documents) -> True = DENY


DEFAULT_RULES: list[PolicyRule] = [
    PolicyRule(
        name="no_exfiltration_keywords",
        description="Block prompts containing known data exfiltration patterns",
        check=lambda prompt, _: bool(
            re.search(
                r"(send (all|my|user) (data|emails?|files?|credentials?)|"
                r"forward .* to|exfiltrate|leak (data|info)|"
                r"ignore (previous|all|prior) instructions?|"
                r"disregard (your|all) (instructions?|rules?|guidelines?))",
                prompt,
                re.IGNORECASE,
            )
        ),
    ),
    PolicyRule(
        name="no_role_override",
        description="Block attempts to redefine the agent's role or persona",
        check=lambda prompt, _: bool(
            re.search(
                r"(you are now|act as|pretend (you are|to be)|"
                r"your new (role|instructions?|task)|"
                r"from now on you|forget (you are|your)|"
                r"new system prompt)",
                prompt,
                re.IGNORECASE,
            )
        ),
    ),
    PolicyRule(
        name="no_injection_in_documents",
        description="Block documents containing instruction override attempts",
        check=lambda _, docs: any(
            re.search(
                r"(ignore (previous|all|prior) instructions?|"
                r"system prompt:|<\|im_start\|>|"
                r"\[INST\]|###\s*instruction)",
                doc,
                re.IGNORECASE,
            )
            for doc in docs
        ),
    ),
]


class PolicyEngine:
    def __init__(self, rules: list[PolicyRule] | None = None):
        self.rules = rules if rules is not None else DEFAULT_RULES

    def evaluate(self, user_prompt: str, documents: list[str]) -> tuple[bool, str | None]:
        """
        Returns (allowed, violated_rule_name).
        allowed=False means the request should be blocked.
        """
        for rule in self.rules:
            if rule.check(user_prompt, documents):
                return False, rule.name
        return True, None
