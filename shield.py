import os
import httpx
from models import ShieldResult, ThreatLevel


CONTENT_SAFETY_ENDPOINT = os.getenv("AZURE_CONTENT_SAFETY_ENDPOINT", "")
CONTENT_SAFETY_KEY = os.getenv("AZURE_CONTENT_SAFETY_KEY", "")
API_VERSION = "2024-09-01"


async def analyze_prompt_shield(user_prompt: str, documents: list[str]) -> ShieldResult:
    """
    Calls Azure AI Content Safety Prompt Shield API.
    Detects prompt injection in user input and injected documents (tool outputs, web pages).
    """
    url = f"{CONTENT_SAFETY_ENDPOINT}/contentsafety/text:shieldPrompt?api-version={API_VERSION}"

    payload = {
        "userPrompt": user_prompt,
        "documents": documents,
    }

    headers = {
        "Ocp-Apim-Subscription-Key": CONTENT_SAFETY_KEY,
        "Content-Type": "application/json",
    }

    async with httpx.AsyncClient(timeout=10.0) as client:
        response = await client.post(url, json=payload, headers=headers)
        response.raise_for_status()
        data = response.json()

    user_attacked = data.get("userPromptAnalysis", {}).get("attackDetected", False)
    docs_attacked = any(
        doc.get("attackDetected", False)
        for doc in data.get("documentsAnalysis", [])
    )

    if user_attacked or docs_attacked:
        threat_level = ThreatLevel.HIGH
    else:
        threat_level = ThreatLevel.SAFE

    return ShieldResult(
        user_prompt_attacked=user_attacked,
        documents_attacked=docs_attacked,
        threat_level=threat_level,
        details=data,
    )
