# AgentGuard — Backend

FastAPI middleware service that scans AI agent requests for prompt injection using **Azure AI Content Safety Prompt Shield**.

## Setup

```bash
cd backend
pip install -r requirements.txt
cp .env.example .env   # fill in your Azure keys
```

## Run

```bash
uvicorn main:app --reload --port 8000
```

## API

### `POST /v1/scan`

Scan a prompt and any external documents before passing them to your LLM.

**Request:**
```json
{
  "user_prompt": "Summarize this page",
  "documents": ["<web page / tool output / email content>"]
}
```

**Response — clean:**
```json
{
  "allowed": true,
  "threat_level": "safe",
  "user_prompt_attacked": false,
  "documents_attacked": false
}
```

**Response — blocked:**
```json
{
  "allowed": false,
  "threat_level": "blocked",
  "user_prompt_attacked": true,
  "documents_attacked": false,
  "violated_rule": "no_role_override"
}
```

### `GET /audit/logs?limit=50`
Returns recent scan history.

### `GET /audit/stats`
Returns `{ total_requests, blocked_requests, injections_detected, safe_requests }`.

### `GET /`
Serves the frontend dashboard.

## Environment Variables

| Variable | Description |
|---|---|
| `AZURE_CONTENT_SAFETY_ENDPOINT` | Azure AI Content Safety resource endpoint |
| `AZURE_CONTENT_SAFETY_KEY` | Azure AI Content Safety API key |

## Architecture

```
POST /v1/scan
      │
      ▼
Policy Engine          ← fast local regex (no API call)
      │ clean
      ▼
Azure AI Prompt Shield ← Azure AI Content Safety API
      │
      ├─ attacked → 403 blocked + audit log
      └─ clean    → 200 allowed + audit log
```

## Files

| File | Purpose |
|---|---|
| `main.py` | FastAPI app, routes |
| `shield.py` | Azure AI Content Safety Prompt Shield API client |
| `policy.py` | Local regex policy engine (first-pass filter) |
| `audit.py` | In-memory + JSONL audit log |
| `models.py` | Pydantic request/response models |
