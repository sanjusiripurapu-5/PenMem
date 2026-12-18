# Pentest Memory

> **Remember the investigation. Preserve the evidence. Continue where you left off.**

Pentest Memory is a local-first desktop product for authorized penetration testing, security assessments, training labs, and repeatable research. It links engagement scope, targets, assets, activities, findings, and integrity-verified evidence into a durable local investigation record, paired with a privacy-aware AI assistant and an explicit companion collector for Kali Linux.

## Guardrails

- **Authorized use only**: Pentest Memory records and organizes work; it does not grant permission to test a target.
- **Explicit capture**: No silent shell hooks or keystroke surveillance. Commands are captured only when explicitly invoked via `pm run -- <command>`, manual entry, or file import.
- **Safe parsing**: Imported XML/artefacts are strictly validated and parsed using `defusedxml` without executing embedded content.
- **Local-first AI**: Local Ollama inference is the default; cloud AI is opt-in, policy-checked, and redacted. AI cannot execute commands or alter scope.

## Repository Structure

- `apps/desktop/` — Tauri 2 + React + TypeScript + Tailwind CSS desktop application
- `apps/collector/` — Python CLI companion collector (`pm`) for explicit command wrapping and offline buffering
- `backend/` — FastAPI local backend, domain services, SQLite + FTS5 storage, AES-256-GCM evidence vault, Nmap adapter, and AI intelligence layer
- `shared/` — Shared Pydantic schemas and versioned event contracts
- `tests/` — Unit, integration, security, recovery, and end-to-end tests
- `docs/` — Architecture, API, integration, and security documentation

## Quick Start

### Backend & Collector (Python 3.11+ via `uv`)

```powershell
uv sync --extra dev
uv run pytest
uv run uvicorn backend.api.app:create_app --factory --host 127.0.0.1 --port 8742
```

### Desktop Frontend (`apps/desktop`)

```powershell
cd apps/desktop
npm install
npm run dev
```

### Collector CLI (`pm`)

```powershell
uv run pm --help
uv run pm pair --url http://127.0.0.1:8742 --token <PAIRING_TOKEN>
uv run pm run --engagement <ENGAGEMENT_ID> -- nmap -sV 192.0.2.10
```
