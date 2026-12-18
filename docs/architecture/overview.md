# Pentest Memory Architecture

Pentest Memory is structured around a strict trust boundary model:

1. **Desktop Shell (`apps/desktop/src-tauri`)**: Tauri 2 window lifecycle and native sidecar launcher.
2. **Frontend (`apps/desktop/src`)**: React + TypeScript + Tailwind dark workstation UI communicating exclusively via typed HTTP JSON contracts to `/api/v1/*` on loopback (`127.0.0.1:8742`). Never accesses SQLite directly.
3. **Backend (`backend/`)**: Policy enforcement point owning SQLite + FTS5 persistence, deterministic scope evaluation (`backend/core/scope`), AES-256-GCM encrypted evidence vault (`backend/security/encryption`), redaction (`backend/security/redaction`), integrations (`backend/integrations`), and AI routing/citation validation (`backend/intelligence`).
4. **Companion Collector (`apps/collector`)**: Explicit CLI wrapper (`pm run -- <cmd>`) with local SQLite offline queue (`queue.db`) and per-device authenticated delivery. It is a data source only and cannot execute remote commands from the desktop.
