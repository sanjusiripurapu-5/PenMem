from __future__ import annotations

import hmac
import json
import secrets
import sqlite3
from datetime import datetime, timezone
from typing import Any

from fastapi import Header, HTTPException, Request

from backend.api.config import AppSettings
from backend.database.connection import DatabaseManager
from backend.database.migrator import apply_migrations
from backend.security.authentication.service import SlidingWindowRateLimiter
from backend.security.encryption.vault import EncryptedVault, VaultKeyManager


class AppContainer:
    def __init__(self, settings: AppSettings) -> None:
        self.settings = settings
        self.settings.data_dir.mkdir(parents=True, exist_ok=True)
        # Always enforce a non-empty per-launch local API token (fail closed)
        if not self.settings.local_api_token:
            self.settings.local_api_token = secrets.token_urlsafe(32)
        self.db = DatabaseManager(settings.db_path)
        apply_migrations(self.db, backup_dir=settings.backups_dir)
        self.key_manager = VaultKeyManager(settings.key_file)
        self.vault = EncryptedVault(settings.vault_dir, self.key_manager)
        self.collector_limiter = SlidingWindowRateLimiter(max_requests=180, window_seconds=60, max_keys=4096)
        self.unauth_limiter = SlidingWindowRateLimiter(max_requests=30, window_seconds=60, max_keys=1024)
        self._seed_default_integrations()
        self._migrate_plaintext_cloud_key()

    def _migrate_plaintext_cloud_key(self) -> None:
        """Encrypt any legacy plaintext cloud_api_key row in app_settings and purge plaintext."""
        with self.db.transaction() as conn:
            row = conn.execute("SELECT value_json FROM app_settings WHERE key = 'cloud_api_key'").fetchone()
            if row:
                raw_val = json.loads(row["value_json"])
                if isinstance(raw_val, str) and raw_val.strip():
                    enc_val = self.vault.encrypt_secret_string(raw_val.strip(), context="cloud_api_key")
                    now = datetime.now(timezone.utc).isoformat()
                    conn.execute(
                        """
                        INSERT INTO app_settings (key, value_json, updated_at)
                        VALUES ('cloud_api_key_enc', ?, ?)
                        ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
                        """,
                        (json.dumps(enc_val), now),
                    )
                conn.execute("DELETE FROM app_settings WHERE key = 'cloud_api_key'")

    def _seed_default_integrations(self) -> None:
        defaults = [
            ("int-terminal", "terminal_wrapper", {"mode": "explicit_wrapper", "platforms": ["windows", "kali-linux"]}, 1, "ready"),
            ("int-session-log", "session_log", {"mode": "history_and_tmux_import", "parser_version": "1.0"}, 1, "ready"),
            ("int-windows-recon", "windows_recon", {"mode": "json_and_cli_import", "parser_version": "1.0"}, 1, "ready"),
            ("int-nmap", "nmap", {"mode": "xml_import", "parser_version": "1.0"}, 1, "ready"),
            ("int-burp", "burp", {"mode": "xml_import", "parser_version": "1.0"}, 1, "ready"),
            ("int-nuclei", "nuclei", {"mode": "jsonl_import", "parser_version": "1.0"}, 1, "ready"),
            ("int-pd", "projectdiscovery", {"mode": "subfinder_httpx_naabu_dnsx", "parser_version": "1.0"}, 1, "ready"),
            ("int-webfuzz", "web_fuzz", {"mode": "ffuf_feroxbuster_json", "parser_version": "1.0"}, 1, "ready"),
            ("int-sarif", "sarif", {"mode": "sarif_2_1_universal", "parser_version": "1.0"}, 1, "ready"),
            ("int-zap", "owasp_zap", {"mode": "json_and_xml_import", "parser_version": "1.0"}, 1, "ready"),
            ("int-mcp", "mcp_server", {"mode": "readonly_stdio_mcp", "script": "backend.mcp_server"}, 1, "ready"),
            ("int-wireshark", "wireshark", {"mode": "evidence_attachment"}, 1, "manual"),
            ("int-metasploit", "metasploit", {"mode": "manual_activity"}, 1, "manual"),
        ]
        with self.db.transaction() as conn:
            for iid, ctype, cfg, enabled, health in defaults:
                conn.execute(
                    """
                    INSERT INTO integrations (id, connector_type, config_json, enabled, health_status)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(connector_type) DO UPDATE SET
                        config_json = excluded.config_json,
                        enabled = excluded.enabled,
                        health_status = excluded.health_status
                    """,
                    (iid, ctype, json.dumps(cfg), enabled, health),
                )

    def get_runtime_settings(self, conn: sqlite3.Connection) -> dict[str, Any]:
        base: dict[str, Any] = {
            "ollama_url": self.settings.ollama_url,
            "ollama_model": self.settings.ollama_model,
            "ollama_num_ctx": 4096,
            "cloud_ai_enabled": False,
            "cloud_endpoint_url": "",
            "cloud_model": "gpt-4o-mini",
            "cloud_api_key": "",
            "auto_redact_on_import": True,
        }
        rows = conn.execute("SELECT key, value_json FROM app_settings").fetchall()
        for row in rows:
            k = row["key"]
            if k == "cloud_api_key_enc":
                enc_token = json.loads(row["value_json"])
                if isinstance(enc_token, str) and enc_token:
                    try:
                        base["cloud_api_key"] = self.vault.decrypt_secret_string(enc_token, context="cloud_api_key")
                    except Exception:
                        base["cloud_api_key"] = ""
            elif k != "cloud_api_key":
                base[k] = json.loads(row["value_json"])
        return base

    def update_runtime_settings(
        self, conn: sqlite3.Connection, updates: dict[str, Any]
    ) -> dict[str, Any]:
        if "cloud_endpoint_url" in updates and updates["cloud_endpoint_url"]:
            url = str(updates["cloud_endpoint_url"]).strip()
            if not url.lower().startswith("https://"):
                raise ValueError("Cloud AI endpoint URL must use HTTPS.")

        allowed = {
            "ollama_url",
            "ollama_model",
            "ollama_num_ctx",
            "cloud_ai_enabled",
            "cloud_endpoint_url",
            "cloud_model",
            "auto_redact_on_import",
        }
        now = datetime.now(timezone.utc).isoformat()
        for key, val in updates.items():
            if key == "cloud_api_key" and isinstance(val, str):
                if val.strip():
                    enc_val = self.vault.encrypt_secret_string(val.strip(), context="cloud_api_key")
                    conn.execute(
                        """
                        INSERT INTO app_settings (key, value_json, updated_at)
                        VALUES ('cloud_api_key_enc', ?, ?)
                        ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
                        """,
                        (json.dumps(enc_val), now),
                    )
                else:
                    conn.execute("DELETE FROM app_settings WHERE key = 'cloud_api_key_enc'")
            elif key in allowed:
                conn.execute(
                    """
                    INSERT INTO app_settings (key, value_json, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at
                    """,
                    (key, json.dumps(val), now),
                )
        return self.get_runtime_settings(conn)


def get_container(request: Request) -> AppContainer:
    return request.app.state.container


def verify_local_api_access(
    request: Request,
    x_pm_local_token: str | None = Header(default=None),
) -> None:
    """Fail closed unless a matching per-session local API token is presented."""
    container = get_container(request)
    expected = container.settings.local_api_token
    if not expected or not x_pm_local_token:
        raise HTTPException(status_code=401, detail="Missing local API token.")
    if not hmac.compare_digest(x_pm_local_token, expected):
        raise HTTPException(status_code=401, detail="Invalid local API token.")
