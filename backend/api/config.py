from __future__ import annotations

import os
from pathlib import Path

from pydantic_settings import BaseSettings


class AppSettings(BaseSettings):
    app_name: str = "Pentest Memory"
    app_version: str = "0.1.0"
    data_dir: Path = Path(os.environ.get("PENTEST_MEMORY_DATA_DIR", str(Path.cwd() / "data")))
    host: str = "127.0.0.1"
    port: int = 8742
    local_api_token: str | None = os.environ.get("PENTEST_MEMORY_API_TOKEN")
    ollama_url: str = os.environ.get("PENTEST_MEMORY_OLLAMA_URL", "http://127.0.0.1:11434")
    ollama_model: str = os.environ.get("PENTEST_MEMORY_OLLAMA_MODEL", "llama3.2:3b")

    @property
    def db_path(self) -> Path:
        return self.data_dir / "pentest_memory.db"

    @property
    def vault_dir(self) -> Path:
        return self.data_dir / "vault"

    @property
    def key_file(self) -> Path:
        return self.data_dir / "vault.key"

    @property
    def backups_dir(self) -> Path:
        return self.data_dir / "backups"
