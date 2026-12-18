from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path


@dataclass
class CollectorConfig:
    server_url: str
    device_id: str
    device_token: str
    default_engagement_id: str | None = None
    tls_pin_sha256: str | None = None

    @classmethod
    def default_dir(cls) -> Path:
        env_dir = os.environ.get("PM_COLLECTOR_DIR")
        if env_dir:
            return Path(env_dir)
        return Path.home() / ".pentest-memory-collector"

    @classmethod
    def load(cls, config_dir: Path | None = None) -> "CollectorConfig | None":
        base = config_dir or cls.default_dir()
        cfg_file = base / "config.json"
        if not cfg_file.exists():
            return None
        data = json.loads(cfg_file.read_text(encoding="utf-8"))
        return cls(
            server_url=data["server_url"],
            device_id=data["device_id"],
            device_token=data["device_token"],
            default_engagement_id=data.get("default_engagement_id"),
            tls_pin_sha256=data.get("tls_pin_sha256"),
        )

    def save(self, config_dir: Path | None = None) -> Path:
        base = config_dir or self.default_dir()
        base.mkdir(parents=True, exist_ok=True)
        cfg_file = base / "config.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "server_url": self.server_url.rstrip("/"),
                    "device_id": self.device_id,
                    "device_token": self.device_token,
                    "default_engagement_id": self.default_engagement_id,
                    "tls_pin_sha256": self.tls_pin_sha256,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        try:
            os.chmod(cfg_file, 0o600)
        except OSError:
            pass
        return cfg_file
