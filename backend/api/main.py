from __future__ import annotations

import uvicorn

from backend.api.app import create_app
from backend.api.config import AppSettings


def run() -> None:
    cfg = AppSettings()
    uvicorn.run(
        create_app(cfg),
        host=cfg.host,
        port=cfg.port,
        log_level="info",
    )


if __name__ == "__main__":
    run()
