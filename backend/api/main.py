from __future__ import annotations

import ipaddress

import uvicorn

from backend.api.app import create_app
from backend.api.config import AppSettings


def _is_loopback_host(host: str) -> bool:
    if host.lower() in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def run() -> None:
    cfg = AppSettings()
    has_tls = bool(cfg.tls_cert_file and cfg.tls_key_file)
    if not _is_loopback_host(cfg.host) and not has_tls:
        raise RuntimeError(
            f"Refusing to bind non-loopback host '{cfg.host}' without TLS. "
            "Set PENTEST_MEMORY_TLS_CERT and PENTEST_MEMORY_TLS_KEY (use scripts/generate-tls-cert.py)."
        )

    app = create_app(cfg)
    uvicorn_kwargs: dict = {
        "host": cfg.host,
        "port": cfg.port,
        "log_level": "info",
    }
    if has_tls:
        assert cfg.tls_cert_file and cfg.tls_key_file
        if not cfg.tls_cert_file.exists() or not cfg.tls_key_file.exists():
            raise FileNotFoundError("Configured TLS cert or key file does not exist.")
        uvicorn_kwargs["ssl_certfile"] = str(cfg.tls_cert_file)
        uvicorn_kwargs["ssl_keyfile"] = str(cfg.tls_key_file)

    uvicorn.run(app, **uvicorn_kwargs)


if __name__ == "__main__":
    run()
