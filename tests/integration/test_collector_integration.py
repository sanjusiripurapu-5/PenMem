from __future__ import annotations

import sys
from pathlib import Path

from apps.collector.agent.config import CollectorConfig
from apps.collector.capture.wrapper import execute_wrapped_command
from apps.collector.transport.client import OfflineEventQueue, deliver_or_buffer


def test_collector_wrapper_redacts_and_buffers_offline(tmp_path: Path) -> None:
    exit_code, env = execute_wrapped_command(
        engagement_id="eng-123",
        device_id="dev-123",
        command=[
            sys.executable,
            "-c",
            "print('hello token=secret999')",
            "--password",
            "MySecretPass!",
        ],
    )
    assert exit_code == 0
    assert "MySecretPass!" not in env.payload["arguments_redacted"]
    assert "secret999" not in env.payload["output_excerpt"]

    # Point to an unreachable port to verify local offline buffering
    cfg = CollectorConfig(
        server_url="http://127.0.0.1:59999",
        device_id="dev-123",
        device_token="tok-abc",
    )
    queue = OfflineEventQueue(tmp_path / "queue.db")
    ok, _msg = deliver_or_buffer(cfg, queue, env)
    assert ok is False
    assert len(queue.list_pending()) == 1
