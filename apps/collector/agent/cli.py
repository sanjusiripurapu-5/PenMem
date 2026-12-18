from __future__ import annotations

from pathlib import Path

import typer

from apps.collector.agent.config import CollectorConfig
from apps.collector.capture.wrapper import (
    DEFAULT_COMMAND_TIMEOUT_SECONDS,
    execute_wrapped_command,
)
from apps.collector.transport.client import (
    OfflineEventQueue,
    deliver_or_buffer,
    flush_queue,
    validate_transport_url,
)

app = typer.Typer(
    name="pm",
    help="Pentest Memory explicit companion collector (no silent shell interception).",
    no_args_is_help=True,
)


def _queue_path(config_dir: Path | None = None) -> Path:
    base = config_dir or CollectorConfig.default_dir()
    return base / "queue.db"


@app.command()
def configure(
    url: str = typer.Option(..., "--url", help="Desktop receiver URL (https:// required for non-loopback)"),
    device_id: str = typer.Option(..., "--device-id", help="Paired device UUID"),
    token: str = typer.Option(..., "--token", help="Paired device bearer token"),
    engagement_id: str | None = typer.Option(None, "--engagement", help="Default engagement UUID"),
    tls_pin: str | None = typer.Option(None, "--tls-pin", help="SHA-256 hex fingerprint of server TLS cert"),
) -> None:
    """Save collector pairing credentials issued by the Pentest Memory desktop app."""
    try:
        validate_transport_url(url)
    except ValueError as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(code=2) from exc

    cfg = CollectorConfig(
        server_url=url,
        device_id=device_id,
        device_token=token,
        default_engagement_id=engagement_id,
        tls_pin_sha256=tls_pin,
    )
    path = cfg.save()
    typer.echo(f"Collector configuration saved to {path}")


@app.command()
def status() -> None:
    """Show collector pairing state and buffered offline events."""
    cfg = CollectorConfig.load()
    queue = OfflineEventQueue(_queue_path())
    pending = queue.list_pending()
    if not cfg:
        typer.echo("Collector is not configured. Run `pm configure --url ... --device-id ... --token ...`.")
    else:
        typer.echo(f"Server URL: {cfg.server_url}")
        typer.echo(f"Device ID:  {cfg.device_id}")
        typer.echo(f"TLS Pin:    {cfg.tls_pin_sha256 or '(system CA trust)'}")
        typer.echo(f"Default Engagement: {cfg.default_engagement_id or '(not set)'}")
    typer.echo(f"Buffered offline events: {len(pending)}")
    for item in pending[:5]:
        typer.echo(f"  - {item['event_id']} (attempts={item['attempts']}, last_error={item['last_error']})")


@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def run(
    ctx: typer.Context,
    engagement_id: str | None = typer.Option(None, "--engagement", "-e", help="Target engagement UUID"),
    target: str | None = typer.Option(None, "--target", "-t", help="Explicit target override"),
    timeout: int = typer.Option(DEFAULT_COMMAND_TIMEOUT_SECONDS, "--timeout", help="Command timeout in seconds"),
) -> None:
    """Explicitly wrap and record a single command: `pm run -e <id> -- nmap -sV 192.0.2.10`."""
    cfg = CollectorConfig.load()
    if not cfg:
        typer.echo("Collector is not configured.", err=True)
        raise typer.Exit(code=2)

    eng = engagement_id or cfg.default_engagement_id
    if not eng:
        typer.echo("Specify --engagement or set a default engagement during `pm configure`.", err=True)
        raise typer.Exit(code=2)

    if not ctx.args:
        typer.echo("Provide a command after `--`, e.g. `pm run -- nmap -sV 192.0.2.10`.", err=True)
        raise typer.Exit(code=2)

    typer.echo(f"[pm] Capturing explicit command for engagement {eng}...")
    exit_code, envelope = execute_wrapped_command(
        engagement_id=eng,
        device_id=cfg.device_id,
        command=ctx.args,
        target_override=target,
        timeout_seconds=timeout,
    )
    if envelope.payload.get("output_excerpt"):
        typer.echo(envelope.payload["output_excerpt"])

    queue = OfflineEventQueue(_queue_path())
    _ok, msg = deliver_or_buffer(cfg, queue, envelope)
    typer.echo(f"[pm] {msg}")
    raise typer.Exit(code=exit_code)


@app.command()
def flush() -> None:
    """Retry delivering any locally buffered events."""
    cfg = CollectorConfig.load()
    if not cfg:
        typer.echo("Collector is not configured.", err=True)
        raise typer.Exit(code=2)
    queue = OfflineEventQueue(_queue_path())
    res = flush_queue(cfg, queue)
    typer.echo(f"Delivered: {res['delivered']}, Remaining/Failed: {res['failed']}")


if __name__ == "__main__":
    app()
