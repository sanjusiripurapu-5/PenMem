from __future__ import annotations

import json
import sys
from typing import Any

from backend.api.config import AppSettings
from backend.core.engagements.service import get_engagement_overview, list_engagements
from backend.core.findings.service import list_findings
from backend.core.graph.service import build_engagement_graph
from backend.database.connection import DatabaseManager
from backend.database.migrator import apply_migrations
from backend.database.repositories.fts import search_fts


class ReadOnlyPentestMcpServer:
    """
    Strictly read-only Model Context Protocol (MCP) stdio server for local AI clients.
    Never exposes credential plaintext, never executes commands, and never mutates state.
    """

    def __init__(self, db: DatabaseManager) -> None:
        self.db = db

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "list_engagements",
                "description": "List Pentest Memory engagements (id, name, status, type).",
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "get_engagement_overview",
                "description": "Get counts, scope summary, and recent activity for an engagement.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"engagement_id": {"type": "string"}},
                    "required": ["engagement_id"],
                },
            },
            {
                "name": "search_records",
                "description": "Full-text search across activities, assets, findings, and notes.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "engagement_id": {"type": "string"},
                    },
                    "required": ["query"],
                },
            },
            {
                "name": "get_graph_neighborhood",
                "description": "Query derived Knowledge Graph nodes and relationships for an engagement.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "engagement_id": {"type": "string"},
                        "center_key": {"type": "string"},
                        "depth": {"type": "integer", "default": 2},
                    },
                    "required": ["engagement_id"],
                },
            },
            {
                "name": "list_findings",
                "description": "List findings with severity, validation status, and lifecycle status.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"engagement_id": {"type": "string"}},
                    "required": ["engagement_id"],
                },
            },
        ]

    def call_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        with self.db.session() as conn:
            if name == "list_engagements":
                return {"engagements": [e.model_dump(mode="json") for e in list_engagements(conn)]}
            if name == "get_engagement_overview":
                ov = get_engagement_overview(conn, args["engagement_id"])
                return ov or {"error": "Engagement not found"}
            if name == "search_records":
                res = search_fts(conn, query=args["query"], engagement_id=args.get("engagement_id"))
                return res.model_dump(mode="json")
            if name == "get_graph_neighborhood":
                return build_engagement_graph(
                    conn,
                    args["engagement_id"],
                    center_key=args.get("center_key"),
                    depth=int(args.get("depth", 2)),
                    limit=100,
                )
            if name == "list_findings":
                return {
                    "findings": [
                        f.model_dump(mode="json")
                        for f in list_findings(conn, args["engagement_id"])
                        if not f.exclude_from_ai
                    ]
                }
        raise ValueError(f"Unknown or unsupported read-only tool '{name}'.")

    def handle_jsonrpc(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "pentest-memory-readonly", "version": "2.0.0"},
                    "capabilities": {"tools": {}},
                },
            }
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": self.list_tools()}}
        if method == "tools/call":
            result = self.call_tool(params.get("name", ""), params.get("arguments") or {})
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(result, indent=2)}]},
            }
        if req_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method '{method}' not supported"},
        }


def main() -> None:
    cfg = AppSettings()
    db = DatabaseManager(cfg.db_path)
    apply_migrations(db, backup_dir=cfg.backups_dir)
    server = ReadOnlyPentestMcpServer(db)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = server.handle_jsonrpc(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp) + "\n")
                sys.stdout.flush()
        except Exception as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": str(exc)}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
