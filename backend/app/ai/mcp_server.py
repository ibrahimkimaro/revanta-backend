"""
MyRydeLink MCP (Model Context Protocol) JSON-RPC Server.

Exposes MyRydeLink's read-only database & A2UI catalog tools over stdio for external MCP clients
while the web backend executes the exact same tool registry in-process for low latency.
Run with: python -m app.ai.mcp_server
"""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any

from app.ai.tools import AGENT_TOOL_DEFINITIONS, execute_agent_tool
from app.database import AsyncSessionLocal


def _mcp_tools_list() -> list[dict[str, Any]]:
    out = []
    for t in AGENT_TOOL_DEFINITIONS:
        fn = t["function"]
        out.append(
            {
                "name": fn["name"],
                "description": fn["description"],
                "inputSchema": fn.get("parameters") or {"type": "object", "properties": {}},
            }
        )
    return out


async def _handle_rpc(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "rovanta-mcp", "version": "1.0.0"},
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": _mcp_tools_list()}}
    if method == "tools/call":
        tool_name = params.get("name", "")
        arguments = params.get("arguments") or {}
        async with AsyncSessionLocal() as db:
            data, a2ui = await execute_agent_tool(tool_name, arguments, db, current_user=None)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [
                    {"type": "text", "text": json.dumps({"data": data, "a2ui": a2ui}, ensure_ascii=False)}
                ]
            },
        }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


async def main() -> None:
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = await _handle_rpc(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
        except Exception as exc:
            sys.stdout.write(
                json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32000, "message": str(exc)}}) + "\n"
            )
            sys.stdout.flush()


if __name__ == "__main__":
    asyncio.run(main())
