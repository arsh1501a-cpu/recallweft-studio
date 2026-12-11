"""Binary stdio JSON-RPC 2.0 MCP server supporting Content-Length and NDJSON framing."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, BinaryIO

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from recallweft.handoff_compiler import compile_handoff  # noqa: E402
from recallweft.memory_graph import MemoryGraph  # noqa: E402
from recallweft.models import PathSecurityError, __version__, resolve_safe_path  # noqa: E402
from recallweft.security_audit import audit_text  # noqa: E402

MAX_MCP_MESSAGE_BYTES = 16 * 1024 * 1024

_TOOLS_SPEC: list[dict[str, Any]] = [
    {
        "name": "recallweft_ingest",
        "description": (
            "Ingest and audit ChatGPT, Claude, Gemini Takeout, Grok, or Claude Code "
            "exports (file path or raw text) into the local SQLite memory graph."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Archive/transcript file path inside workspace.",
                },
                "content": {
                    "type": "string",
                    "description": "Inline JSON/JSONL/Markdown memory text.",
                },
                "provider": {
                    "type": "string",
                    "description": (
                        "Provider hint: auto, chatgpt, claude, gemini, grok, "
                        "claude_code, or markdown."
                    ),
                },
                "db_path": {
                    "type": "string",
                    "description": "Optional SQLite graph database path.",
                },
                "workspace_root": {
                    "type": "string",
                    "description": "Optional workspace root directory.",
                },
            },
        },
    },
    {
        "name": "recallweft_audit_ghosts",
        "description": (
            "Scan text or query quarantined ghost-memory findings for leaked secrets, PII, "
            "and deleted or orphaned conversation artifacts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Optional text to audit and redact immediately.",
                },
                "provider": {
                    "type": "string",
                    "description": "Optional provider attribution.",
                },
                "quarantine_on_pii": {
                    "type": "boolean",
                    "description": "Whether PII also triggers quarantine.",
                },
                "db_path": {
                    "type": "string",
                    "description": "Optional SQLite graph database path.",
                },
                "workspace_root": {
                    "type": "string",
                    "description": "Optional workspace root directory.",
                },
            },
        },
    },
    {
        "name": "recallweft_search_graph",
        "description": (
            "Search the temporal SQLite FTS5 memory graph with safe token quoting and "
            "scope/category filters."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search keywords (punctuation-safe)."},
                "scope": {"type": "string", "enum": ["all", "global", "project"]},
                "category": {"type": "string", "description": "Optional category filter or 'all'."},
                "include_superseded": {"type": "boolean"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500},
                "db_path": {"type": "string"},
                "workspace_root": {"type": "string"},
            },
        },
    },
    {
        "name": "recallweft_check_staleness",
        "description": (
            "Verify SHA-256 workspace file anchors and flag STALE or MISSING code memories."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace_root": {
                    "type": "string",
                    "description": "Workspace root directory.",
                },
                "db_path": {
                    "type": "string",
                    "description": "Optional SQLite graph database path.",
                },
            },
        },
    },
    {
        "name": "recallweft_compile_handoff",
        "description": (
            "Compile a token-budgeted PreCompact or SessionStart handoff capsule preserving "
            "hard constraints, rejected rationales, accepted decisions, commands, and open loops."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "event": {"type": "string", "enum": ["PreCompact", "SessionStart", "manual"]},
                "token_budget": {"type": "integer", "minimum": 64, "maximum": 16000},
                "scope": {"type": "string", "enum": ["all", "global", "project"]},
                "workspace_root": {"type": "string"},
                "db_path": {"type": "string"},
            },
        },
    },
    {
        "name": "recallweft_export_migration",
        "description": (
            "Compile a redacted, secret-free cross-chat migration packet for ChatGPT, Claude, "
            "Gemini, Grok, Markdown, or JSON."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_provider": {
                    "type": "string",
                    "enum": ["chatgpt", "claude", "gemini", "grok", "markdown", "json"],
                },
                "scope": {"type": "string", "enum": ["all", "global", "project"]},
                "include_stale": {"type": "boolean"},
                "db_path": {"type": "string"},
                "workspace_root": {"type": "string"},
            },
            "required": ["target_provider"],
        },
    },
]


def _resolve_workspace_and_db(args: dict[str, Any]) -> tuple[Path, Path]:
    ws_raw = args.get("workspace_root") or os.environ.get("RECALLWEFT_WORKSPACE") or os.getcwd()
    ws_root = Path(str(ws_raw)).resolve()
    db_raw = args.get("db_path") or os.environ.get("RECALLWEFT_DB")
    db_path = Path(str(db_raw)).resolve() if db_raw else (ws_root / ".recallweft" / "memory.db")
    return ws_root, db_path


def _execute_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    ws_root, db_path = _resolve_workspace_and_db(args)

    if name == "recallweft_ingest":
        provider = str(args.get("provider") or "auto")
        raw_path = args.get("path")
        raw_content = args.get("content")
        if not raw_path and not raw_content:
            raise ValueError("Provide either 'path' or 'content' to recallweft_ingest.")

        with MemoryGraph(db_path) as graph:
            if raw_path:
                safe_path = resolve_safe_path(ws_root, str(raw_path), must_exist=True)
                res = graph.ingest_file(safe_path, provider=provider, workspace_root=ws_root)
            else:
                res = graph.ingest_text(
                    str(raw_content),
                    provider="markdown" if provider == "auto" else provider,
                    workspace_root=ws_root,
                )
            return res.to_dict()

    if name == "recallweft_audit_ghosts":
        text = args.get("text")
        if isinstance(text, str) and text.strip():
            return audit_text(
                text,
                provider=str(args.get("provider") or "unknown"),
                quarantine_on_pii=bool(args.get("quarantine_on_pii", False)),
            )
        with MemoryGraph(db_path) as graph:
            findings = graph.list_quarantine()
            return {
                "quarantined_count": sum(1 for f in findings if f.quarantined),
                "total_findings": len(findings),
                "findings": [f.to_dict() for f in findings],
            }

    if name == "recallweft_search_graph":
        query = str(args.get("query") or "")
        scope = str(args.get("scope") or "all")
        category = str(args.get("category") or "all")
        include_superseded = bool(args.get("include_superseded", False))
        limit = int(args.get("limit") or 50)
        with MemoryGraph(db_path) as graph:
            nodes = graph.search_graph(
                query=query,
                scope=scope,
                category=category,
                include_superseded=include_superseded,
                limit=limit,
            )
            return {
                "count": len(nodes),
                "nodes": [n.to_dict() for n in nodes],
            }

    if name == "recallweft_check_staleness":
        with MemoryGraph(db_path) as graph:
            return graph.check_staleness(ws_root)

    if name == "recallweft_compile_handoff":
        event = str(args.get("event") or "PreCompact")
        token_budget = int(args.get("token_budget") or 1200)
        scope = str(args.get("scope") or "all")
        with MemoryGraph(db_path) as graph:
            capsule = compile_handoff(
                graph,
                event=event,
                token_budget=token_budget,
                workspace_root=ws_root,
                scope_filter=scope,
                persist=True,
            )
            return capsule.to_dict()

    if name == "recallweft_export_migration":
        target = str(args.get("target_provider") or "").strip()
        if not target:
            raise ValueError("'target_provider' is required for recallweft_export_migration.")
        scope = str(args.get("scope") or "all")
        include_stale = bool(args.get("include_stale", False))
        with MemoryGraph(db_path) as graph:
            pack = graph.export_migration(target, scope=scope, include_stale=include_stale)
            return pack.to_dict()

    raise KeyError(f"Unknown MCP tool: {name}")


def _read_exact(stream: BinaryIO, length: int) -> bytes:
    buf = bytearray()
    while len(buf) < length:
        chunk = stream.read(length - len(buf))
        if not chunk:
            raise EOFError("Unexpected EOF while reading MCP Content-Length payload.")
        buf.extend(chunk)
    return bytes(buf)


def read_mcp_message(in_stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """Read one JSON-RPC message using either Content-Length headers or NDJSON framing."""
    while True:
        first_line = in_stream.readline()
        if first_line == b"":
            return None, "ndjson"
        stripped = first_line.strip()
        if not stripped:
            continue
        if stripped.startswith(b"{"):
            msg = json.loads(stripped.decode("utf-8"))
            if not isinstance(msg, dict):
                raise ValueError("JSON-RPC payload must be an object.")
            return msg, "ndjson"

        # Content-Length framing
        headers: dict[str, str] = {}
        cur_line = first_line
        while cur_line not in (b"\r\n", b"\n", b""):
            decoded = cur_line.decode("ascii", errors="replace").strip()
            if ":" in decoded:
                key, val = decoded.split(":", 1)
                headers[key.strip().lower()] = val.strip()
            cur_line = in_stream.readline()
            if cur_line == b"":
                raise EOFError("Unexpected EOF in MCP headers.")

        raw_len = headers.get("content-length")
        if raw_len is None:
            raise ValueError("Missing Content-Length header in MCP frame.")
        content_len = int(raw_len)
        if content_len <= 0 or content_len > MAX_MCP_MESSAGE_BYTES:
            raise ValueError(f"Invalid Content-Length: {content_len}")

        body = _read_exact(in_stream, content_len)
        msg = json.loads(body.decode("utf-8"))
        if not isinstance(msg, dict):
            raise ValueError("JSON-RPC payload must be an object.")
        return msg, "content-length"


def write_mcp_message(out_stream: BinaryIO, payload: dict[str, Any], framing: str) -> None:
    """Write one JSON-RPC response using matching Content-Length or NDJSON framing."""
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framing == "content-length":
        header = f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii")
        out_stream.write(header + raw)
    else:
        out_stream.write(raw + b"\n")
    out_stream.flush()


def handle_mcp_request(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request and return response dict or None for notifications."""
    req_id = msg.get("id")
    method = str(msg.get("method") or "")
    params = msg.get("params")
    if not isinstance(params, dict):
        params = {}

    # Notifications have no 'id'
    if req_id is None or method.startswith("notifications/"):
        return None

    if method == "initialize":
        proto = str(params.get("protocolVersion") or "2024-11-05")
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "recallweft-studio", "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": _TOOLS_SPEC}}

    if method == "tools/call":
        tool_name = str(params.get("name") or "")
        tool_args = params.get("arguments")
        if not isinstance(tool_args, dict):
            tool_args = {}
        try:
            result = _execute_tool(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(result)}],
                    "isError": False,
                },
            }
        except KeyError as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": str(exc)},
            }
        except (ValueError, PathSecurityError, FileNotFoundError, OSError) as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps({"error": str(exc)})}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(
    in_stream: BinaryIO | None = None,
    out_stream: BinaryIO | None = None,
) -> int:
    """Run the binary stdio MCP JSON-RPC 2.0 server loop until EOF."""
    reader = in_stream if in_stream is not None else sys.stdin.buffer
    writer = out_stream if out_stream is not None else sys.stdout.buffer

    while True:
        framing = "ndjson"
        try:
            msg, framing = read_mcp_message(reader)
        except EOFError:
            break
        except (json.JSONDecodeError, ValueError) as exc:
            write_mcp_message(
                writer,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                },
                framing,
            )
            continue

        if msg is None:
            break

        response = handle_mcp_request(msg)
        if response is not None:
            write_mcp_message(writer, response, framing)

    return 0


def main() -> int:
    """CLI entrypoint for `python -m recallweft.mcp_server`."""
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
