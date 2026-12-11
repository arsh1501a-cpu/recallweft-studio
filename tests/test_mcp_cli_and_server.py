"""Tests for binary stdio MCP server (Content-Length + NDJSON), CLI, and local HTTP server."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from recallweft.cli import main as cli_main
from recallweft.mcp_server import serve_stdio
from recallweft.server import RecallWeftHTTPServer


def _encode_cl(payload: dict[str, Any]) -> bytes:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw


def _decode_cl_frames(raw_bytes: bytes) -> list[dict[str, Any]]:
    buf = io.BytesIO(raw_bytes)
    messages: list[dict[str, Any]] = []
    while True:
        headers: dict[str, str] = {}
        line = buf.readline()
        if not line:
            break
        while line not in (b"\r\n", b"\n", b""):
            k, _, v = line.decode("ascii").partition(":")
            headers[k.strip().lower()] = v.strip()
            line = buf.readline()
        length = int(headers["content-length"])
        messages.append(json.loads(buf.read(length).decode("utf-8")))
    return messages


def test_mcp_server_both_framings_and_all_six_tools(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    sample = ws / "notes.md"
    sample.write_text(
        "- Must never bind outside 127.0.0.1.\n- Rejected XML store because verbose.\n",
        encoding="utf-8",
    )
    db = ws / ".recallweft" / "memory.db"

    # 1. Content-Length framing round-trip
    cl_requests = b"".join(
        [
            _encode_cl(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2024-11-05"},
                }
            ),
            _encode_cl({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            _encode_cl({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
            _encode_cl({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
            _encode_cl(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "recallweft_ingest",
                        "arguments": {
                            "path": "notes.md",
                            "workspace_root": str(ws),
                            "db_path": str(db),
                        },
                    },
                }
            ),
            _encode_cl(
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "recallweft_ingest",
                        "arguments": {
                            "path": "../escape.md",
                            "workspace_root": str(ws),
                            "db_path": str(db),
                        },
                    },
                }
            ),
        ]
    )
    out_cl = io.BytesIO()
    assert serve_stdio(io.BytesIO(cl_requests), out_cl) == 0
    cl_resps = _decode_cl_frames(out_cl.getvalue())
    assert [r["id"] for r in cl_resps] == [1, 2, 3, 4, 5]
    tool_names = {t["name"] for t in cl_resps[2]["result"]["tools"]}
    assert tool_names == {
        "recallweft_ingest",
        "recallweft_audit_ghosts",
        "recallweft_search_graph",
        "recallweft_check_staleness",
        "recallweft_compile_handoff",
        "recallweft_export_migration",
    }
    ingest_payload = json.loads(cl_resps[3]["result"]["content"][0]["text"])
    assert ingest_payload["nodes_added"] == 2
    assert cl_resps[4]["result"]["isError"] is True  # traversal blocked

    # 2. NDJSON framing round-trip covering remaining tools + malformed/unknown method
    common_args = {"db_path": str(db), "workspace_root": str(ws)}
    nd_lines = [
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "recallweft_search_graph",
                    "arguments": {"query": "127.0.0.1", **common_args},
                },
            }
        ),
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "recallweft_audit_ghosts",
                    "arguments": {"text": "Email bob@example.com", **common_args},
                },
            }
        ),
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "recallweft_check_staleness", "arguments": common_args},
            }
        ),
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "recallweft_compile_handoff",
                    "arguments": {"event": "PreCompact", "token_budget": 500, **common_args},
                },
            }
        ),
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "recallweft_export_migration",
                    "arguments": {"target_provider": "claude", **common_args},
                },
            }
        ),
        json.dumps({"jsonrpc": "2.0", "id": 15, "method": "unknown/method"}),
        "{bad json",
    ]
    out_nd = io.BytesIO()
    assert serve_stdio(io.BytesIO(("\n".join(nd_lines) + "\n").encode("utf-8")), out_nd) == 0
    nd_resps = [
        json.loads(ln)
        for ln in out_nd.getvalue().decode("utf-8").splitlines()
        if ln.strip()
    ]
    assert len(nd_resps) == 7
    assert json.loads(nd_resps[0]["result"]["content"][0]["text"])["count"] >= 1
    assert json.loads(nd_resps[1]["result"]["content"][0]["text"])["finding_count"] == 1
    assert json.loads(nd_resps[3]["result"]["content"][0]["text"])["event"] == "PreCompact"
    mig_text = json.loads(nd_resps[4]["result"]["content"][0]["text"])["payload_text"]
    assert "<user_preferences>" in mig_text
    assert nd_resps[5]["error"]["code"] == -32601
    assert nd_resps[6]["error"]["code"] == -32700


def test_http_server_live_meta_injection_api_and_teardown(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ui = tmp_path / "ui"
    ws.mkdir()
    ui.mkdir()
    (ws / "tracked.py").write_text("PORT = 8765\n", encoding="utf-8")
    (ui / "index.html").write_text(
        "<!doctype html><html><head><title>RecallWeft</title></head><body>OK</body></html>",
        encoding="utf-8",
    )
    (tmp_path / "secret.txt").write_text("outside", encoding="utf-8")

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with RecallWeftHTTPServer(
        db_path=ws / "mem.db",
        workspace_root=ws,
        host="127.0.0.1",
        port=0,
        ui_dir=ui,
    ) as srv:
        with opener.open(f"{srv.base_url}/", timeout=5) as resp:
            html_body = resp.read().decode("utf-8")
            assert '<meta name="recallweft-live" content="1">' in html_body

        with opener.open(f"{srv.base_url}/favicon.ico", timeout=5) as resp:
            assert resp.status == 204

        with opener.open(f"{srv.base_url}/api/health", timeout=5) as resp:
            health = json.loads(resp.read().decode("utf-8"))
            assert health["status"] == "ok"

        # Path traversal on static asset must return 403
        try:
            opener.open(f"{srv.base_url}/../secret.txt", timeout=5)
            raise AssertionError("Expected 403 on path traversal")
        except urllib.error.HTTPError as exc:
            assert exc.code == 403

        # POST /api/ingest
        req_ingest = urllib.request.Request(
            f"{srv.base_url}/api/ingest",
            data=json.dumps(
                {"content": "Using tracked.py on 127.0.0.1:8765.", "provider": "markdown"}
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_ingest, timeout=5) as resp:
            ingest_out = json.loads(resp.read().decode("utf-8"))
            assert ingest_out["nodes_added"] == 1

        req_audit = urllib.request.Request(
            f"{srv.base_url}/api/audit",
            data=json.dumps({"text": "Email alice@example.com"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req_audit, timeout=5) as resp:
            assert json.loads(resp.read().decode("utf-8"))["finding_count"] == 1

        endpoints = (
            "/api/snapshot",
            "/api/staleness",
            "/api/handoff?budget=600",
            "/api/migrate?target=claude",
        )
        for endpoint in endpoints:
            with opener.open(f"{srv.base_url}{endpoint}", timeout=5) as resp:
                assert resp.status == 200


def test_cli_end_to_end_commands_and_exit_codes(tmp_path: Path, capsys: Any) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    db = ws / "cli.db"
    anchor = ws / "app.py"
    anchor.write_text("print('v1')\n", encoding="utf-8")

    # Subcommand with --json before subcommand
    rc_demo = cli_main(["--json", "--db", str(db), "--workspace", str(ws), "demo-bundle"])
    assert rc_demo == 0
    demo_out = json.loads(capsys.readouterr().out)
    assert demo_out["stats"]["total_nodes"] >= 6

    rc_graph = cli_main(
        ["graph", "--json", "--db", str(db), "--workspace", str(ws), "--query", "SQLite"]
    )
    assert rc_graph == 0
    assert json.loads(capsys.readouterr().out)["count"] >= 1

    # Ingest file referencing app.py, then mutate app.py and check --fail-on-stale exit code 2
    note = ws / "note.md"
    note.write_text("- Adopted app.py entrypoint for workbench.\n", encoding="utf-8")
    rc_ing = cli_main(
        ["ingest", "--json", "--db", str(db), "--workspace", str(ws), "--input", str(note)]
    )
    assert rc_ing == 0
    _ = capsys.readouterr()

    anchor.write_text("print('v2')\n", encoding="utf-8")
    rc_stale = cli_main(
        ["staleness", "--json", "--db", str(db), "--workspace", str(ws), "--fail-on-stale"]
    )
    assert rc_stale == 2
    assert json.loads(capsys.readouterr().out)["stale_count"] >= 1

    # Audit text with --fail-on-findings returns exit code 2
    rc_audit = cli_main(
        ["audit", "--json", "--text", "Reach bob@example.com", "--fail-on-findings"]
    )
    assert rc_audit == 2
    assert json.loads(capsys.readouterr().out)["finding_count"] == 1

    # Handoff & migrate export inside workspace
    rc_hof = cli_main(
        ["handoff", "--json", "--db", str(db), "--workspace", str(ws), "--out", "cap.md"]
    )
    assert rc_hof == 0
    _ = capsys.readouterr()
    assert (ws / "cap.md").is_file()

    rc_mig = cli_main(
        [
            "migrate",
            "--json",
            "--db",
            str(db),
            "--workspace",
            str(ws),
            "--target",
            "gemini",
            "--out",
            "gem.md",
        ]
    )
    assert rc_mig == 0
    _ = capsys.readouterr()
    assert (ws / "gem.md").is_file()

    ver_proc = subprocess.run(
        [sys.executable, "-m", "recallweft.cli", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ver_proc.returncode == 0
    assert "recallweft-studio" in ver_proc.stdout
