"""Tests for compaction-proof handoff compiler and Claude Code hook runner."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from recallweft.handoff_compiler import compile_handoff
from recallweft.hook_cli import run_hook
from recallweft.memory_graph import MemoryGraph
from recallweft.models import MemoryNode, deterministic_node_id


def test_handoff_priority_order_and_strict_token_budget(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    anchored_file = ws / "module_a.py"
    anchored_file.write_text("x = 1\n", encoding="utf-8")

    with MemoryGraph(ws / "mem.db") as graph:
        items = [
            (
                "hard_constraint",
                "bind_loopback",
                "Must never bind HTTP server beyond 127.0.0.1.",
                "Prevents LAN leaks.",
                [],
            ),
            (
                "decision_rejected",
                "redis_eval",
                "Rejected Redis cache daemon.",
                "Failed because 512 MB RAM cap leaves zero daemon headroom.",
                [],
            ),
            (
                "decision_accepted",
                "sqlite_wal",
                "Adopted SQLite WAL + FTS5 in module_a.py.",
                "Single-file transactional index.",
                ["module_a.py"],
            ),
            (
                "command_port",
                "verify_cmd",
                "Run pytest -q and ruff check . after edits.",
                "",
                [],
            ),
            (
                "open_loop",
                "loop_1",
                "TODO: Add multi-OS release checks for chunked Takeout exports.",
                "",
                [],
            ),
            (
                "open_loop",
                "loop_2",
                "TODO: Document optional Colab batch distillation flags in notebook.",
                "",
                [],
            ),
        ]
        for idx, (cat, topic, content, rationale, refs) in enumerate(items):
            graph.add_node(
                MemoryNode(
                    node_id=deterministic_node_id(
                        "claude_code",
                        "project",
                        topic,
                        content,
                        f"s{idx}",
                    ),
                    provider="claude_code",
                    scope="project",
                    category=cat,
                    topic_key=topic,
                    title=topic,
                    content=content,
                    rationale=rationale,
                    timestamp=f"2026-02-0{idx + 1}T10:00:00Z",
                    file_refs=refs,
                ),
                workspace_root=ws,
            )

        # Modify anchored file so stale warning appears in capsule
        anchored_file.write_text("x = 2\n", encoding="utf-8")

        full_cap = compile_handoff(graph, event="PreCompact", token_budget=2000, workspace_root=ws)
        assert full_cap.estimated_tokens <= full_cap.token_budget
        assert full_cap.truncated_count == 0
        assert len(full_cap.hard_constraints) == 1
        assert len(full_cap.rejected_decisions) == 1
        assert "512 MB RAM cap" in full_cap.rendered_markdown
        assert len(full_cap.stale_warnings) == 1

        # Tight token budget preserves hard_constraints/rejected_decisions ahead of open_loops
        tight_cap = compile_handoff(graph, event="PreCompact", token_budget=160, workspace_root=ws)
        assert tight_cap.estimated_tokens <= 160
        assert tight_cap.truncated_count >= 1
        assert len(tight_cap.hard_constraints) == 1
        assert len(tight_cap.open_loops) == 0


def test_hook_cli_bare_empty_dir_and_initialized_workspace(tmp_path: Path) -> None:
    empty_dir = tmp_path / "bare_empty"
    empty_dir.mkdir()

    # Running hook on empty uninitialized temp dir must exit 0 and NOT create DB junk
    res = run_hook(event="SessionStart", workspace_root=empty_dir, stdin_payload={})
    assert res["hookSpecificOutput"]["hookEventName"] == "SessionStart"
    assert "No workspace memory graph initialized" in res["hookSpecificOutput"]["additionalContext"]
    assert not (empty_dir / ".recallweft").exists()

    # Subprocess invocation with invalid stdin JSON must still exit 0 with valid JSON
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "recallweft.hook_cli",
            "--event",
            "PreCompact",
            "--workspace",
            str(empty_dir),
        ],
        input="{not valid json",
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0
    parsed = json.loads(proc.stdout)
    assert parsed["hookSpecificOutput"]["hookEventName"] == "PreCompact"

    # With transcript_path in PreCompact stdin, hook ingests & preserves rejected rationale
    ws_init = tmp_path / "ws_init"
    ws_init.mkdir()
    transcript = ws_init / "transcript.jsonl"
    transcript.write_text(
        json.dumps(
            {
                "sessionId": "cc_1",
                "timestamp": "2026-02-11T12:00:00Z",
                "summary": "Rejected Docker worker because host hardware limits forbid containers.",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    proc_init = subprocess.run(
        [
            sys.executable,
            "-m",
            "recallweft.hook_cli",
            "--event",
            "PreCompact",
            "--workspace",
            str(ws_init),
        ],
        input=json.dumps({"cwd": str(ws_init), "transcript_path": str(transcript)}),
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc_init.returncode == 0
    out_init = json.loads(proc_init.stdout)
    assert "Rejected Docker worker" in out_init["hookSpecificOutput"]["additionalContext"]
