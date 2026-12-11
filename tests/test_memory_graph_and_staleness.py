"""Tests for SQLite WAL + FTS5 graph, safe quoting, temporal edges, staleness, and migration."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any

import pytest

from recallweft.memory_graph import MemoryGraph, safe_fts5_query
from recallweft.models import (
    AuditFinding,
    MemoryNode,
    PathSecurityError,
    deterministic_finding_id,
    deterministic_node_id,
    resolve_safe_path,
)


def test_resolve_safe_path_blocks_traversal_and_symlinks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    inside = ws / "src" / "app.py"
    inside.parent.mkdir()
    inside.write_text("print('ok')\n", encoding="utf-8")

    resolved = resolve_safe_path(ws, "src/app.py", must_exist=True)
    assert resolved == inside.resolve()

    with pytest.raises(PathSecurityError):
        resolve_safe_path(ws, "../outside.txt")

    with pytest.raises(PathSecurityError):
        resolve_safe_path(ws, "//server/share/secret.txt")

    with pytest.raises(PathSecurityError):
        resolve_safe_path(ws, "a\x00b")

    with pytest.raises(PathSecurityError):
        resolve_safe_path(ws, ".")

    # Always verify symlink guard deterministically even on unprivileged Windows hosts
    symlink_mock = ws / "link_mock.txt"
    symlink_mock.write_text("target", encoding="utf-8")
    real_is_symlink = Path.is_symlink
    monkeypatch.setattr(
        Path,
        "is_symlink",
        lambda self: True if self.name == "link_mock.txt" else real_is_symlink(self),
    )
    with pytest.raises(PathSecurityError):
        resolve_safe_path(ws, "link_mock.txt")
    monkeypatch.undo()

    link_path = ws / "link_out.txt"
    outside_file = tmp_path / "secret.txt"
    outside_file.write_text("hidden", encoding="utf-8")
    try:
        os.symlink(outside_file, link_path)
    except OSError:
        return
    with pytest.raises(PathSecurityError):
        resolve_safe_path(ws, "link_out.txt")


def test_reparse_point_guard_rejects_windows_reparse_attr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    target = ws / "junction_target.txt"
    target.write_text("ok\n", encoding="utf-8")

    real_lstat = os.lstat

    class _ReparseStatProxy:
        st_file_attributes = 0x0400  # FILE_ATTRIBUTE_REPARSE_POINT

        def __init__(self, wrapped: os.stat_result) -> None:
            self._wrapped = wrapped

        def __getattr__(self, name: str) -> Any:
            return getattr(self._wrapped, name)

    def _patched_lstat(path_obj: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> Any:
        st = real_lstat(path_obj, *args, **kwargs)
        if Path(path_obj).name == "junction_target.txt":
            return _ReparseStatProxy(st)
        return st

    monkeypatch.setattr(
        "recallweft.models.stat.FILE_ATTRIBUTE_REPARSE_POINT",
        0x0400,
        raising=False,
    )
    monkeypatch.setattr("recallweft.models.os.lstat", _patched_lstat)
    with pytest.raises(PathSecurityError):
        resolve_safe_path(ws, "junction_target.txt")


def test_fts5_punctuation_queries_never_raise(tmp_path: Path) -> None:
    db_path = tmp_path / "mem.db"
    with MemoryGraph(db_path) as graph:
        node = MemoryNode(
            node_id=deterministic_node_id(
                "claude",
                "project",
                "endpoint",
                "Bind foo-bar:baz/qux@host on 127.0.0.1:8765",
            ),
            provider="claude",
            scope="project",
            category="command_port",
            topic_key="endpoint",
            title="Endpoint Config",
            content="Bind foo-bar:baz/qux@host on 127.0.0.1:8765 cleanly.",
            timestamp="2026-02-01T10:00:00Z",
        )
        graph.add_node(node)

        for weird_q in (
            "foo-bar:baz/qux@host",
            "---",
            ":::",
            "@",
            '"unclosed quote',
            "AND OR NOT NEAR",
            "127.0.0.1:8765",
            "***",
            "",
        ):
            _ = safe_fts5_query(weird_q)
            res = graph.search_graph(weird_q)
            assert isinstance(res, list)

        hits = graph.search_graph("foo-bar:baz/qux@host")
        assert len(hits) == 1


def test_temporal_supersedes_and_conflicts_with_edges(tmp_path: Path) -> None:
    db_path = tmp_path / "graph.db"
    with MemoryGraph(db_path) as graph:
        older = MemoryNode(
            node_id=deterministic_node_id(
                "chatgpt",
                "project",
                "database_backend",
                "Use JSON flat files",
            ),
            provider="chatgpt",
            scope="project",
            category="decision_accepted",
            topic_key="database_backend",
            title="JSON Store",
            content="Use JSON flat files for persistence.",
            timestamp="2026-01-01T00:00:00Z",
        )
        newer = MemoryNode(
            node_id=deterministic_node_id(
                "claude",
                "project",
                "database_backend",
                "Switched to SQLite WAL",
            ),
            provider="claude",
            scope="project",
            category="decision_accepted",
            topic_key="database_backend",
            title="SQLite WAL",
            content="Switched to SQLite WAL with FTS5 indexing.",
            timestamp="2026-02-01T00:00:00Z",
        )
        graph.add_node(older)
        _, edges_added, _ = graph.add_node(newer)
        assert edges_added == 1

        # Idempotent re-insert does not duplicate
        is_new, re_edges, _ = graph.add_node(newer)
        assert is_new is False
        assert re_edges == 0

        edges = graph.list_edges(relation="supersedes")
        assert len(edges) == 1
        assert edges[0].source_id == newer.node_id
        assert edges[0].target_id == older.node_id

        active_only = graph.search_graph(include_superseded=False)
        assert [n.node_id for n in active_only] == [newer.node_id]

        # Opposing hard constraints at same topic create conflicts_with edge
        c1 = MemoryNode(
            node_id=deterministic_node_id(
                "claude",
                "project",
                "logging_rule",
                "Always log raw prompts",
            ),
            provider="claude",
            scope="project",
            category="hard_constraint",
            topic_key="logging_rule",
            title="Constraint A",
            content="Always enable verbose prompt logging.",
            timestamp="2026-03-01T00:00:00Z",
        )
        c2 = MemoryNode(
            node_id=deterministic_node_id(
                "grok",
                "project",
                "logging_rule",
                "Must never log raw prompts",
            ),
            provider="grok",
            scope="project",
            category="hard_constraint",
            topic_key="logging_rule",
            title="Constraint B",
            content="Must never log raw user prompts.",
            timestamp="2026-03-01T00:00:00Z",
        )
        graph.add_node(c1)
        _, conflict_edges, _ = graph.add_node(c2)
        assert conflict_edges == 1
        conflicts = graph.list_edges(relation="conflicts_with")
        assert len(conflicts) == 1


def test_file_anchor_staleness_and_windows_tempdir_cleanup() -> None:
    with tempfile.TemporaryDirectory(prefix="rw_stale_") as tmp:
        ws = Path(tmp)
        target = ws / "recallweft_target.py"
        target.write_text("VALUE = 1\n", encoding="utf-8")

        with MemoryGraph(ws / ".recallweft" / "memory.db") as graph:
            node = MemoryNode(
                node_id=deterministic_node_id(
                    "claude_code",
                    "project",
                    "target_cfg",
                    "Anchor recallweft_target.py",
                ),
                provider="claude_code",
                scope="project",
                category="fact",
                topic_key="target_cfg",
                title="Target Anchored",
                content="Module recallweft_target.py sets VALUE = 1.",
                file_refs=["recallweft_target.py"],
                timestamp="2026-02-10T00:00:00Z",
            )
            _, _, anc_added = graph.add_node(node, workspace_root=ws)
            assert anc_added == 1

            fresh = graph.check_staleness(ws)
            assert fresh["fresh_count"] == 1
            assert fresh["stale_count"] == 0

            # Modify file -> STALE
            target.write_text("VALUE = 2\n", encoding="utf-8")
            stale = graph.check_staleness(ws)
            assert stale["stale_count"] == 1
            assert node.node_id in stale["stale_node_ids"]

            # Delete file -> MISSING
            target.unlink()
            missing = graph.check_staleness(ws)
            assert missing["missing_count"] == 1
    # Exiting TemporaryDirectory verifies WAL checkpoint + close left no Windows locks


def test_migration_exporters_exclude_quarantined_and_superseded(tmp_path: Path) -> None:
    db_path = tmp_path / "mig.db"
    with MemoryGraph(db_path) as graph:
        g_node = MemoryNode(
            node_id=deterministic_node_id(
                "chatgpt",
                "global",
                "response_style",
                "Prefer concise answers",
            ),
            provider="chatgpt",
            scope="global",
            category="preference",
            topic_key="response_style",
            title="Style",
            content="Always prefer concise technical responses.",
            timestamp="2026-02-01T00:00:00Z",
        )
        p_old = MemoryNode(
            node_id=deterministic_node_id("chatgpt", "project", "port_binding", "Old port 3000"),
            provider="chatgpt",
            scope="project",
            category="command_port",
            topic_key="port_binding",
            title="Old Port",
            content="Serve UI on port 3000.",
            timestamp="2026-01-01T00:00:00Z",
        )
        p_new = MemoryNode(
            node_id=deterministic_node_id("claude", "project", "port_binding", "New port 8765"),
            provider="claude",
            scope="project",
            category="command_port",
            topic_key="port_binding",
            title="New Port",
            content="Serve UI on 127.0.0.1:8765.",
            timestamp="2026-02-05T00:00:00Z",
        )
        graph.add_node(g_node)
        graph.add_node(p_old)
        graph.add_node(p_new)
        graph.add_finding(
            AuditFinding(
                finding_id=deterministic_finding_id("github_token", "secret", "ghp_***redacted***"),
                rule="github_token",
                category="secret",
                severity="HIGH",
                redacted_excerpt="ghp_***redacted***",
                source_provider="chatgpt",
                quarantined=True,
            )
        )

        for target in ("chatgpt", "claude", "gemini", "grok", "markdown", "json"):
            pack = graph.export_migration(target, scope="all")
            assert pack.exported_count == 2
            assert pack.skipped_quarantined == 1
            assert "127.0.0.1:8765" in pack.payload_text
            assert "port 3000" not in pack.payload_text
            assert "ghp_***redacted***" not in pack.payload_text

        global_only = graph.export_migration("claude", scope="global")
        assert global_only.exported_count == 1
        assert "<user_preferences>" in global_only.payload_text
