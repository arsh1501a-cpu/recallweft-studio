"""Unified CLI entrypoint (`recallweft`) with JSON output and explicit exit codes."""

from __future__ import annotations

import argparse
import json
import os
import sys
import webbrowser
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from recallweft.handoff_compiler import compile_handoff
from recallweft.memory_graph import MemoryGraph
from recallweft.models import (
    AuditFinding,
    MemoryNode,
    PathSecurityError,
    __version__,
    deterministic_finding_id,
    deterministic_node_id,
    is_reparse_or_symlink,
    resolve_safe_path,
)
from recallweft.security_audit import audit_text
from recallweft.server import RecallWeftHTTPServer


def _resolve_paths(args: argparse.Namespace) -> tuple[Path, Path]:
    ws_raw = (
        getattr(args, "workspace", None)
        or os.environ.get("RECALLWEFT_WORKSPACE")
        or os.getcwd()
    )
    ws_root = Path(str(ws_raw)).resolve()
    db_raw = getattr(args, "db", None) or os.environ.get("RECALLWEFT_DB")
    db_path = Path(str(db_raw)).resolve() if db_raw else (ws_root / ".recallweft" / "memory.db")
    return ws_root, db_path


def _emit(payload: dict[str, Any], *, as_json: bool, human_text: str) -> None:
    if as_json:
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        sys.stdout.write(human_text.rstrip() + "\n")
    sys.stdout.flush()


def _populate_demo_bundle(graph: MemoryGraph, workspace_root: Path) -> dict[str, Any]:
    """Seed realistic, pre-redacted multi-provider demo data into graph."""
    sample_file = workspace_root / "README.md"
    if not sample_file.is_file():
        sample_file = workspace_root / "demo_anchor.py"
        if not sample_file.is_file():
            sample_file.write_text(
                "# RecallWeft demo workspace anchor\nPORT = 8765\n",
                encoding="utf-8",
            )
    rel_anchor = sample_file.relative_to(workspace_root).as_posix()

    samples: list[dict[str, Any]] = [
        {
            "provider": "chatgpt",
            "scope": "global",
            "category": "preference",
            "topic_key": "response_style",
            "title": "Global Communication Style",
            "content": (
                "Always prefer concise engineering explanations with explicit "
                "verification steps and zero filler."
            ),
            "rationale": "Keeps design reviews fast and actionable.",
            "timestamp": "2026-01-10T09:00:00Z",
            "thread": "chatgpt_pref_01",
            "refs": [],
        },
        {
            "provider": "claude",
            "scope": "project",
            "category": "decision_accepted",
            "topic_key": "database_backend",
            "title": "Old Storage Choice",
            "content": "Initially evaluated JSON flat-file storage for local memory indexing.",
            "rationale": "Simple initial prototype.",
            "timestamp": "2026-01-12T10:00:00Z",
            "thread": "claude_arch_01",
            "refs": [],
        },
        {
            "provider": "claude_code",
            "scope": "project",
            "category": "decision_accepted",
            "topic_key": "database_backend",
            "title": "SQLite WAL + FTS5 Selection",
            "content": (
                f"Switched to SQLite WAL with FTS5 full-text search anchored to {rel_anchor}."
            ),
            "rationale": "Zero external runtime dependencies and transactional ACID indexing.",
            "timestamp": "2026-02-01T14:30:00Z",
            "thread": "cc_session_09",
            "refs": [rel_anchor],
        },
        {
            "provider": "grok",
            "scope": "project",
            "category": "decision_rejected",
            "topic_key": "vector_daemon",
            "title": "Rejected Always-On Vector Daemon",
            "content": "Rejected running a resident background embedding server in RAM.",
            "rationale": (
                "Failed because 512 MB CPU budget leaves no room for persistent "
                "background daemons."
            ),
            "timestamp": "2026-02-02T11:15:00Z",
            "thread": "grok_eval_02",
            "refs": [],
        },
        {
            "provider": "claude_code",
            "scope": "project",
            "category": "hard_constraint",
            "topic_key": "port_binding",
            "title": "Strict Loopback Binding",
            "content": "Must never bind the local HTTP workbench outside 127.0.0.1 loopback.",
            "rationale": "Prevents unauthenticated LAN exposure of user chat memories.",
            "timestamp": "2026-02-03T08:45:00Z",
            "thread": "cc_session_10",
            "refs": [],
        },
        {
            "provider": "gemini",
            "scope": "project",
            "category": "command_port",
            "topic_key": "local_workbench_cmd",
            "title": "Workbench Server Command",
            "content": (
                "Run local workbench via `recallweft serve-ui --port 8765` and "
                "verify with `pytest -q`."
            ),
            "rationale": "Standard offline verification loop.",
            "timestamp": "2026-02-04T12:00:00Z",
            "thread": "gemini_ops_04",
            "refs": [],
        },
        {
            "provider": "claude",
            "scope": "project",
            "category": "open_loop",
            "topic_key": "takeout_streaming",
            "title": "Pending Takeout Regression Fixture",
            "content": "TODO: Add multi-chunk Gemini Takeout zip-slip boundary regression test.",
            "rationale": "Ensures malformed archives cannot escape extraction root.",
            "timestamp": "2026-02-05T16:20:00Z",
            "thread": "claude_qa_05",
            "refs": [],
        },
    ]

    for item in samples:
        node = MemoryNode(
            node_id=deterministic_node_id(
                item["provider"],
                item["scope"],
                item["topic_key"],
                item["content"],
                item["thread"],
            ),
            provider=item["provider"],
            scope=item["scope"],
            category=item["category"],
            topic_key=item["topic_key"],
            title=item["title"],
            content=item["content"],
            rationale=item["rationale"],
            timestamp=item["timestamp"],
            source_thread=item["thread"],
            file_refs=item["refs"],
        )
        graph.add_node(node, workspace_root=workspace_root)

    # Pre-redacted demo quarantine finding (never contains real secret material)
    demo_findings = [
        AuditFinding(
            finding_id=deterministic_finding_id(
                "github_token",
                "secret",
                "ghp_***redacted***",
                "chatgpt_ghost_deleted_01",
            ),
            rule="github_token",
            category="secret",
            severity="HIGH",
            redacted_excerpt="ghp_***redacted***",
            source_provider="chatgpt",
            source_thread="chatgpt_ghost_deleted_01",
            quarantined=True,
        ),
        AuditFinding(
            finding_id=deterministic_finding_id(
                "aws_access_key",
                "secret",
                "AKIA***redacted***",
                "claude_orphan_02",
            ),
            rule="aws_access_key",
            category="secret",
            severity="HIGH",
            redacted_excerpt="AKIA***redacted***",
            source_provider="claude",
            source_thread="claude_orphan_02",
            quarantined=True,
        ),
    ]
    for finding in demo_findings:
        graph.add_finding(finding)

    capsule = compile_handoff(
        graph,
        event="PreCompact",
        token_budget=1200,
        workspace_root=workspace_root,
        persist=True,
    )
    snap = graph.get_snapshot()
    snap["demo_capsule_id"] = capsule.capsule_id
    return snap


def build_parser() -> argparse.ArgumentParser:
    """Build the unified `recallweft` argparse CLI."""
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit machine-readable JSON output",
    )
    common.add_argument(
        "--db",
        type=Path,
        default=argparse.SUPPRESS,
        help="Path to SQLite memory graph database",
    )
    common.add_argument(
        "--workspace",
        type=Path,
        default=argparse.SUPPRESS,
        help="Workspace root directory for file-anchor verification",
    )

    parser = argparse.ArgumentParser(
        prog="recallweft",
        parents=[common],
        description="RecallWeft Studio — Portable AI Memory Graph, Ghost Auditor & Handoff CLI",
    )
    parser.add_argument("--version", action="version", version=f"recallweft-studio {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_ingest = sub.add_parser(
        "ingest",
        parents=[common],
        help="Ingest and audit AI archive or text",
    )
    p_ingest.add_argument(
        "--input",
        type=str,
        default=None,
        help="Archive file path or '-' for stdin",
    )
    p_ingest.add_argument("--text", type=str, default=None, help="Inline text to ingest")
    p_ingest.add_argument("--provider", type=str, default="auto", help="Provider format hint")
    p_ingest.add_argument(
        "--title",
        type=str,
        default="CLI Imported Memory",
        help="Fallback memory title",
    )

    p_audit = sub.add_parser(
        "audit",
        parents=[common],
        help="Audit text/file or list quarantined ghosts",
    )
    p_audit.add_argument("--input", type=Path, default=None, help="Text/archive file to audit")
    p_audit.add_argument("--text", type=str, default=None, help="Inline text to audit")
    p_audit.add_argument("--provider", type=str, default="manual", help="Source provider tag")
    p_audit.add_argument(
        "--quarantine-on-pii",
        action="store_true",
        help="Quarantine on PII findings",
    )
    p_audit.add_argument(
        "--fail-on-findings",
        action="store_true",
        help="Exit 2 when secrets, PII, or ghost artifacts are detected",
    )

    p_graph = sub.add_parser("graph", parents=[common], help="Search and inspect the memory graph")
    p_graph.add_argument("--query", type=str, default="", help="Punctuation-safe FTS5 search query")
    p_graph.add_argument("--scope", choices=("all", "global", "project"), default="all")
    p_graph.add_argument("--category", type=str, default="all")
    p_graph.add_argument("--include-superseded", action="store_true")
    p_graph.add_argument("--limit", type=int, default=50)

    p_stale = sub.add_parser(
        "staleness",
        parents=[common],
        help="Verify SHA-256 workspace file anchors",
    )
    p_stale.add_argument(
        "--fail-on-stale",
        action="store_true",
        help="Exit 2 if any anchor is STALE or MISSING",
    )

    p_handoff = sub.add_parser(
        "handoff",
        parents=[common],
        help="Compile a PreCompact/SessionStart capsule",
    )
    p_handoff.add_argument(
        "--event",
        choices=("PreCompact", "SessionStart", "manual"),
        default="PreCompact",
    )
    p_handoff.add_argument("--budget", type=int, default=1200)
    p_handoff.add_argument("--scope", choices=("all", "global", "project"), default="all")
    p_handoff.add_argument("--no-persist", action="store_true")
    p_handoff.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional relative path inside workspace",
    )

    p_migrate = sub.add_parser(
        "migrate",
        parents=[common],
        help="Export redacted cross-chat migration pack",
    )
    p_migrate.add_argument(
        "--target",
        choices=("chatgpt", "claude", "gemini", "grok", "markdown", "json"),
        default="claude",
    )
    p_migrate.add_argument("--scope", choices=("all", "global", "project"), default="all")
    p_migrate.add_argument("--include-stale", action="store_true")
    p_migrate.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Optional relative path inside workspace",
    )

    p_serve = sub.add_parser(
        "serve-ui",
        parents=[common],
        help="Serve local 127.0.0.1 web workbench",
    )
    p_serve.add_argument("--host", type=str, default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.add_argument("--ui-dir", type=Path, default=None)
    p_serve.add_argument("--open-browser", action="store_true")

    sub.add_parser("mcp", parents=[common], help="Run stdio JSON-RPC 2.0 MCP server")

    p_demo = sub.add_parser("demo-bundle", parents=[common], help="Seed pre-redacted demo dataset")
    p_demo.add_argument("--out", type=Path, default=None, help="Optional relative JSON export path")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning explicit exit codes."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    as_json = bool(getattr(args, "json", False))
    ws_root, db_path = _resolve_paths(args)

    if args.command == "mcp":
        from recallweft.mcp_server import serve_stdio

        return serve_stdio()

    if args.command == "serve-ui":
        try:
            srv = RecallWeftHTTPServer(
                db_path=db_path,
                workspace_root=ws_root,
                host=args.host,
                port=args.port,
                ui_dir=args.ui_dir,
            )
        except ValueError as exc:
            _emit({"error": str(exc)}, as_json=as_json, human_text=f"Error: {exc}")
            return 1

        sys.stdout.write(f"RecallWeft workbench listening on {srv.base_url}\n")
        sys.stdout.flush()
        if args.open_browser:
            webbrowser.open(srv.base_url)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.stop()
        return 0

    if args.command == "ingest":
        if not args.input and not args.text:
            _emit(
                {"error": "Provide --input or --text to ingest."},
                as_json=as_json,
                human_text="Error: Provide --input or --text to ingest.",
            )
            return 1

        with MemoryGraph(db_path) as graph:
            if args.input == "-":
                raw = sys.stdin.read()
                ingest_res = graph.ingest_text(
                    raw,
                    provider="markdown" if args.provider == "auto" else args.provider,
                    title=args.title,
                    workspace_root=ws_root,
                )
            elif args.input:
                in_path = Path(args.input)
                if not in_path.exists() or is_reparse_or_symlink(in_path):
                    msg = f"Invalid or missing input path: {args.input}"
                    _emit({"error": msg}, as_json=as_json, human_text=f"Error: {msg}")
                    return 1
                ingest_res = graph.ingest_file(
                    in_path.resolve(),
                    provider=args.provider,
                    workspace_root=ws_root,
                )
            else:
                ingest_res = graph.ingest_text(
                    str(args.text),
                    provider="markdown" if args.provider == "auto" else args.provider,
                    title=args.title,
                    workspace_root=ws_root,
                )

        payload = ingest_res.to_dict()
        human = (
            f"Ingested ({ingest_res.provider}): +{ingest_res.nodes_added} added, "
            f"{ingest_res.nodes_updated} updated, {ingest_res.edges_added} edges, "
            f"{ingest_res.anchors_added} anchors, {ingest_res.quarantined_count} quarantined."
        )
        if ingest_res.errors:
            human += f" Errors: {'; '.join(ingest_res.errors)}"
        _emit(payload, as_json=as_json, human_text=human)
        failed = (
            bool(ingest_res.errors)
            and ingest_res.nodes_added == 0
            and ingest_res.quarantined_count == 0
        )
        return 1 if failed else 0

    if args.command == "audit":
        if args.input is not None:
            if not args.input.is_file() or is_reparse_or_symlink(args.input):
                msg = f"Invalid or missing audit file: {args.input}"
                _emit({"error": msg}, as_json=as_json, human_text=f"Error: {msg}")
                return 1
            raw_text = args.input.read_text(encoding="utf-8", errors="replace")
            audit_res = audit_text(
                raw_text,
                provider=args.provider,
                quarantine_on_pii=args.quarantine_on_pii,
            )
            human = (
                f"Audit risk={audit_res['risk_level']} "
                f"findings={audit_res['finding_count']} quarantined={audit_res['quarantined']}"
            )
            _emit(audit_res, as_json=as_json, human_text=human)
            return 2 if (args.fail_on_findings and audit_res["finding_count"] > 0) else 0

        if args.text is not None:
            audit_res = audit_text(
                args.text,
                provider=args.provider,
                quarantine_on_pii=args.quarantine_on_pii,
            )
            human = (
                f"Audit risk={audit_res['risk_level']} "
                f"findings={audit_res['finding_count']} quarantined={audit_res['quarantined']}"
            )
            _emit(audit_res, as_json=as_json, human_text=human)
            return 2 if (args.fail_on_findings and audit_res["finding_count"] > 0) else 0

        with MemoryGraph(db_path) as graph:
            findings = graph.list_quarantine()
        q_payload: dict[str, Any] = {
            "quarantined_count": sum(1 for f in findings if f.quarantined),
            "finding_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        human = (
            f"Quarantine entries: {q_payload['quarantined_count']} quarantined / "
            f"{len(findings)} total."
        )
        _emit(q_payload, as_json=as_json, human_text=human)
        return 2 if (args.fail_on_findings and len(findings) > 0) else 0

    if args.command == "graph":
        with MemoryGraph(db_path) as graph:
            nodes = graph.search_graph(
                query=args.query,
                scope=args.scope,
                category=args.category,
                include_superseded=args.include_superseded,
                limit=args.limit,
            )
            edges = graph.list_edges()
            snap = graph.get_snapshot(query=args.query, scope=args.scope, category=args.category)
        g_payload: dict[str, Any] = {
            "count": len(nodes),
            "nodes": [n.to_dict() for n in nodes],
            "edges": [e.to_dict() for e in edges],
            "stats": snap["stats"],
        }
        lines = [f"Memory nodes matched: {len(nodes)} (edges: {len(edges)})"]
        for node in nodes[:25]:
            lines.append(f"- [{node.status} | {node.scope}/{node.category}] {node.content}")
        _emit(g_payload, as_json=as_json, human_text="\n".join(lines))
        return 0

    if args.command == "staleness":
        with MemoryGraph(db_path) as graph:
            stale_res = graph.check_staleness(ws_root)
        human = (
            f"Anchors: {stale_res['total_anchors']} total | "
            f"{stale_res['fresh_count']} FRESH | {stale_res['stale_count']} STALE | "
            f"{stale_res['missing_count']} MISSING"
        )
        _emit(stale_res, as_json=as_json, human_text=human)
        if args.fail_on_stale and (stale_res["stale_count"] > 0 or stale_res["missing_count"] > 0):
            return 2
        return 0

    if args.command == "handoff":
        with MemoryGraph(db_path) as graph:
            capsule = compile_handoff(
                graph,
                event=args.event,
                token_budget=args.budget,
                workspace_root=ws_root,
                scope_filter=args.scope,
                persist=not args.no_persist,
            )
        if args.out is not None:
            try:
                out_file = resolve_safe_path(ws_root, args.out, must_exist=False)
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_text(capsule.rendered_markdown, encoding="utf-8")
            except (PathSecurityError, OSError) as exc:
                _emit(
                    {"error": str(exc)},
                    as_json=as_json,
                    human_text=f"Error writing --out: {exc}",
                )
                return 1
        _emit(capsule.to_dict(), as_json=as_json, human_text=capsule.rendered_markdown)
        return 0

    if args.command == "migrate":
        with MemoryGraph(db_path) as graph:
            pack = graph.export_migration(
                args.target,
                scope=args.scope,
                include_stale=args.include_stale,
            )
        if args.out is not None:
            try:
                out_file = resolve_safe_path(ws_root, args.out, must_exist=False)
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_text(pack.payload_text, encoding="utf-8")
            except (PathSecurityError, OSError) as exc:
                _emit(
                    {"error": str(exc)},
                    as_json=as_json,
                    human_text=f"Error writing --out: {exc}",
                )
                return 1
        _emit(pack.to_dict(), as_json=as_json, human_text=pack.payload_text)
        return 0

    if args.command == "demo-bundle":
        with MemoryGraph(db_path) as graph:
            snap = _populate_demo_bundle(graph, ws_root)
        if args.out is not None:
            try:
                out_file = resolve_safe_path(ws_root, args.out, must_exist=False)
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_text(json.dumps(snap, indent=2) + "\n", encoding="utf-8")
            except (PathSecurityError, OSError) as exc:
                _emit(
                    {"error": str(exc)},
                    as_json=as_json,
                    human_text=f"Error writing --out: {exc}",
                )
                return 1
        stats = snap["stats"]
        human = (
            f"Demo bundle ready at {db_path}: {stats['total_nodes']} nodes, "
            f"{stats['total_edges']} edges, {stats['quarantined_findings']} quarantined."
        )
        _emit(snap, as_json=as_json, human_text=human)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
