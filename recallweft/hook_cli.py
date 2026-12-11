"""Safe stdin-bounded Claude Code hook runner for PreCompact and SessionStart events."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from recallweft.handoff_compiler import compile_handoff  # noqa: E402
from recallweft.memory_graph import MemoryGraph  # noqa: E402
from recallweft.models import is_reparse_or_symlink  # noqa: E402

MAX_HOOK_STDIN_BYTES = 262_144


def _read_bounded_stdin(max_bytes: int = MAX_HOOK_STDIN_BYTES) -> dict[str, Any]:
    if sys.stdin is None or sys.stdin.closed:
        return {}
    try:
        raw = sys.stdin.read(max_bytes + 1)
    except (OSError, ValueError):
        return {}
    if not raw or not raw.strip():
        return {}
    if len(raw.encode("utf-8", errors="ignore")) > max_bytes:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        return {}


def run_hook(
    *,
    event: str = "SessionStart",
    db_path: Path | None = None,
    workspace_root: Path | None = None,
    token_budget: int = 900,
    stdin_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute PreCompact or SessionStart memory hook safely, returning hookSpecificOutput JSON."""
    payload = stdin_payload if stdin_payload is not None else {}
    norm_event = "PreCompact" if event == "PreCompact" else "SessionStart"

    raw_cwd = payload.get("cwd")
    if workspace_root is not None:
        ws_root = workspace_root.resolve()
    elif isinstance(raw_cwd, str) and raw_cwd.strip() and Path(raw_cwd).is_dir():
        ws_root = Path(raw_cwd).resolve()
    else:
        ws_root = Path(os.environ.get("RECALLWEFT_WORKSPACE") or Path.cwd()).resolve()

    transcript_raw = payload.get("transcript_path")
    transcript_file: Path | None = None
    if isinstance(transcript_raw, str) and transcript_raw.strip():
        cand = Path(transcript_raw)
        if cand.is_file() and not is_reparse_or_symlink(cand):
            transcript_file = cand.resolve()

    explicit_db = db_path is not None or bool(os.environ.get("RECALLWEFT_DB"))
    if db_path is not None:
        eff_db = db_path.resolve()
    elif os.environ.get("RECALLWEFT_DB"):
        eff_db = Path(os.environ["RECALLWEFT_DB"]).resolve()
    else:
        eff_db = ws_root / ".recallweft" / "memory.db"

    # Never create DB files inside uninitialized dirs unless requested or transcript exists
    if not eff_db.is_file() and not explicit_db and transcript_file is None:
        return {
            "hookSpecificOutput": {
                "hookEventName": norm_event,
                "additionalContext": (
                    f"[RecallWeft {norm_event}] No workspace memory graph initialized yet at "
                    f"{ws_root.name}. Run `recallweft ingest` or MCP tools when ready."
                ),
            }
        }

    try:
        with MemoryGraph(eff_db) as graph:
            if transcript_file is not None:
                graph.ingest_file(
                    transcript_file,
                    provider="claude_code",
                    workspace_root=ws_root,
                )
            capsule = compile_handoff(
                graph,
                event=norm_event,
                token_budget=token_budget,
                workspace_root=ws_root,
                persist=(norm_event == "PreCompact"),
            )
            has_items = any(
                (
                    capsule.hard_constraints,
                    capsule.rejected_decisions,
                    capsule.accepted_decisions,
                    capsule.active_commands_and_ports,
                    capsule.open_loops,
                    capsule.stale_warnings,
                )
            )
            if has_items:
                context_text = (
                    f"[RecallWeft {norm_event} | capsule={capsule.capsule_id} | "
                    f"tokens={capsule.estimated_tokens}/{capsule.token_budget} | "
                    f"truncated={capsule.truncated_count}]\n"
                    f"{capsule.rendered_markdown}"
                )
            else:
                context_text = (
                    f"[RecallWeft {norm_event} | capsule={capsule.capsule_id}] "
                    "Memory graph active with 0 matching items."
                )
    except Exception as exc:  # noqa: BLE001 - hook must always exit 0 cleanly
        context_text = f"[RecallWeft {norm_event}] Hook skipped safely ({type(exc).__name__})."

    return {
        "hookSpecificOutput": {
            "hookEventName": norm_event,
            "additionalContext": context_text,
        }
    }


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for Claude Code PreCompact / SessionStart hooks."""
    parser = argparse.ArgumentParser(description="RecallWeft Claude Code hook runner")
    parser.add_argument(
        "--event",
        choices=("PreCompact", "SessionStart"),
        default="SessionStart",
        help="Hook lifecycle event name",
    )
    parser.add_argument("--db", type=Path, default=None, help="Optional SQLite DB path")
    parser.add_argument("--workspace", type=Path, default=None, help="Optional workspace root")
    parser.add_argument("--budget", type=int, default=900, help="Handoff token budget")
    parser.add_argument(
        "--max-stdin-bytes",
        type=int,
        default=MAX_HOOK_STDIN_BYTES,
        help="Maximum stdin JSON payload bytes",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    stdin_payload = _read_bounded_stdin(max_bytes=max(1024, args.max_stdin_bytes))
    output = run_hook(
        event=args.event,
        db_path=args.db,
        workspace_root=args.workspace,
        token_budget=args.budget,
        stdin_payload=stdin_payload,
    )
    sys.stdout.write(json.dumps(output) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
