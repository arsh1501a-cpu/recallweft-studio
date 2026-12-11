"""Compaction-proof PreCompact & SessionStart handoff capsule compiler."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from recallweft.memory_graph import MemoryGraph
from recallweft.models import HandoffCapsule, MemoryNode, utc_now_iso


def estimate_tokens(text: str) -> int:
    """Estimate LLM token count deterministically on CPU (~4 characters per token)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def _node_to_entry(node: MemoryNode) -> dict[str, Any]:
    return {
        "node_id": node.node_id,
        "topic_key": node.topic_key,
        "scope": node.scope,
        "category": node.category,
        "status": node.status,
        "content": node.content,
        "rationale": node.rationale,
        "file_refs": list(node.file_refs),
        "timestamp": node.timestamp,
    }


def _format_entry_line(entry: dict[str, Any]) -> str:
    tags: list[str] = [str(entry["scope"]), str(entry["topic_key"])]
    if entry.get("status") == "stale":
        tags.append("STALE")
    elif entry.get("status") == "conflicted":
        tags.append("CONFLICTED")
    line = f"- [{' | '.join(tags)}] {entry['content']}"
    rationale = str(entry.get("rationale") or "").strip()
    if rationale and rationale.lower() not in str(entry["content"]).lower():
        line += f" (Rationale: {rationale})"
    return line


def _render_markdown(
    *,
    event: str,
    token_budget: int,
    truncated_count: int,
    hard_constraints: list[dict[str, Any]],
    rejected_decisions: list[dict[str, Any]],
    accepted_decisions: list[dict[str, Any]],
    active_commands_and_ports: list[dict[str, Any]],
    open_loops: list[dict[str, Any]],
    stale_warnings: list[dict[str, Any]],
) -> str:
    lines: list[str] = [
        f"# RecallWeft {event} Handoff Capsule",
        f"_Budget: {token_budget} tokens | Truncated: {truncated_count}_",
    ]
    sections: tuple[tuple[str, list[dict[str, Any]]], ...] = (
        ("## Hard Constraints", hard_constraints),
        ("## Rejected Decisions (Do Not Retry)", rejected_decisions),
        ("## Accepted Decisions", accepted_decisions),
        ("## Active Commands & Ports", active_commands_and_ports),
        ("## Open Loops", open_loops),
    )
    for heading, items in sections:
        if not items:
            continue
        lines.append("")
        lines.append(heading)
        for item in items:
            lines.append(_format_entry_line(item))

    if stale_warnings:
        lines.append("")
        lines.append("## Stale File Anchor Warnings")
        for warn in stale_warnings:
            lines.append(f"- [{warn['status']}] {warn['rel_path']} (node {warn['node_id']})")

    return "\n".join(lines) + "\n"


def compile_handoff(
    graph: MemoryGraph,
    *,
    event: str = "PreCompact",
    token_budget: int = 1200,
    workspace_root: Path | str | None = None,
    scope_filter: str = "all",
    persist: bool = True,
) -> HandoffCapsule:
    """Compile a priority-ordered, token-budgeted handoff capsule from the memory graph."""
    budget = max(32, int(token_budget))
    stale_warnings: list[dict[str, Any]] = []
    if workspace_root is not None:
        staleness = graph.check_staleness(workspace_root)
        stale_warnings = [
            anc
            for anc in staleness.get("anchors", [])
            if anc.get("status") in ("STALE", "MISSING")
        ]
    else:
        stale_warnings = [
            anc.to_dict()
            for anc in graph.list_anchors()
            if anc.status in ("STALE", "MISSING")
        ]

    nodes = graph.search_graph(
        query="",
        scope=scope_filter,
        include_superseded=False,
        limit=500,
    )
    nodes = [n for n in nodes if n.status != "quarantined"]

    # Bucket strictly by compaction-survival priority
    buckets: dict[str, list[MemoryNode]] = {
        "hard_constraints": [],
        "rejected_decisions": [],
        "accepted_decisions": [],
        "active_commands_and_ports": [],
        "open_loops": [],
    }

    for node in nodes:
        if node.category == "hard_constraint":
            buckets["hard_constraints"].append(node)
        elif node.category == "decision_rejected":
            buckets["rejected_decisions"].append(node)
        elif node.category == "command_port":
            buckets["active_commands_and_ports"].append(node)
        elif node.category == "open_loop":
            buckets["open_loops"].append(node)
        else:
            buckets["accepted_decisions"].append(node)

    # Sort each bucket deterministically (decision_accepted ahead of preference/fact, newest first)
    for key in buckets:
        buckets[key].sort(key=lambda n: n.node_id)
        buckets[key].sort(key=lambda n: n.timestamp, reverse=True)
        if key == "accepted_decisions":
            buckets[key].sort(
                key=lambda n: (
                    0
                    if n.category == "decision_accepted"
                    else (1 if n.category == "preference" else 2)
                )
            )

    selected: dict[str, list[dict[str, Any]]] = {k: [] for k in buckets}
    truncated_count = 0

    priority_order = (
        "hard_constraints",
        "rejected_decisions",
        "accepted_decisions",
        "active_commands_and_ports",
        "open_loops",
    )

    # Trim stale warnings first only if extremely tight budget
    kept_warnings: list[dict[str, Any]] = []
    for warn in stale_warnings:
        candidate_warnings = [*kept_warnings, warn]
        trial = _render_markdown(
            event=event,
            token_budget=budget,
            truncated_count=0,
            hard_constraints=[],
            rejected_decisions=[],
            accepted_decisions=[],
            active_commands_and_ports=[],
            open_loops=[],
            stale_warnings=candidate_warnings,
        )
        if estimate_tokens(trial) <= max(32, budget // 2):
            kept_warnings.append(warn)
        else:
            truncated_count += 1

    # Greedily add items in strict priority order while keeping rendered_markdown <= budget
    for bucket_name in priority_order:
        for node in buckets[bucket_name]:
            entry = _node_to_entry(node)
            selected[bucket_name].append(entry)
            trial_md = _render_markdown(
                event=event,
                token_budget=budget,
                truncated_count=truncated_count,
                hard_constraints=selected["hard_constraints"],
                rejected_decisions=selected["rejected_decisions"],
                accepted_decisions=selected["accepted_decisions"],
                active_commands_and_ports=selected["active_commands_and_ports"],
                open_loops=selected["open_loops"],
                stale_warnings=kept_warnings,
            )
            if estimate_tokens(trial_md) > budget:
                selected[bucket_name].pop()
                truncated_count += 1

    rendered_md = _render_markdown(
        event=event,
        token_budget=budget,
        truncated_count=truncated_count,
        hard_constraints=selected["hard_constraints"],
        rejected_decisions=selected["rejected_decisions"],
        accepted_decisions=selected["accepted_decisions"],
        active_commands_and_ports=selected["active_commands_and_ports"],
        open_loops=selected["open_loops"],
        stale_warnings=kept_warnings,
    )
    est_tokens = estimate_tokens(rendered_md)

    created_at = utc_now_iso()
    cap_hash = hashlib.sha256(
        f"{event}|{budget}|{scope_filter}|{rendered_md}".encode()
    ).hexdigest()[:16]
    capsule = HandoffCapsule(
        capsule_id=f"cap_{cap_hash}",
        event=event,
        token_budget=budget,
        estimated_tokens=est_tokens,
        truncated_count=truncated_count,
        hard_constraints=selected["hard_constraints"],
        rejected_decisions=selected["rejected_decisions"],
        accepted_decisions=selected["accepted_decisions"],
        active_commands_and_ports=selected["active_commands_and_ports"],
        open_loops=selected["open_loops"],
        stale_warnings=kept_warnings,
        rendered_markdown=rendered_md,
        created_at=created_at,
    )
    if persist:
        graph.save_handoff(capsule.to_dict())
    return capsule
