"""Typed data models, deterministic IDs, and path-traversal / symlink security guards."""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

__version__ = "0.1.0"

SUPPORTED_PROVIDERS: tuple[str, ...] = (
    "chatgpt",
    "claude",
    "gemini",
    "grok",
    "claude_code",
    "markdown",
    "json",
)
VALID_SCOPES: tuple[str, ...] = ("global", "project")
VALID_CATEGORIES: tuple[str, ...] = (
    "preference",
    "hard_constraint",
    "decision_accepted",
    "decision_rejected",
    "fact",
    "command_port",
    "open_loop",
    "ghost_artifact",
)
VALID_EDGE_RELATIONS: tuple[str, ...] = (
    "supersedes",
    "conflicts_with",
    "supports",
    "anchored_to",
)
VALID_STALENESS_STATUSES: tuple[str, ...] = ("FRESH", "STALE", "MISSING")


class PathSecurityError(ValueError):
    """Raised when an untrusted path escapes the workspace or traverses a symlink/reparse point."""


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 Z format."""
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalize_whitespace(text: str) -> str:
    """Collapse repeated whitespace while trimming leading/trailing space."""
    return " ".join(text.strip().split())


def deterministic_node_id(
    provider: str,
    scope: str,
    topic_key: str,
    content: str,
    source_thread: str = "",
) -> str:
    """Compute a deterministic SHA-256 node ID for idempotent re-imports."""
    canonical = "|".join(
        [
            provider.strip().lower(),
            scope.strip().lower(),
            topic_key.strip().lower(),
            normalize_whitespace(content),
            source_thread.strip(),
        ]
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:20]
    return f"mem_{digest}"


def deterministic_finding_id(
    rule: str,
    category: str,
    redacted_excerpt: str,
    source_thread: str = "",
) -> str:
    """Compute a deterministic SHA-256 finding ID for ghost-memory audit entries."""
    canonical = "|".join(
        [
            rule.strip().lower(),
            category.strip().lower(),
            normalize_whitespace(redacted_excerpt),
            source_thread.strip(),
        ]
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"aud_{digest}"


def deterministic_edge_id(source_id: str, target_id: str, relation: str) -> str:
    """Compute a deterministic SHA-256 edge ID."""
    canonical = f"{source_id.strip()}|{relation.strip().lower()}|{target_id.strip()}"
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"edge_{digest}"


def deterministic_anchor_id(node_id: str, rel_path: str) -> str:
    """Compute a deterministic SHA-256 file-anchor ID."""
    canonical = f"{node_id.strip()}|{rel_path.replace(chr(92), '/').strip()}"
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"anc_{digest}"


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path exists as a symlink or Windows reparse point."""
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
        reparse_flag = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))
        attrs = int(getattr(st, "st_file_attributes", 0))
        if reparse_flag and (attrs & reparse_flag):
            return True
    except OSError:
        return False
    return False


def resolve_safe_path(
    base_dir: Path | str,
    untrusted_path: Path | str,
    *,
    must_exist: bool = False,
    allow_equal: bool = False,
) -> Path:
    """Resolve an untrusted path strictly inside base_dir without symlink/reparse escapes."""
    raw = str(untrusted_path).strip()
    if not raw or "\x00" in raw:
        raise PathSecurityError("Empty or null-byte path rejected.")

    normalized_raw = raw.replace("\\", "/")
    if normalized_raw.startswith(("//", "\\\\")):
        raise PathSecurityError(f"UNC or network path rejected: {raw}")

    base = Path(base_dir).resolve()
    if is_reparse_or_symlink(Path(base_dir)):
        raise PathSecurityError(f"Base directory cannot be a symlink/reparse point: {base_dir}")

    candidate_input = Path(raw)
    if candidate_input.is_absolute():
        candidate_raw = candidate_input
    else:
        if ".." in Path(normalized_raw).parts:
            # Verify lexical normalization doesn't escape even before filesystem checks
            joined_norm = os.path.normpath(os.path.join(str(base), raw))
            try:
                Path(joined_norm).relative_to(base)
            except ValueError as exc:
                raise PathSecurityError(f"Path traversal rejected: {raw}") from exc
        candidate_raw = base / raw

    # Check every existing prefix component between base and candidate for symlinks/reparse points
    try:
        rel_parts = candidate_raw.absolute().relative_to(base.absolute()).parts
    except ValueError:
        rel_parts = ()

    probe = base
    for part in rel_parts:
        probe = probe / part
        if is_reparse_or_symlink(probe):
            raise PathSecurityError(f"Symlink or reparse point rejected: {probe}")

    resolved = candidate_raw.resolve()
    if is_reparse_or_symlink(resolved):
        raise PathSecurityError(f"Resolved symlink/reparse point rejected: {resolved}")

    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise PathSecurityError(f"Path escapes base directory: {raw}") from exc

    if not allow_equal and resolved == base:
        raise PathSecurityError(f"Path must point inside base directory, not root itself: {raw}")

    if must_exist and not resolved.exists():
        raise FileNotFoundError(f"Target path does not exist: {resolved}")

    return resolved


def compute_file_sha256(path: Path, *, max_bytes: int = 16 * 1024 * 1024) -> str:
    """Compute SHA-256 digest of a regular file within bounded size."""
    if is_reparse_or_symlink(path):
        raise PathSecurityError(f"Refusing to hash symlink/reparse point: {path}")
    size = path.stat().st_size
    if size > max_bytes:
        raise ValueError(f"File exceeds max_bytes ({size} > {max_bytes}): {path}")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(slots=True)
class AuditFinding:
    """Structured ghost-memory audit finding for leaked secrets, PII, or deleted threads."""

    finding_id: str
    rule: str
    category: str
    severity: str
    redacted_excerpt: str
    source_provider: str = "unknown"
    source_thread: str = ""
    quarantined: bool = True
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to a JSON-compatible dictionary."""
        return {
            "finding_id": self.finding_id,
            "rule": self.rule,
            "category": self.category,
            "severity": self.severity,
            "redacted_excerpt": self.redacted_excerpt,
            "source_provider": self.source_provider,
            "source_thread": self.source_thread,
            "quarantined": self.quarantined,
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class FileAnchor:
    """Workspace file-hash anchor verifying whether code memories remain fresh."""

    anchor_id: str
    node_id: str
    rel_path: str
    expected_sha256: str
    actual_sha256: str | None = None
    status: str = "FRESH"
    checked_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        """Serialize file anchor to a JSON-compatible dictionary."""
        return {
            "anchor_id": self.anchor_id,
            "node_id": self.node_id,
            "rel_path": self.rel_path,
            "expected_sha256": self.expected_sha256,
            "actual_sha256": self.actual_sha256,
            "status": self.status,
            "checked_at": self.checked_at,
        }


@dataclass(slots=True)
class MemoryNode:
    """Normalized AI memory node stored in the temporal memory graph."""

    node_id: str
    provider: str
    scope: str
    category: str
    topic_key: str
    title: str
    content: str
    rationale: str = ""
    timestamp: str = field(default_factory=utc_now_iso)
    source_thread: str = ""
    status: str = "active"
    confidence: float = 0.85
    file_refs: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize memory node to a JSON-compatible dictionary."""
        return {
            "node_id": self.node_id,
            "provider": self.provider,
            "scope": self.scope,
            "category": self.category,
            "topic_key": self.topic_key,
            "title": self.title,
            "content": self.content,
            "rationale": self.rationale,
            "timestamp": self.timestamp,
            "source_thread": self.source_thread,
            "status": self.status,
            "confidence": self.confidence,
            "file_refs": list(self.file_refs),
            "metadata": dict(self.metadata),
        }


@dataclass(slots=True)
class MemoryEdge:
    """Directed temporal or semantic relation between two memory nodes."""

    edge_id: str
    source_id: str
    target_id: str
    relation: str
    reason: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        """Serialize memory edge to a JSON-compatible dictionary."""
        return {
            "edge_id": self.edge_id,
            "source_id": self.source_id,
            "target_id": self.target_id,
            "relation": self.relation,
            "reason": self.reason,
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class IngestResult:
    """Summary returned after importing and auditing an AI archive or transcript."""

    provider: str
    source_path: str
    nodes_added: int = 0
    nodes_updated: int = 0
    quarantined_count: int = 0
    edges_added: int = 0
    anchors_added: int = 0
    findings: list[AuditFinding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize ingest result to a JSON-compatible dictionary."""
        return {
            "provider": self.provider,
            "source_path": self.source_path,
            "nodes_added": self.nodes_added,
            "nodes_updated": self.nodes_updated,
            "quarantined_count": self.quarantined_count,
            "edges_added": self.edges_added,
            "anchors_added": self.anchors_added,
            "findings": [f.to_dict() for f in self.findings],
            "errors": list(self.errors),
        }


@dataclass(slots=True)
class HandoffCapsule:
    """Compaction-proof PreCompact / SessionStart handoff capsule."""

    capsule_id: str
    event: str
    token_budget: int
    estimated_tokens: int
    truncated_count: int
    hard_constraints: list[dict[str, Any]] = field(default_factory=list)
    rejected_decisions: list[dict[str, Any]] = field(default_factory=list)
    accepted_decisions: list[dict[str, Any]] = field(default_factory=list)
    active_commands_and_ports: list[dict[str, Any]] = field(default_factory=list)
    open_loops: list[dict[str, Any]] = field(default_factory=list)
    stale_warnings: list[dict[str, Any]] = field(default_factory=list)
    rendered_markdown: str = ""
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        """Serialize handoff capsule to a JSON-compatible dictionary."""
        return {
            "capsule_id": self.capsule_id,
            "event": self.event,
            "token_budget": self.token_budget,
            "estimated_tokens": self.estimated_tokens,
            "truncated_count": self.truncated_count,
            "hard_constraints": list(self.hard_constraints),
            "rejected_decisions": list(self.rejected_decisions),
            "accepted_decisions": list(self.accepted_decisions),
            "active_commands_and_ports": list(self.active_commands_and_ports),
            "open_loops": list(self.open_loops),
            "stale_warnings": list(self.stale_warnings),
            "rendered_markdown": self.rendered_markdown,
            "created_at": self.created_at,
        }


@dataclass(slots=True)
class MigrationPack:
    """Cross-chat portable memory export formatted for a target AI assistant."""

    target_provider: str
    scope_filter: str
    exported_count: int
    skipped_quarantined: int
    stale_warning_count: int
    payload_text: str
    payload_json: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=utc_now_iso)

    def to_dict(self) -> dict[str, Any]:
        """Serialize migration pack to a JSON-compatible dictionary."""
        return {
            "target_provider": self.target_provider,
            "scope_filter": self.scope_filter,
            "exported_count": self.exported_count,
            "skipped_quarantined": self.skipped_quarantined,
            "stale_warning_count": self.stale_warning_count,
            "payload_text": self.payload_text,
            "payload_json": dict(self.payload_json),
            "created_at": self.created_at,
        }
