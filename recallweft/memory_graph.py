"""SQLite WAL + FTS5 temporal memory graph, staleness checks, and migration exporters."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from recallweft.importers import parse_import_file, parse_raw_text
from recallweft.models import (
    AuditFinding,
    FileAnchor,
    IngestResult,
    MemoryEdge,
    MemoryNode,
    MigrationPack,
    PathSecurityError,
    compute_file_sha256,
    deterministic_anchor_id,
    deterministic_edge_id,
    normalize_whitespace,
    resolve_safe_path,
    utc_now_iso,
)

_FTS_RESERVED = frozenset({"AND", "OR", "NOT", "NEAR"})
_NEGATION_RE = re.compile(
    r"(?i)\b(?:never|must not|do not|don't|avoid|reject(?:ed)?|forbid|disable)\b"
)
_AFFIRM_RE = re.compile(r"(?i)\b(?:always|must use|chose|adopted|enable|require)\b")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS memories (
    node_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    scope TEXT NOT NULL,
    category TEXT NOT NULL,
    topic_key TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    rationale TEXT NOT NULL DEFAULT '',
    timestamp TEXT NOT NULL,
    source_thread TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    confidence REAL NOT NULL DEFAULT 0.85,
    file_refs_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_memories_scope_topic ON memories(scope, topic_key);
CREATE INDEX IF NOT EXISTS idx_memories_status ON memories(status);

CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
    node_id UNINDEXED,
    title,
    content,
    rationale,
    topic_key,
    category,
    scope
);

CREATE TABLE IF NOT EXISTS memory_edges (
    edge_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_edges_source ON memory_edges(source_id);
CREATE INDEX IF NOT EXISTS idx_edges_target ON memory_edges(target_id);

CREATE TABLE IF NOT EXISTS file_anchors (
    anchor_id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL,
    rel_path TEXT NOT NULL,
    expected_sha256 TEXT NOT NULL,
    actual_sha256 TEXT,
    status TEXT NOT NULL DEFAULT 'FRESH',
    checked_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_anchors_node ON file_anchors(node_id);

CREATE TABLE IF NOT EXISTS quarantine (
    finding_id TEXT PRIMARY KEY,
    rule TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    redacted_excerpt TEXT NOT NULL,
    source_provider TEXT NOT NULL,
    source_thread TEXT NOT NULL,
    quarantined INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS handoffs (
    capsule_id TEXT PRIMARY KEY,
    event TEXT NOT NULL,
    token_budget INTEGER NOT NULL,
    estimated_tokens INTEGER NOT NULL,
    truncated_count INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    rendered_markdown TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def safe_fts5_query(raw_query: str) -> str:
    """Sanitize and quote user search input into an FTS5-safe expression."""
    tokens = re.findall(r"[A-Za-z0-9_]+", raw_query)
    quoted: list[str] = []
    for tok in tokens:
        if tok.upper() in _FTS_RESERVED and len(tokens) > 1:
            continue
        escaped = tok.replace('"', '""')
        quoted.append(f'"{escaped}"')
    return " AND ".join(quoted)


def _has_opposing_polarity(text_a: str, text_b: str) -> bool:
    neg_a = bool(_NEGATION_RE.search(text_a))
    neg_b = bool(_NEGATION_RE.search(text_b))
    aff_a = bool(_AFFIRM_RE.search(text_a))
    aff_b = bool(_AFFIRM_RE.search(text_b))
    return (neg_a and aff_b) or (neg_b and aff_a)


def _row_to_node(row: sqlite3.Row) -> MemoryNode:
    try:
        file_refs = json.loads(row["file_refs_json"])
    except (json.JSONDecodeError, TypeError):
        file_refs = []
    try:
        metadata = json.loads(row["metadata_json"])
    except (json.JSONDecodeError, TypeError):
        metadata = {}
    return MemoryNode(
        node_id=str(row["node_id"]),
        provider=str(row["provider"]),
        scope=str(row["scope"]),
        category=str(row["category"]),
        topic_key=str(row["topic_key"]),
        title=str(row["title"]),
        content=str(row["content"]),
        rationale=str(row["rationale"]),
        timestamp=str(row["timestamp"]),
        source_thread=str(row["source_thread"]),
        status=str(row["status"]),
        confidence=float(row["confidence"]),
        file_refs=list(file_refs) if isinstance(file_refs, list) else [],
        metadata=dict(metadata) if isinstance(metadata, dict) else {},
    )


class MemoryGraph:
    """SQLite WAL + FTS5 temporal memory graph with staleness tracking and migration exporters."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = str(db_path)
        self._conn: sqlite3.Connection | None = None
        self._open()

    def _open(self) -> None:
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        if self.db_path != ":memory:":
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.executescript(_SCHEMA_SQL)
        conn.commit()
        self._conn = conn

    @property
    def conn(self) -> sqlite3.Connection:
        """Return active SQLite connection, reopening if needed."""
        if self._conn is None:
            self._open()
        conn = self._conn
        if conn is None:
            raise RuntimeError("SQLite connection could not be initialized.")
        return conn

    def __enter__(self) -> MemoryGraph:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        """Flush WAL checkpoint and close SQLite handles cleanly (Windows TempDir safe)."""
        if self._conn is None:
            return
        try:
            self._conn.commit()
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            self._conn.close()
            self._conn = None

    def _sync_fts_row(self, node: MemoryNode) -> None:
        cur = self.conn.cursor()
        cur.execute("DELETE FROM memories_fts WHERE node_id = ?", (node.node_id,))
        if node.status != "quarantined":
            cur.execute(
                """
                INSERT INTO memories_fts (
                    node_id, title, content, rationale, topic_key, category, scope
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    node.node_id,
                    node.title,
                    node.content,
                    node.rationale,
                    node.topic_key,
                    node.category,
                    node.scope,
                ),
            )

    def add_finding(self, finding: AuditFinding) -> bool:
        """Persist a ghost-memory audit finding in quarantine; returns True if newly inserted."""
        cur = self.conn.execute(
            "SELECT 1 FROM quarantine WHERE finding_id = ?",
            (finding.finding_id,),
        )
        exists = cur.fetchone() is not None
        self.conn.execute(
            """
            INSERT INTO quarantine (
                finding_id, rule, category, severity, redacted_excerpt,
                source_provider, source_thread, quarantined, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(finding_id) DO UPDATE SET
                severity = excluded.severity,
                redacted_excerpt = excluded.redacted_excerpt,
                quarantined = excluded.quarantined
            """,
            (
                finding.finding_id,
                finding.rule,
                finding.category,
                finding.severity,
                finding.redacted_excerpt,
                finding.source_provider,
                finding.source_thread,
                1 if finding.quarantined else 0,
                finding.created_at or utc_now_iso(),
            ),
        )
        return not exists

    def _record_edge(self, source_id: str, target_id: str, relation: str, reason: str) -> bool:
        edge_id = deterministic_edge_id(source_id, target_id, relation)
        cur = self.conn.execute("SELECT 1 FROM memory_edges WHERE edge_id = ?", (edge_id,))
        if cur.fetchone() is not None:
            return False
        self.conn.execute(
            """
            INSERT INTO memory_edges (edge_id, source_id, target_id, relation, reason, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (edge_id, source_id, target_id, relation, reason, utc_now_iso()),
        )
        return True

    def add_node(
        self,
        node: MemoryNode,
        *,
        workspace_root: Path | str | None = None,
    ) -> tuple[bool, int, int]:
        """Insert or update a MemoryNode, resolve temporal edges, and attach file anchors.

        Returns ``(inserted_new, edges_added, anchors_added)``.
        """
        now = utc_now_iso()
        cur = self.conn.execute("SELECT * FROM memories WHERE node_id = ?", (node.node_id,))
        existing_same = cur.fetchone()
        edges_added = 0
        anchors_added = 0

        if existing_same is not None:
            self.conn.execute(
                """
                UPDATE memories
                SET title = ?, content = ?, rationale = ?, timestamp = ?,
                    file_refs_json = ?, metadata_json = ?, updated_at = ?
                WHERE node_id = ?
                """,
                (
                    node.title,
                    node.content,
                    node.rationale,
                    node.timestamp,
                    json.dumps(node.file_refs),
                    json.dumps(node.metadata),
                    now,
                    node.node_id,
                ),
            )
            self._sync_fts_row(node)
            if workspace_root is not None:
                anchors_added += self.register_file_anchors(node, workspace_root)
            self.conn.commit()
            return False, 0, anchors_added

        # Temporal & contradiction resolution on matching (scope, topic_key)
        peer_rows = self.conn.execute(
            """
            SELECT * FROM memories
            WHERE scope = ? AND topic_key = ? AND node_id != ?
              AND status IN ('active', 'conflicted', 'stale')
            ORDER BY timestamp DESC, node_id ASC
            """,
            (node.scope, node.topic_key, node.node_id),
        ).fetchall()

        new_status = node.status
        for peer in peer_rows:
            peer_id = str(peer["node_id"])
            peer_ts = str(peer["timestamp"])
            peer_content = str(peer["content"])
            peer_cat = str(peer["category"])

            if normalize_whitespace(peer_content) == normalize_whitespace(node.content):
                continue

            hard_conflict = (
                node.category == "hard_constraint"
                and peer_cat == "hard_constraint"
                and _has_opposing_polarity(node.content, peer_content)
            )
            if hard_conflict or not node.timestamp or not peer_ts or node.timestamp == peer_ts:
                if self._record_edge(
                    node.node_id,
                    peer_id,
                    "conflicts_with",
                    f"Conflicting memory on ({node.scope}, {node.topic_key})",
                ):
                    edges_added += 1
                new_status = "conflicted"
                self.conn.execute(
                    "UPDATE memories SET status = 'conflicted', updated_at = ? WHERE node_id = ?",
                    (now, peer_id),
                )
            elif node.timestamp > peer_ts:
                if self._record_edge(
                    node.node_id,
                    peer_id,
                    "supersedes",
                    f"Newer memory ({node.timestamp}) supersedes ({peer_ts}) on {node.topic_key}",
                ):
                    edges_added += 1
                self.conn.execute(
                    "UPDATE memories SET status = 'superseded', updated_at = ? WHERE node_id = ?",
                    (now, peer_id),
                )
            else:
                reason = (
                    f"Existing newer memory ({peer_ts}) supersedes "
                    f"older ({node.timestamp}) on {node.topic_key}"
                )
                if self._record_edge(peer_id, node.node_id, "supersedes", reason):
                    edges_added += 1
                new_status = "superseded"

        node.status = new_status
        self.conn.execute(
            """
            INSERT INTO memories (
                node_id, provider, scope, category, topic_key, title, content,
                rationale, timestamp, source_thread, status, confidence,
                file_refs_json, metadata_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                node.node_id,
                node.provider,
                node.scope,
                node.category,
                node.topic_key,
                node.title,
                node.content,
                node.rationale,
                node.timestamp,
                node.source_thread,
                node.status,
                node.confidence,
                json.dumps(node.file_refs),
                json.dumps(node.metadata),
                now,
                now,
            ),
        )
        self._sync_fts_row(node)
        if workspace_root is not None:
            anchors_added += self.register_file_anchors(node, workspace_root)
        self.conn.commit()
        return True, edges_added, anchors_added

    def register_file_anchors(self, node: MemoryNode, workspace_root: Path | str) -> int:
        """Compute and store SHA-256 file anchors for workspace files referenced by node."""
        added = 0
        ws_root = Path(workspace_root)
        now = utc_now_iso()
        for rel_ref in node.file_refs:
            try:
                safe_file = resolve_safe_path(ws_root, rel_ref, must_exist=False)
            except PathSecurityError:
                continue

            anchor_id = deterministic_anchor_id(node.node_id, rel_ref)
            if safe_file.is_file():
                try:
                    digest = compute_file_sha256(safe_file)
                    status = "FRESH"
                except (OSError, ValueError):
                    continue
            else:
                digest = ""
                status = "MISSING"

            cur = self.conn.execute("SELECT 1 FROM file_anchors WHERE anchor_id = ?", (anchor_id,))
            existed = cur.fetchone() is not None
            self.conn.execute(
                """
                INSERT INTO file_anchors (
                    anchor_id, node_id, rel_path, expected_sha256, actual_sha256, status, checked_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(anchor_id) DO UPDATE SET
                    expected_sha256 = excluded.expected_sha256,
                    actual_sha256 = excluded.actual_sha256,
                    status = excluded.status,
                    checked_at = excluded.checked_at
                """,
                (anchor_id, node.node_id, rel_ref, digest, digest or None, status, now),
            )
            if not existed:
                added += 1
        return added

    def check_staleness(self, workspace_root: Path | str) -> dict[str, Any]:
        """Re-verify SHA-256 hashes of workspace file anchors and flag STALE/MISSING nodes."""
        ws_root = Path(workspace_root)
        now = utc_now_iso()
        rows = self.conn.execute("SELECT * FROM file_anchors ORDER BY rel_path ASC").fetchall()

        node_statuses: dict[str, set[str]] = {}
        anchors_out: list[dict[str, Any]] = []
        fresh_count = 0
        stale_count = 0
        missing_count = 0

        for row in rows:
            anchor_id = str(row["anchor_id"])
            node_id = str(row["node_id"])
            rel_path = str(row["rel_path"])
            expected_sha = str(row["expected_sha256"])

            actual_sha: str | None = None
            status = "MISSING"
            try:
                safe_file = resolve_safe_path(ws_root, rel_path, must_exist=True)
                if safe_file.is_file():
                    actual_sha = compute_file_sha256(safe_file)
                    status = (
                        "FRESH" if expected_sha and actual_sha == expected_sha else "STALE"
                    )
            except (PathSecurityError, FileNotFoundError, OSError, ValueError):
                status = "MISSING"

            if status == "FRESH":
                fresh_count += 1
            elif status == "STALE":
                stale_count += 1
            else:
                missing_count += 1

            self.conn.execute(
                """
                UPDATE file_anchors
                SET actual_sha256 = ?, status = ?, checked_at = ?
                WHERE anchor_id = ?
                """,
                (actual_sha, status, now, anchor_id),
            )
            node_statuses.setdefault(node_id, set()).add(status)
            anchors_out.append(
                FileAnchor(
                    anchor_id=anchor_id,
                    node_id=node_id,
                    rel_path=rel_path,
                    expected_sha256=expected_sha,
                    actual_sha256=actual_sha,
                    status=status,
                    checked_at=now,
                ).to_dict()
            )

        stale_node_ids: list[str] = []
        for node_id, statuses in node_statuses.items():
            node_row = self.conn.execute(
                "SELECT status FROM memories WHERE node_id = ?", (node_id,)
            ).fetchone()
            if node_row is None:
                continue
            cur_status = str(node_row["status"])
            if cur_status in ("superseded", "quarantined"):
                continue
            if "STALE" in statuses or "MISSING" in statuses:
                stale_node_ids.append(node_id)
                if cur_status != "stale":
                    self.conn.execute(
                        "UPDATE memories SET status = 'stale', updated_at = ? WHERE node_id = ?",
                        (now, node_id),
                    )
            elif cur_status == "stale":
                self.conn.execute(
                    "UPDATE memories SET status = 'active', updated_at = ? WHERE node_id = ?",
                    (now, node_id),
                )

        self.conn.commit()
        return {
            "workspace_root": str(ws_root),
            "total_anchors": len(anchors_out),
            "fresh_count": fresh_count,
            "stale_count": stale_count,
            "missing_count": missing_count,
            "stale_node_ids": stale_node_ids,
            "anchors": anchors_out,
        }

    def ingest_nodes_and_findings(
        self,
        *,
        provider: str,
        source_path: str,
        nodes: list[MemoryNode],
        findings: list[AuditFinding],
        errors: list[str] | None = None,
        workspace_root: Path | str | None = None,
    ) -> IngestResult:
        """Persist parsed nodes and audit findings inside the graph."""
        added = 0
        updated = 0
        edges_added = 0
        anchors_added = 0
        quarantined_count = 0

        for finding in findings:
            self.add_finding(finding)
            if finding.quarantined:
                quarantined_count += 1

        for node in nodes:
            is_new, e_add, a_add = self.add_node(node, workspace_root=workspace_root)
            if is_new:
                added += 1
            else:
                updated += 1
            edges_added += e_add
            anchors_added += a_add

        self.conn.commit()
        return IngestResult(
            provider=provider,
            source_path=source_path,
            nodes_added=added,
            nodes_updated=updated,
            quarantined_count=quarantined_count,
            edges_added=edges_added,
            anchors_added=anchors_added,
            findings=findings,
            errors=list(errors or []),
        )

    def ingest_file(
        self,
        source_path: Path | str,
        *,
        provider: str = "auto",
        workspace_root: Path | str | None = None,
    ) -> IngestResult:
        """Parse, audit, and ingest an archive/transcript file into the memory graph."""
        eff_provider, nodes, findings, errors = parse_import_file(source_path, provider=provider)
        return self.ingest_nodes_and_findings(
            provider=eff_provider,
            source_path=str(source_path),
            nodes=nodes,
            findings=findings,
            errors=errors,
            workspace_root=workspace_root,
        )

    def ingest_text(
        self,
        text: str,
        *,
        provider: str = "markdown",
        source_thread: str = "manual_input",
        title: str = "Imported Memory",
        workspace_root: Path | str | None = None,
    ) -> IngestResult:
        """Parse, audit, and ingest raw memory/conversation text into the memory graph."""
        nodes, findings, errors = parse_raw_text(
            text,
            provider=provider,
            source_thread=source_thread,
            title=title,
        )
        return self.ingest_nodes_and_findings(
            provider=provider,
            source_path=f"<inline:{source_thread}>",
            nodes=nodes,
            findings=findings,
            errors=errors,
            workspace_root=workspace_root,
        )

    def search_graph(
        self,
        query: str = "",
        *,
        scope: str = "all",
        category: str = "all",
        include_superseded: bool = False,
        limit: int = 50,
    ) -> list[MemoryNode]:
        """Search memories safely using sanitized FTS5 quoting and optional metadata filters."""
        capped_limit = max(1, min(int(limit), 500))
        norm_scope = scope if scope in ("global", "project") else "all"
        norm_cat = category if category else "all"
        inc_sup = 1 if include_superseded else 0
        fts_expr = safe_fts5_query(query)

        if fts_expr:
            rows = self.conn.execute(
                """
                SELECT m.*
                FROM memories m
                JOIN memories_fts f ON m.node_id = f.node_id
                WHERE m.status != 'quarantined'
                  AND (? = 1 OR m.status != 'superseded')
                  AND (? = 'all' OR m.scope = ?)
                  AND (? = 'all' OR m.category = ?)
                  AND memories_fts MATCH ?
                ORDER BY bm25(memories_fts), m.timestamp DESC, m.node_id ASC
                LIMIT ?
                """,
                (inc_sup, norm_scope, norm_scope, norm_cat, norm_cat, fts_expr, capped_limit),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT m.*
                FROM memories m
                WHERE m.status != 'quarantined'
                  AND (? = 1 OR m.status != 'superseded')
                  AND (? = 'all' OR m.scope = ?)
                  AND (? = 'all' OR m.category = ?)
                ORDER BY m.timestamp DESC, m.node_id ASC
                LIMIT ?
                """,
                (inc_sup, norm_scope, norm_scope, norm_cat, norm_cat, capped_limit),
            ).fetchall()

        return [_row_to_node(r) for r in rows]

    def list_edges(self, relation: str | None = None) -> list[MemoryEdge]:
        """Return memory edges optionally filtered by relation type."""
        if relation:
            rows = self.conn.execute(
                "SELECT * FROM memory_edges WHERE relation = ? "
                "ORDER BY created_at DESC, edge_id ASC",
                (relation,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM memory_edges ORDER BY created_at DESC, edge_id ASC"
            ).fetchall()
        return [
            MemoryEdge(
                edge_id=str(r["edge_id"]),
                source_id=str(r["source_id"]),
                target_id=str(r["target_id"]),
                relation=str(r["relation"]),
                reason=str(r["reason"]),
                created_at=str(r["created_at"]),
            )
            for r in rows
        ]

    def list_quarantine(self) -> list[AuditFinding]:
        """Return all ghost-memory quarantine and audit entries."""
        rows = self.conn.execute(
            "SELECT * FROM quarantine ORDER BY severity ASC, created_at DESC, finding_id ASC"
        ).fetchall()
        return [
            AuditFinding(
                finding_id=str(r["finding_id"]),
                rule=str(r["rule"]),
                category=str(r["category"]),
                severity=str(r["severity"]),
                redacted_excerpt=str(r["redacted_excerpt"]),
                source_provider=str(r["source_provider"]),
                source_thread=str(r["source_thread"]),
                quarantined=bool(r["quarantined"]),
                created_at=str(r["created_at"]),
            )
            for r in rows
        ]

    def list_anchors(self) -> list[FileAnchor]:
        """Return all registered workspace file anchors."""
        rows = self.conn.execute(
            "SELECT * FROM file_anchors ORDER BY rel_path ASC, anchor_id ASC"
        ).fetchall()
        return [
            FileAnchor(
                anchor_id=str(r["anchor_id"]),
                node_id=str(r["node_id"]),
                rel_path=str(r["rel_path"]),
                expected_sha256=str(r["expected_sha256"]),
                actual_sha256=str(r["actual_sha256"]) if r["actual_sha256"] else None,
                status=str(r["status"]),
                checked_at=str(r["checked_at"]),
            )
            for r in rows
        ]

    def list_handoffs(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return persisted compaction handoff summaries."""
        rows = self.conn.execute(
            "SELECT * FROM handoffs ORDER BY created_at DESC, capsule_id ASC LIMIT ?",
            (max(1, min(limit, 200)),),
        ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            try:
                payload = json.loads(row["payload_json"])
            except (json.JSONDecodeError, TypeError):
                payload = {}
            results.append(payload if isinstance(payload, dict) else {})
        return results

    def save_handoff(self, capsule_dict: dict[str, Any]) -> None:
        """Persist a compiled handoff capsule to SQLite."""
        self.conn.execute(
            """
            INSERT INTO handoffs (
                capsule_id, event, token_budget, estimated_tokens,
                truncated_count, payload_json, rendered_markdown, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(capsule_id) DO UPDATE SET
                payload_json = excluded.payload_json,
                rendered_markdown = excluded.rendered_markdown
            """,
            (
                str(capsule_dict["capsule_id"]),
                str(capsule_dict["event"]),
                int(capsule_dict["token_budget"]),
                int(capsule_dict["estimated_tokens"]),
                int(capsule_dict["truncated_count"]),
                json.dumps(capsule_dict),
                str(capsule_dict["rendered_markdown"]),
                str(capsule_dict.get("created_at") or utc_now_iso()),
            ),
        )
        self.conn.commit()

    def get_snapshot(
        self,
        query: str = "",
        scope: str = "all",
        category: str = "all",
    ) -> dict[str, Any]:
        """Return a complete UI/CLI snapshot of nodes, edges, anchors, quarantine, and stats."""
        nodes = self.search_graph(
            query=query,
            scope=scope,
            category=category,
            include_superseded=True,
            limit=200,
        )
        edges = self.list_edges()
        anchors = self.list_anchors()
        quarantine = self.list_quarantine()
        handoffs = self.list_handoffs(limit=10)

        active_count = sum(1 for n in nodes if n.status == "active")
        conflicted_count = sum(1 for n in nodes if n.status == "conflicted")
        stale_count = sum(1 for n in nodes if n.status == "stale")
        superseded_count = sum(1 for n in nodes if n.status == "superseded")
        global_count = sum(1 for n in nodes if n.scope == "global" and n.status != "superseded")
        project_count = sum(1 for n in nodes if n.scope == "project" and n.status != "superseded")

        return {
            "nodes": [n.to_dict() for n in nodes],
            "edges": [e.to_dict() for e in edges],
            "anchors": [a.to_dict() for a in anchors],
            "quarantine": [q.to_dict() for q in quarantine],
            "handoffs": handoffs,
            "stats": {
                "total_nodes": len(nodes),
                "active_nodes": active_count,
                "conflicted_nodes": conflicted_count,
                "stale_nodes": stale_count,
                "superseded_nodes": superseded_count,
                "global_nodes": global_count,
                "project_nodes": project_count,
                "quarantined_findings": sum(1 for q in quarantine if q.quarantined),
                "total_findings": len(quarantine),
                "total_edges": len(edges),
                "stale_anchors": sum(1 for a in anchors if a.status in ("STALE", "MISSING")),
            },
        }

    def export_migration(
        self,
        target_provider: str,
        *,
        scope: str = "all",
        include_stale: bool = False,
    ) -> MigrationPack:
        """Compile a deterministic, redacted cross-chat migration packet for target_provider."""
        target = target_provider.strip().lower()
        if target not in ("chatgpt", "claude", "gemini", "grok", "markdown", "json"):
            raise ValueError(f"Unsupported migration target: {target_provider}")

        all_candidates = self.search_graph(
            query="",
            scope=scope,
            include_superseded=False,
            limit=500,
        )
        stale_warning_count = sum(1 for n in all_candidates if n.status == "stale")
        export_nodes = [
            n
            for n in all_candidates
            if n.status != "quarantined" and (include_stale or n.status != "stale")
        ]
        export_nodes.sort(key=lambda n: (n.scope, n.category, n.topic_key, n.node_id))

        quarantined_rows = self.conn.execute(
            "SELECT COUNT(*) AS cnt FROM quarantine WHERE quarantined = 1"
        ).fetchone()
        skipped_quarantined = int(quarantined_rows["cnt"]) if quarantined_rows else 0

        global_nodes = [n for n in export_nodes if n.scope == "global"]
        project_nodes = [n for n in export_nodes if n.scope == "project"]

        payload_json: dict[str, Any] = {
            "schema": "recallweft.migration.v1",
            "target_provider": target,
            "scope_filter": scope,
            "exported_count": len(export_nodes),
            "skipped_quarantined": skipped_quarantined,
            "stale_warning_count": stale_warning_count,
            "global_memories": [n.to_dict() for n in global_nodes],
            "project_memories": [n.to_dict() for n in project_nodes],
        }

        def _format_bullets(items: list[MemoryNode]) -> list[str]:
            lines: list[str] = []
            for item in items:
                stale_tag = " [STALE]" if item.status == "stale" else ""
                conflict_tag = " [CONFLICTED]" if item.status == "conflicted" else ""
                rat = f" (Reason: {item.rationale})" if item.rationale else ""
                lines.append(
                    f"- [{item.category}]{stale_tag}{conflict_tag} {item.content}{rat}"
                )
            return lines or ["- (none)"]

        if target == "chatgpt":
            sections = [
                "# ChatGPT Custom Instructions & Memory Import",
                "",
                "## What ChatGPT should know about you (Global Preferences)",
                *_format_bullets(global_nodes),
                "",
                "## Project Context & Constraints",
                *_format_bullets(project_nodes),
            ]
            payload_text = "\n".join(sections) + "\n"
        elif target == "claude":
            sections = [
                "<recallweft_memory_transfer>",
                "  <user_preferences>",
                *[f"    {ln}" for ln in _format_bullets(global_nodes)],
                "  </user_preferences>",
                "  <project_memory>",
                *[f"    {ln}" for ln in _format_bullets(project_nodes)],
                "  </project_memory>",
                "</recallweft_memory_transfer>",
            ]
            payload_text = "\n".join(sections) + "\n"
        elif target == "gemini":
            sections = [
                "# Gemini Saved Info & Gem Context Pack",
                "",
                "## Saved Personal Preferences",
                *_format_bullets(global_nodes),
                "",
                "## Active Project Facts & Constraints",
                *_format_bullets(project_nodes),
            ]
            payload_text = "\n".join(sections) + "\n"
        elif target == "grok":
            sections = [
                "# Grok Custom Instructions & Workspace Brief",
                "",
                "## Persistent User Style & Preferences",
                *_format_bullets(global_nodes),
                "",
                "## Project Decisions & Open Loops",
                *_format_bullets(project_nodes),
            ]
            payload_text = "\n".join(sections) + "\n"
        elif target == "json":
            payload_text = json.dumps(payload_json, indent=2) + "\n"
        else:
            summary_line = (
                f"Exported: {len(export_nodes)} | "
                f"Quarantined Skipped: {skipped_quarantined} | "
                f"Stale Warnings: {stale_warning_count}"
            )
            sections = [
                "# Portable AI Memory Export",
                "",
                summary_line,
                "",
                "## Global Scope",
                *_format_bullets(global_nodes),
                "",
                "## Project Scope",
                *_format_bullets(project_nodes),
            ]
            payload_text = "\n".join(sections) + "\n"

        return MigrationPack(
            target_provider=target,
            scope_filter=scope,
            exported_count=len(export_nodes),
            skipped_quarantined=skipped_quarantined,
            stale_warning_count=stale_warning_count,
            payload_text=payload_text,
            payload_json=payload_json,
        )
