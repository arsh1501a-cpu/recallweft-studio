"""Streaming/chunked AI archive importers, zip-slip guards, and Global-vs-Scoped classifier."""

from __future__ import annotations

import html
import io
import json
import re
import zipfile
from collections import deque
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from recallweft.models import (
    AuditFinding,
    MemoryNode,
    deterministic_node_id,
    normalize_whitespace,
    utc_now_iso,
)
from recallweft.security_audit import redact_and_audit

DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024
DEFAULT_MAX_ZIP_ENTRIES = 500
DEFAULT_MAX_ZIP_MEMBER_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_ZIP_TOTAL_BYTES = 64 * 1024 * 1024

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_FILE_REF_RE = re.compile(
    r"(?<![A-Za-z0-9_/@.-])"
    r"(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_][A-Za-z0-9_.-]*\."
    r"(?:py|ts|tsx|js|mjs|cjs|json|md|toml|yaml|yml|sql|html|css|sh|ps1)\b"
)
_URL_RE = re.compile(r"https?://\S+")
_PORT_OR_CMD_RE = re.compile(
    r"(?i)(?:\b(?:pytest|ruff|mypy|npm|node|uvicorn|python|cargo|go|git|docker|recallweft)\b|"
    r"--port\s+\d{2,5}|localhost:\d{2,5}|127\.0\.0\.1:\d{2,5}|:\d{4,5}\b)"
)

_GLOBAL_SIGNALS = (
    "always prefer",
    "i prefer",
    "my preference",
    "communication style",
    "response style",
    "concise answers",
    "no emojis",
    "avoid emojis",
    "dark mode",
    "timezone",
    "tone:",
    "style:",
    "across all projects",
    "in general i",
    "personal preference",
)
_PROJECT_SIGNALS = (
    "repo",
    "repository",
    "workspace",
    "endpoint",
    "database",
    "sqlite",
    "postgres",
    "redis",
    "port ",
    "localhost",
    "127.0.0.1",
    "migration",
    "schema",
    "src/",
    "tests/",
    "recallweft",
    "precompact",
    "sessionstart",
    "mcp",
)

_HARD_CONSTRAINT_RE = re.compile(
    r"(?i)\b(?:must not|must never|do not|don't|never|forbidden|prohibited|"
    r"hard constraint|strictly forbid|only bind to|always validate)\b"
)
_REJECTED_DECISION_RE = re.compile(
    r"(?i)\b(?:rejected|decided against|rolled back|abandoned|dropped|ruled out|"
    r"did not work|failed because|avoid using)\b"
)
_ACCEPTED_DECISION_RE = re.compile(
    r"(?i)\b(?:chose|chosen|decided to|adopted|selected|switched to|migrated to|"
    r"standardized on|using\s+(?:sqlite|postgresql|fastapi|node|python|typescript))\b"
)
_OPEN_LOOP_RE = re.compile(
    r"(?i)\b(?:todo|fixme|next step|open loop|pending|unresolved|blocked on|remaining|need to)\b"
)
_PREFERENCE_RE = re.compile(
    r"(?i)\b(?:prefer|preference|style|tone|concise|verbose|format|timezone|indentation)\b"
)

_TOPIC_BUCKETS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "database_backend",
        ("sqlite", "postgres", "postgresql", "mysql", "mongodb", "database", "db"),
    ),
    ("cache_backend", ("redis", "memcached", "cache")),
    ("auth_strategy", ("oauth", "jwt", "auth", "session", "passkey", "sso")),
    ("port_binding", ("port", "127.0.0.1", "localhost", "bind", "http server")),
    ("package_manager", ("uv ", "pip ", "npm ", "pnpm", "yarn", "poetry")),
    ("testing_framework", ("pytest", "unittest", "node --test", "jest", "vitest")),
    ("response_style", ("concise", "tone", "emoji", "verbose", "bullet", "formatting")),
    ("frontend_stack", ("typescript", "react", "svelte", "html", "css", "tailwind")),
    ("mcp_transport", ("mcp", "json-rpc", "content-length", "stdio")),
    ("memory_compaction", ("precompact", "sessionstart", "compaction", "handoff")),
)

_RATIONALE_RE = re.compile(
    r"(?i)(?:because|since|due to|reason:|rationale:|failed because)\s+(.+?)(?:[.;\n]|$)"
)


class ImportParseError(ValueError):
    """Raised when an import file cannot be safely parsed."""


def _epoch_or_str_to_iso(value: Any) -> str:
    if isinstance(value, (int, float)) and value > 0:
        try:
            dt = datetime.fromtimestamp(float(value), tz=UTC)
            return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
        except (OSError, OverflowError, ValueError):
            return utc_now_iso()
    if isinstance(value, str) and value.strip():
        return value.strip()[:40]
    return utc_now_iso()


def extract_file_refs(text: str) -> list[str]:
    """Extract probable relative workspace file references from text (excluding URLs)."""
    cleaned = _URL_RE.sub(" ", text)
    refs: list[str] = []
    seen: set[str] = set()
    for match in _FILE_REF_RE.finditer(cleaned):
        candidate = match.group(0).strip(".,:;()'\"`")
        if candidate.startswith(("/", "\\")) or ".." in candidate:
            continue
        norm = candidate.replace("\\", "/")
        if norm not in seen:
            seen.add(norm)
            refs.append(norm)
    return refs


def extract_rationale(text: str) -> str:
    """Extract explicit rationale or failure explanation from memory text."""
    match = _RATIONALE_RE.search(text)
    if match:
        return normalize_whitespace(match.group(1))[:280]
    return ""


def extract_topic_key(text: str, category: str = "fact") -> str:
    """Derive a deterministic semantic topic key so temporal updates link cleanly."""
    prefix_match = re.match(r"^\s*([A-Za-z][A-Za-z0-9 _-]{2,36})\s*[:=]\s+\S+", text)
    if prefix_match:
        key_part = re.sub(r"[^a-z0-9]+", "_", prefix_match.group(1).lower()).strip("_")
        if key_part and key_part not in ("note", "fact", "user", "assistant", "system", "todo"):
            return key_part[:48]

    lowered = text.lower()
    for bucket, keywords in _TOPIC_BUCKETS:
        if any(kw in lowered for kw in keywords):
            return bucket

    tokens = re.findall(r"[a-z0-9]{3,}", lowered)
    stopwords = {
        "the", "and", "for", "with", "that", "this", "from", "into", "about",
        "must", "never", "always", "prefer", "using", "chose", "rejected",
        "project", "user", "assistant", "not", "use", "should", "need",
    }
    meaningful = [tok for tok in tokens if tok not in stopwords][:4]
    if meaningful:
        return "_".join(meaningful)[:48]
    return f"{category}_item"


def classify_scope_and_category(
    text: str,
    *,
    explicit_scope: str | None = None,
    explicit_category: str | None = None,
) -> tuple[str, str]:
    """Classify a memory text into (scope, category)."""
    lowered = text.lower()
    file_refs = extract_file_refs(text)

    if explicit_category in (
        "preference",
        "hard_constraint",
        "decision_accepted",
        "decision_rejected",
        "fact",
        "command_port",
        "open_loop",
    ):
        category = explicit_category
    elif _HARD_CONSTRAINT_RE.search(text):
        category = "hard_constraint"
    elif _REJECTED_DECISION_RE.search(text):
        category = "decision_rejected"
    elif _ACCEPTED_DECISION_RE.search(text):
        category = "decision_accepted"
    elif _OPEN_LOOP_RE.search(text):
        category = "open_loop"
    elif _PORT_OR_CMD_RE.search(text):
        category = "command_port"
    elif _PREFERENCE_RE.search(text):
        category = "preference"
    else:
        category = "fact"

    if explicit_scope in ("global", "project"):
        scope = explicit_scope
    else:
        has_project_cue = bool(file_refs) or bool(_PORT_OR_CMD_RE.search(text)) or any(
            sig in lowered for sig in _PROJECT_SIGNALS
        )
        has_global_cue = any(sig in lowered for sig in _GLOBAL_SIGNALS) or category == "preference"
        if has_project_cue:
            scope = "project"
        elif has_global_cue:
            scope = "global"
        else:
            scope = "project"

    return scope, category


def iter_json_array_items(
    path: Path,
    *,
    chunk_size: int = 65536,
    max_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> Iterator[Any]:
    """Stream top-level JSON array items incrementally via JSONDecoder.raw_decode."""
    if not path.is_file():
        raise ImportParseError(f"JSON file not found: {path}")
    size = path.stat().st_size
    if size > max_bytes:
        raise ImportParseError(f"File exceeds max_bytes ({size} > {max_bytes}): {path}")
    if size == 0:
        raise ImportParseError(f"Empty JSON file: {path}")

    decoder = json.JSONDecoder()
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        buf = ""
        idx = 0
        in_array = False
        eof = False

        def _refill() -> bool:
            nonlocal buf, idx, eof
            if eof:
                return False
            chunk = handle.read(chunk_size)
            if not chunk:
                eof = True
                return False
            buf = buf[idx:] + chunk
            idx = 0
            return True

        while True:
            while idx >= len(buf) or buf[idx].isspace():
                if idx < len(buf) and buf[idx].isspace():
                    idx += 1
                elif not _refill():
                    break

            if idx >= len(buf):
                if not in_array:
                    raise ImportParseError(f"Empty or whitespace-only JSON file: {path}")
                raise ImportParseError(f"Unexpected EOF before closing JSON array in {path}")

            if not in_array:
                if buf[idx] == "[":
                    in_array = True
                    idx += 1
                    continue
                # Not a top-level array (likely a JSON object wrapper)
                rest = buf[idx:] + handle.read()
                try:
                    parsed = json.loads(rest)
                except json.JSONDecodeError as exc:
                    raise ImportParseError(f"Invalid JSON in {path}: {exc}") from exc
                yield parsed
                return

            if buf[idx] == "]":
                return
            if buf[idx] == ",":
                idx += 1
                continue

            while True:
                try:
                    obj, next_idx = decoder.raw_decode(buf, idx)
                    idx = next_idx
                    yield obj
                    break
                except json.JSONDecodeError as exc:
                    if not _refill():
                        raise ImportParseError(
                            f"Corrupt JSON near offset {idx} in {path}: {exc}"
                        ) from exc


def iter_safe_zip_members(
    zip_path: Path,
    *,
    max_entries: int = DEFAULT_MAX_ZIP_ENTRIES,
    max_member_bytes: int = DEFAULT_MAX_ZIP_MEMBER_BYTES,
    max_total_bytes: int = DEFAULT_MAX_ZIP_TOTAL_BYTES,
) -> Iterator[tuple[str, bytes]]:
    """Safely iterate over archive members blocking zip-slip traversal, symlinks, and bombs."""
    if not zip_path.is_file():
        raise ImportParseError(f"Zip archive not found: {zip_path}")
    if zip_path.stat().st_size > max_total_bytes:
        raise ImportParseError(f"Zip archive exceeds size limit: {zip_path}")

    total_read = 0
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > max_entries:
                raise ImportParseError(
                    f"Zip archive contains too many entries ({len(infos)} > {max_entries})"
                )
            for info in infos:
                if info.is_dir():
                    continue
                name = info.filename
                if "\x00" in name or name.startswith(("/", "\\")) or ":" in name.split("/", 1)[0]:
                    raise ImportParseError(f"Unsafe zip member path rejected: {name}")
                norm_parts = name.replace("\\", "/").split("/")
                if any(part == ".." for part in norm_parts):
                    raise ImportParseError(f"Zip-slip path traversal rejected: {name}")
                # Reject Unix symlink entries encoded in external_attr
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    raise ImportParseError(f"Zip symlink member rejected: {name}")
                if info.file_size > max_member_bytes:
                    raise ImportParseError(
                        f"Zip member '{name}' exceeds max_member_bytes ({info.file_size})"
                    )
                if total_read + info.file_size > max_total_bytes:
                    raise ImportParseError("Zip uncompressed size exceeds max_total_bytes")

                with zf.open(info, "r") as member:
                    data = member.read(max_member_bytes + 1)
                if len(data) > max_member_bytes:
                    raise ImportParseError(f"Zip member '{name}' decompressed beyond size limit")
                total_read += len(data)
                if total_read > max_total_bytes:
                    raise ImportParseError("Zip total uncompressed bytes exceeded limit")
                yield name.replace("\\", "/"), data
    except zipfile.BadZipFile as exc:
        raise ImportParseError(f"Corrupt zip archive {zip_path}: {exc}") from exc


def _extract_candidate_statements(raw_text: str) -> list[str]:
    """Split conversation or memory prose into focused candidate memory statements."""
    cleaned = html.unescape(_HTML_TAG_RE.sub(" ", raw_text)).strip()
    if not cleaned:
        return []
    lines = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
    statements: list[str] = []
    for ln in lines:
        ln_clean = re.sub(r"^[-*•]\s+", "", ln)
        ln_clean = re.sub(r"^\d+\.\s+", "", ln_clean)
        ln_clean = normalize_whitespace(ln_clean)
        if len(ln_clean) < 12:
            continue
        if len(ln_clean) > 600:
            # Split long multi-sentence turns into clean sentences
            for sent in re.split(r"(?<=[.!?])\s+", ln_clean):
                sent_norm = normalize_whitespace(sent)
                if len(sent_norm) >= 12:
                    statements.append(sent_norm[:600])
        else:
            statements.append(ln_clean)
    return statements[:40]


def _make_memory_and_audit(
    *,
    raw_text: str,
    provider: str,
    source_thread: str,
    title: str,
    timestamp: str,
    metadata: dict[str, Any] | None = None,
    explicit_scope: str | None = None,
    explicit_category: str | None = None,
) -> tuple[MemoryNode | None, list[AuditFinding]]:
    redacted_text, findings, should_quarantine = redact_and_audit(
        raw_text,
        provider=provider,
        source_thread=source_thread,
        metadata=metadata,
    )
    if should_quarantine:
        return None, findings

    clean_text = normalize_whitespace(redacted_text)
    if len(clean_text) < 8:
        return None, findings

    scope, category = classify_scope_and_category(
        clean_text,
        explicit_scope=explicit_scope,
        explicit_category=explicit_category,
    )
    topic_key = extract_topic_key(clean_text, category)
    rationale = extract_rationale(clean_text)
    file_refs = extract_file_refs(clean_text)
    node_id = deterministic_node_id(provider, scope, topic_key, clean_text, source_thread)
    node_title = normalize_whitespace(title)[:120] or f"{provider}:{topic_key}"
    node = MemoryNode(
        node_id=node_id,
        provider=provider,
        scope=scope,
        category=category,
        topic_key=topic_key,
        title=node_title,
        content=clean_text,
        rationale=rationale,
        timestamp=timestamp or utc_now_iso(),
        source_thread=source_thread,
        status="active",
        confidence=0.9 if category in ("hard_constraint", "decision_rejected") else 0.85,
        file_refs=file_refs,
        metadata=dict(metadata or {}),
    )
    return node, findings


def _parse_chatgpt_item(item: dict[str, Any]) -> list[tuple[str, str, str, str, dict[str, Any]]]:
    """Extract (thread_id, title, timestamp, text, metadata) tuples from a ChatGPT object."""
    records: list[tuple[str, str, str, str, dict[str, Any]]] = []
    if "memories" in item and isinstance(item["memories"], list):
        for idx, mem in enumerate(item["memories"]):
            if isinstance(mem, str):
                records.append((f"chatgpt_mem_{idx}", "ChatGPT Memory", utc_now_iso(), mem, {}))
            elif isinstance(mem, dict):
                txt = str(mem.get("content") or mem.get("text") or "").strip()
                if txt:
                    ts = _epoch_or_str_to_iso(mem.get("updated_at") or mem.get("created_at"))
                    meta = {
                        k: mem[k]
                        for k in ("is_deleted", "deleted", "deleted_at")
                        if k in mem
                    }
                    rec_id = str(mem.get("id") or f"chatgpt_mem_{idx}")
                    records.append((rec_id, "ChatGPT Memory", ts, txt, meta))
        return records

    # Single memory object inside an array
    if "mapping" not in item and ("content" in item or "text" in item):
        txt = str(item.get("content") or item.get("text") or "").strip()
        if txt:
            ts = _epoch_or_str_to_iso(item.get("updated_at") or item.get("created_at"))
            meta = {k: item[k] for k in ("is_deleted", "deleted", "deleted_at") if k in item}
            records.append((str(item.get("id") or "chatgpt_mem"), "ChatGPT Memory", ts, txt, meta))
        return records

    thread_id = str(item.get("id") or item.get("conversation_id") or "chatgpt_conv")
    title = str(item.get("title") or "ChatGPT Conversation")
    conv_ts = _epoch_or_str_to_iso(item.get("update_time") or item.get("create_time"))
    conv_deleted = bool(item.get("is_deleted") or item.get("deleted") or item.get("deleted_at"))
    mapping = item.get("mapping")
    if not isinstance(mapping, dict):
        return records

    # Detect roots and orphaned nodes
    roots: list[str] = []
    orphaned_nodes: list[str] = []
    for node_key, node_obj in mapping.items():
        if not isinstance(node_obj, dict):
            continue
        parent_id = node_obj.get("parent")
        if parent_id is None:
            roots.append(str(node_key))
        elif str(parent_id) not in mapping:
            orphaned_nodes.append(str(node_key))

    visited: set[str] = set()
    queue: deque[str] = deque(roots)
    ordered_keys: list[str] = []
    while queue:
        cur = queue.popleft()
        if cur in visited or cur not in mapping:
            continue
        visited.add(cur)
        ordered_keys.append(cur)
        node_obj = mapping.get(cur)
        if isinstance(node_obj, dict):
            for child in node_obj.get("children") or []:
                queue.append(str(child))
    for k in mapping:
        if k not in visited:
            ordered_keys.append(str(k))

    for key in ordered_keys:
        node_obj = mapping.get(key)
        if not isinstance(node_obj, dict):
            continue
        msg = node_obj.get("message")
        if not isinstance(msg, dict):
            continue
        content = msg.get("content")
        parts_text = ""
        if isinstance(content, dict):
            parts = content.get("parts") or []
            parts_text = "\n".join(str(p) for p in parts if isinstance(p, (str, int, float)))
        elif isinstance(content, str):
            parts_text = content
        if not parts_text.strip():
            continue
        msg_ts = _epoch_or_str_to_iso(msg.get("create_time") or conv_ts)
        node_meta: dict[str, Any] = {}
        if conv_deleted:
            node_meta["is_deleted"] = True
        if key in orphaned_nodes:
            node_meta["missing_parent"] = True
            node_meta["orphaned"] = True
        for stmt in _extract_candidate_statements(parts_text):
            records.append((thread_id, title, msg_ts, stmt, node_meta))
    return records


def _parse_claude_item(item: dict[str, Any]) -> list[tuple[str, str, str, str, dict[str, Any]]]:
    records: list[tuple[str, str, str, str, dict[str, Any]]] = []
    if "conversations_memory" in item or "memories" in item:
        mem_data = item.get("memories") or item.get("conversations_memory")
        if isinstance(mem_data, str) and mem_data.strip():
            for stmt in _extract_candidate_statements(mem_data):
                records.append(("claude_memory", "Claude Memory", utc_now_iso(), stmt, {}))
        elif isinstance(mem_data, list):
            for idx, m in enumerate(mem_data):
                txt = str(m.get("content") or m.get("text") or m) if isinstance(m, dict) else str(m)
                for stmt in _extract_candidate_statements(txt):
                    records.append((f"claude_mem_{idx}", "Claude Memory", utc_now_iso(), stmt, {}))
        return records

    thread_id = str(item.get("uuid") or item.get("id") or "claude_conv")
    title = str(item.get("name") or item.get("title") or "Claude Conversation")
    conv_ts = _epoch_or_str_to_iso(item.get("updated_at") or item.get("created_at"))
    conv_meta: dict[str, Any] = {}
    if item.get("is_deleted") or item.get("deleted_at") or item.get("deleted"):
        conv_meta["is_deleted"] = True

    messages = item.get("chat_messages") or item.get("messages") or []
    if isinstance(messages, list):
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            pieces: list[str] = []
            if isinstance(msg.get("text"), str) and msg["text"].strip():
                pieces.append(msg["text"])
            elif isinstance(msg.get("content"), str) and msg["content"].strip():
                pieces.append(msg["content"])
            elif isinstance(msg.get("content"), list):
                for blk in msg["content"]:
                    if isinstance(blk, dict) and isinstance(blk.get("text"), str):
                        pieces.append(blk["text"])
            msg_ts = _epoch_or_str_to_iso(msg.get("created_at") or conv_ts)
            meta = dict(conv_meta)
            if msg.get("deleted"):
                meta["is_deleted"] = True
            for stmt in _extract_candidate_statements("\n".join(pieces)):
                records.append((thread_id, title, msg_ts, stmt, meta))
    return records


def _parse_gemini_item(item: dict[str, Any]) -> list[tuple[str, str, str, str, dict[str, Any]]]:
    records: list[tuple[str, str, str, str, dict[str, Any]]] = []
    if "conversations" in item and isinstance(item["conversations"], list):
        for sub in item["conversations"]:
            if isinstance(sub, dict):
                records.extend(_parse_gemini_item(sub))
        return records

    thread_id = str(item.get("id") or item.get("conversation_id") or "gemini_takeout")
    title = str(item.get("title") or item.get("header") or "Gemini Takeout")
    ts = _epoch_or_str_to_iso(item.get("time") or item.get("create_time"))
    meta: dict[str, Any] = {}
    if item.get("is_deleted") or item.get("deleted"):
        meta["is_deleted"] = True

    texts: list[str] = []
    for key in ("text", "prompt", "response", "title"):
        val = item.get(key)
        if isinstance(val, str) and val.strip():
            if key == "title" and val.startswith("Prompted "):
                texts.append(val[len("Prompted "):])
            elif key != "title":
                texts.append(val)
    for sub_item in item.get("safeHtmlItem") or []:
        if isinstance(sub_item, dict) and isinstance(sub_item.get("html"), str):
            texts.append(sub_item["html"])
    for msg in item.get("messages") or item.get("turns") or []:
        if isinstance(msg, dict):
            t = msg.get("text") or msg.get("content") or ""
            if isinstance(t, str) and t.strip():
                texts.append(t)

    for stmt in _extract_candidate_statements("\n".join(texts)):
        records.append((thread_id, title, ts, stmt, meta))
    return records


def _parse_grok_item(item: dict[str, Any]) -> list[tuple[str, str, str, str, dict[str, Any]]]:
    records: list[tuple[str, str, str, str, dict[str, Any]]] = []
    if "conversations" in item and isinstance(item["conversations"], list):
        for entry in item["conversations"]:
            if isinstance(entry, dict):
                records.extend(_parse_grok_item(entry))
        return records

    raw_conv = item.get("conversation")
    conv_meta_obj = raw_conv if isinstance(raw_conv, dict) else item
    thread_id = str(
        conv_meta_obj.get("id") or conv_meta_obj.get("conversation_id") or "grok_conv"
    )
    title = str(conv_meta_obj.get("title") or "Grok Conversation")
    conv_ts = _epoch_or_str_to_iso(
        conv_meta_obj.get("modify_time") or conv_meta_obj.get("create_time")
    )
    meta: dict[str, Any] = {}
    if conv_meta_obj.get("is_deleted") or conv_meta_obj.get("deleted"):
        meta["is_deleted"] = True

    responses = item.get("responses") or item.get("messages") or []
    if isinstance(responses, list):
        for resp in responses:
            if not isinstance(resp, dict):
                continue
            raw_inner = resp.get("response")
            inner = raw_inner if isinstance(raw_inner, dict) else resp
            msg_text = str(inner.get("message") or inner.get("text") or inner.get("content") or "")
            msg_ts = _epoch_or_str_to_iso(inner.get("create_time") or conv_ts)
            for stmt in _extract_candidate_statements(msg_text):
                records.append((thread_id, title, msg_ts, stmt, meta))
    return records


def _parse_claude_code_jsonl(
    path: Path,
    max_bytes: int,
) -> tuple[list[tuple[str, str, str, str, dict[str, Any]]], list[str]]:
    records: list[tuple[str, str, str, str, dict[str, Any]]] = []
    errors: list[str] = []
    if path.stat().st_size > max_bytes:
        return records, [f"Transcript exceeds max_bytes ({max_bytes}): {path}"]

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for lineno, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"Line {lineno} invalid JSONL skipped: {exc}")
                continue
            if not isinstance(entry, dict):
                continue

            session_id = str(entry.get("sessionId") or path.stem)
            ts = _epoch_or_str_to_iso(entry.get("timestamp"))
            meta: dict[str, Any] = {}
            if entry.get("cwd"):
                meta["cwd"] = str(entry["cwd"])
            if entry.get("is_deleted") or entry.get("deleted"):
                meta["is_deleted"] = True
            if entry.get("orphaned"):
                meta["orphaned"] = True

            msg = entry.get("message") if isinstance(entry.get("message"), dict) else entry
            content = msg.get("content") if isinstance(msg, dict) else entry.get("content")
            texts: list[str] = []
            if isinstance(content, str):
                texts.append(content)
            elif isinstance(content, list):
                for block in content:
                    if not isinstance(block, dict):
                        continue
                    btype = block.get("type")
                    if btype == "text" and isinstance(block.get("text"), str):
                        texts.append(block["text"])
                    elif btype == "tool_use":
                        tool_name = str(block.get("name") or "")
                        tool_input = block.get("input") or {}
                        if isinstance(tool_input, dict):
                            if isinstance(tool_input.get("command"), str):
                                texts.append(f"Active command: {tool_input['command']}")
                            for fp_key in ("file_path", "path"):
                                fp_val = tool_input.get(fp_key)
                                if isinstance(fp_val, str):
                                    texts.append(
                                        f"Touched workspace file {fp_val} via {tool_name}"
                                    )

            if isinstance(entry.get("summary"), str):
                texts.append(entry["summary"])

            for stmt in _extract_candidate_statements("\n".join(texts)):
                records.append((session_id, f"Claude Code {session_id}", ts, stmt, meta))
    return records, errors


def _parse_markdown_text(
    text: str,
    *,
    provider: str,
    thread_id: str,
    default_title: str,
) -> list[tuple[str, str, str, str, dict[str, Any]]]:
    records: list[tuple[str, str, str, str, dict[str, Any]]] = []
    cur_title = default_title
    cur_meta: dict[str, Any] = {}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            cur_title = stripped.lstrip("#").strip() or default_title
            continue
        for stmt in _extract_candidate_statements(stripped):
            records.append((thread_id, cur_title, utc_now_iso(), stmt, dict(cur_meta)))
    return records


def auto_detect_provider(path: Path) -> str:
    """Heuristically detect export provider from filename and leading content."""
    suffix = path.suffix.lower()
    name_lower = path.name.lower()
    if suffix == ".jsonl":
        return "claude_code"
    if suffix == ".zip":
        return "gemini"
    if suffix in (".md", ".markdown", ".txt"):
        if "grok" in name_lower:
            return "grok"
        if "claude" in name_lower:
            return "claude"
        if "gemini" in name_lower:
            return "gemini"
        if "chatgpt" in name_lower or "openai" in name_lower:
            return "chatgpt"
        return "markdown"

    if suffix == ".json" and path.is_file():
        try:
            head = path.read_text(encoding="utf-8", errors="ignore")[:8192]
        except OSError:
            return "json"
        if '"mapping"' in head:
            return "chatgpt"
        if '"chat_messages"' in head or '"conversations_memory"' in head:
            return "claude"
        if '"safeHtmlItem"' in head or '"MyActivity"' in head or "Prompted " in head:
            return "gemini"
        if '"responses"' in head and '"conversation"' in head:
            return "grok"
        if '"memories"' in head:
            if "claude" in name_lower:
                return "claude"
            if "grok" in name_lower:
                return "grok"
            return "chatgpt"
    return "json"


def _dispatch_json_item(
    provider: str,
    item: Any,
) -> list[tuple[str, str, str, str, dict[str, Any]]]:
    if not isinstance(item, dict):
        if isinstance(item, str):
            now_ts = utc_now_iso()
            return [
                (f"{provider}_str", f"{provider} memory", now_ts, s, {})
                for s in _extract_candidate_statements(item)
            ]
        return []
    if provider == "chatgpt":
        return _parse_chatgpt_item(item)
    if provider == "claude":
        return _parse_claude_item(item)
    if provider == "gemini":
        return _parse_gemini_item(item)
    if provider == "grok":
        return _parse_grok_item(item)

    # Generic JSON fallback
    if "mapping" in item:
        return _parse_chatgpt_item(item)
    if "chat_messages" in item:
        return _parse_claude_item(item)
    if "responses" in item:
        return _parse_grok_item(item)
    if "safeHtmlItem" in item:
        return _parse_gemini_item(item)

    txt = str(item.get("content") or item.get("text") or item.get("message") or "")
    title = str(item.get("title") or "JSON Memory")
    ts = _epoch_or_str_to_iso(item.get("timestamp") or item.get("created_at"))
    thread = str(item.get("id") or "json_import")
    meta = {k: item[k] for k in ("is_deleted", "deleted", "orphaned") if k in item}
    return [(thread, title, ts, s, meta) for s in _extract_candidate_statements(txt)]


def parse_raw_text(
    text: str,
    *,
    provider: str = "markdown",
    source_thread: str = "manual_input",
    title: str = "Imported Memory",
) -> tuple[list[MemoryNode], list[AuditFinding], list[str]]:
    """Parse raw JSON/JSONL/Markdown string into audited MemoryNodes and AuditFindings."""
    nodes: list[MemoryNode] = []
    findings: list[AuditFinding] = []
    errors: list[str] = []
    seen_nodes: set[str] = set()
    seen_findings: set[str] = set()

    stripped = text.strip()
    if not stripped:
        return nodes, findings, ["Empty input provided."]

    raw_records: list[tuple[str, str, str, str, dict[str, Any]]] = []
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
            items = parsed if isinstance(parsed, list) else [parsed]
            eff_provider = provider if provider != "auto" else "json"
            for item in items:
                raw_records.extend(_dispatch_json_item(eff_provider, item))
        except json.JSONDecodeError as exc:
            errors.append(f"Invalid JSON text: {exc}")
            raw_records.extend(
                _parse_markdown_text(
                    stripped,
                    provider=provider,
                    thread_id=source_thread,
                    default_title=title,
                )
            )
    else:
        raw_records.extend(
            _parse_markdown_text(
                stripped,
                provider=provider,
                thread_id=source_thread,
                default_title=title,
            )
        )

    eff_prov = "markdown" if provider == "auto" else provider
    for thread_id, rec_title, ts, stmt, meta in raw_records:
        node, item_findings = _make_memory_and_audit(
            raw_text=stmt,
            provider=eff_prov,
            source_thread=thread_id,
            title=rec_title,
            timestamp=ts,
            metadata=meta,
        )
        for f in item_findings:
            if f.finding_id not in seen_findings:
                seen_findings.add(f.finding_id)
                findings.append(f)
        if node is not None and node.node_id not in seen_nodes:
            seen_nodes.add(node.node_id)
            nodes.append(node)

    return nodes, findings, errors


def parse_import_file(
    source_path: Path | str,
    *,
    provider: str = "auto",
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[str, list[MemoryNode], list[AuditFinding], list[str]]:
    """Parse and audit an AI export file (.json, .jsonl, .md, .zip) safely."""
    path = Path(source_path)
    nodes: list[MemoryNode] = []
    findings: list[AuditFinding] = []
    errors: list[str] = []

    if not path.exists() or not path.is_file():
        return (
            provider if provider != "auto" else "unknown",
            nodes,
            findings,
            [f"Import file does not exist: {path}"],
        )

    eff_provider = auto_detect_provider(path) if provider == "auto" else provider.lower()
    seen_nodes: set[str] = set()
    seen_findings: set[str] = set()

    def _collect(
        raw_records: list[tuple[str, str, str, str, dict[str, Any]]],
        prov_name: str,
    ) -> None:
        for thread_id, rec_title, ts, stmt, meta in raw_records:
            node, item_findings = _make_memory_and_audit(
                raw_text=stmt,
                provider=prov_name,
                source_thread=thread_id,
                title=rec_title,
                timestamp=ts,
                metadata=meta,
            )
            for f in item_findings:
                if f.finding_id not in seen_findings:
                    seen_findings.add(f.finding_id)
                    findings.append(f)
            if node is not None and node.node_id not in seen_nodes:
                seen_nodes.add(node.node_id)
                nodes.append(node)

    try:
        size = path.stat().st_size
        if size > max_file_bytes:
            return (
                eff_provider,
                nodes,
                findings,
                [f"File exceeds size limit ({size} > {max_file_bytes})"],
            )

        suffix = path.suffix.lower()
        if suffix == ".zip":
            for member_name, data in iter_safe_zip_members(path):
                text = data.decode("utf-8", errors="replace")
                if member_name.lower().endswith(".json"):
                    try:
                        parsed = json.loads(text)
                        items = parsed if isinstance(parsed, list) else [parsed]
                        for item in items:
                            _collect(_dispatch_json_item(eff_provider, item), eff_provider)
                    except json.JSONDecodeError as exc:
                        errors.append(f"Invalid JSON in zip member {member_name}: {exc}")
                elif member_name.lower().endswith((".md", ".txt", ".markdown")):
                    _collect(
                        _parse_markdown_text(
                            text,
                            provider=eff_provider,
                            thread_id=member_name,
                            default_title=Path(member_name).stem,
                        ),
                        eff_provider,
                    )
        elif eff_provider == "claude_code" or suffix == ".jsonl":
            recs, jsonl_errs = _parse_claude_code_jsonl(path, max_file_bytes)
            errors.extend(jsonl_errs)
            _collect(recs, "claude_code")
        elif suffix == ".json":
            for item in iter_json_array_items(path, max_bytes=max_file_bytes):
                _collect(_dispatch_json_item(eff_provider, item), eff_provider)
        else:
            raw_text = io.StringIO(path.read_text(encoding="utf-8", errors="replace")).getvalue()
            _collect(
                _parse_markdown_text(
                    raw_text,
                    provider=eff_provider,
                    thread_id=path.stem,
                    default_title=path.stem,
                ),
                eff_provider,
            )
    except ImportParseError as exc:
        errors.append(str(exc))
    except OSError as exc:
        errors.append(f"I/O failure reading {path}: {exc}")

    return eff_provider, nodes, findings, errors
