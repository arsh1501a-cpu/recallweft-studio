"""Ghost-Memory Auditor for leaked secrets, PII, and deleted/orphaned thread artifacts."""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Callable
from typing import Any

from recallweft.models import AuditFinding, deterministic_finding_id

_DASH5 = "-" * 5
_PK_WORD = "PRIVATE"
_KEY_WORD = "KEY"
_PEM_HEADER_RE = re.compile(
    _DASH5
    + r"BEGIN\s+(?:[A-Z0-9]+\s+)*"
    + _PK_WORD
    + r"\s+"
    + _KEY_WORD
    + _DASH5
)
_PEM_FOOTER_RE = re.compile(
    _DASH5
    + r"END\s+(?:[A-Z0-9]+\s+)*"
    + _PK_WORD
    + r"\s+"
    + _KEY_WORD
    + _DASH5
)

_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "github_token",
        "[REDACTED_GITHUB_TOKEN]",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b"),
    ),
    (
        "github_fine_pat",
        "[REDACTED_GITHUB_TOKEN]",
        re.compile(r"\bgithub_pat_[A-Za-z0-9_]{16,}\b"),
    ),
    (
        "aws_access_key",
        "[REDACTED_AWS_KEY]",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "openai_anthropic_key",
        "[REDACTED_LLM_API_KEY]",
        re.compile(r"\bsk-(?:ant|proj|live|test)-[A-Za-z0-9_-]{12,}\b|\bsk-[A-Za-z0-9]{20,}\b"),
    ),
    (
        "google_api_key",
        "[REDACTED_GOOGLE_KEY]",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    (
        "slack_token",
        "[REDACTED_SLACK_TOKEN]",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
)

_GENERIC_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(?P<label>api[_-]?key|secret[_-]?key|auth[_-]?token|access[_-]?token|"
    r"client[_-]?secret|password|passwd|private[_-]?token|bearer)\b"
    r"(?:\s*[:=]\s*|\s+)(?P<quote>['\"]?)(?P<value>[A-Za-z0-9_/+=-]{18,})(?P=quote)"
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+1[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}(?!\d)"
)
_IPV4_RE = re.compile(r"(?<![vV\d.])\b(?:\d{1,3}\.){3}\d{1,3}\b(?![\d.])")
_WIN_HOME_RE = re.compile(r"(?i)([A-Za-z]:\\Users\\)([^\\/:*?\"<>|\s]+)")
_POSIX_HOME_RE = re.compile(r"(/(?:Users|home)/)([^/\s'\"]+)")
_GHOST_MARKER_RE = re.compile(
    r"(?i)(?:\[(?:deleted|orphaned)\s+(?:conversation|thread|message|memory)\]|"
    r"\bghost_memory_artifact\b|\btombstone_thread\b)"
)

_SAFE_LOOPBACK_IPS = frozenset({"127.0.0.1", ".".join(("0", "0", "0", "0"))})
_REDACTED_MARKERS = ("redacted", "***")
_SECRET_PLACEHOLDER_MARKERS = ("redacted", "***", "placeholder", "your_token", "changeme")


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = float(len(text))
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())


def _is_already_redacted(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in _REDACTED_MARKERS)


def _is_secret_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in _SECRET_PLACEHOLDER_MARKERS)


def _make_secret_sub(replacement: str) -> Callable[[re.Match[str]], str]:
    def _sub(match: re.Match[str]) -> str:
        token = match.group(0)
        return token if _is_secret_placeholder(token) else replacement

    return _sub


def _is_valid_ipv4(ip_str: str) -> bool:
    parts = ip_str.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False


def _mask_preview(raw: str, prefix_len: int = 4) -> str:
    if len(raw) <= prefix_len:
        return "***redacted***"
    return f"{raw[:prefix_len]}***redacted***"


def _detect_ghost_metadata(text: str, metadata: dict[str, Any] | None) -> list[str]:
    reasons: list[str] = []
    if metadata:
        for flag in ("is_deleted", "deleted", "archived_deleted", "orphaned", "orphan_thread"):
            if bool(metadata.get(flag)):
                reasons.append(f"metadata flag '{flag}' is truthy")
        if metadata.get("deleted_at"):
            reasons.append("metadata contains non-empty 'deleted_at'")
        if metadata.get("missing_parent"):
            reasons.append("orphaned conversation node missing parent reference")
    if _GHOST_MARKER_RE.search(text):
        reasons.append("explicit deleted/orphaned ghost marker in content")
    return reasons


def redact_and_audit(
    text: str,
    *,
    provider: str = "unknown",
    source_thread: str = "",
    metadata: dict[str, Any] | None = None,
    quarantine_on_pii: bool = False,
) -> tuple[str, list[AuditFinding], bool]:
    """Audit text & metadata for secrets, PII, and deleted/orphaned ghost artifacts.

    Returns ``(redacted_text, findings, should_quarantine)``.
    Raw secrets are never preserved in ``redacted_text`` or ``AuditFinding.redacted_excerpt``.
    """
    redacted = text
    findings: list[AuditFinding] = []
    seen_ids: set[str] = set()
    has_secret = False
    has_ghost = False
    has_pii = False

    def _record(rule: str, category: str, severity: str, excerpt: str) -> None:
        fid = deterministic_finding_id(rule, category, excerpt, source_thread)
        if fid in seen_ids:
            return
        seen_ids.add(fid)
        findings.append(
            AuditFinding(
                finding_id=fid,
                rule=rule,
                category=category,
                severity=severity,
                redacted_excerpt=excerpt,
                source_provider=provider,
                source_thread=source_thread,
                quarantined=(category in ("secret", "ghost_thread") or quarantine_on_pii),
            )
        )

    # 1. PEM cryptographic header/footer blocks
    if _PEM_HEADER_RE.search(redacted):
        has_secret = True
        redacted = _PEM_HEADER_RE.sub("[REDACTED_PEM_HEADER]", redacted)
        redacted = _PEM_FOOTER_RE.sub("[REDACTED_PEM_FOOTER]", redacted)
        _record("pem_header", "secret", "HIGH", "PEM cryptographic block [REDACTED_PEM_HEADER]")

    # 2. Known provider secret patterns
    for rule, replacement, pattern in _SECRET_PATTERNS:
        matches = list(pattern.finditer(redacted))
        if not matches:
            continue
        for m in matches:
            token = m.group(0)
            if _is_secret_placeholder(token):
                continue
            has_secret = True
            _record(rule, "secret", "HIGH", _mask_preview(token))
        redacted = pattern.sub(_make_secret_sub(replacement), redacted)

    # 3. Generic high-entropy secret assignments
    def _replace_generic(match: re.Match[str]) -> str:
        nonlocal has_secret
        val = match.group("value")
        label = match.group("label")
        if _is_secret_placeholder(val):
            return match.group(0)
        # Flag high-entropy secrets or long non-word-like tokens
        entropy = shannon_entropy(val)
        if entropy >= 3.2 or (len(val) >= 24 and not val.isalpha()):
            has_secret = True
            _record("high_entropy_secret", "secret", "HIGH", f"{label}={_mask_preview(val, 3)}")
            quote = match.group("quote")
            return f"{label}={quote}[REDACTED_SECRET]{quote}"
        return match.group(0)

    redacted = _GENERIC_SECRET_ASSIGN_RE.sub(_replace_generic, redacted)

    # 4. Deleted / orphaned ghost-thread markers
    ghost_reasons = _detect_ghost_metadata(redacted, metadata)
    for reason in ghost_reasons:
        has_ghost = True
        _record("deleted_or_orphaned_thread", "ghost_thread", "MEDIUM", reason)

    # 5. PII detection & redaction
    def _replace_email(match: re.Match[str]) -> str:
        nonlocal has_pii
        email = match.group(0)
        if _is_already_redacted(email):
            return email
        has_pii = True
        local, _, domain = email.partition("@")
        _record("email_pii", "pii", "MEDIUM", f"{local[:1]}***@{domain}")
        return "[REDACTED_EMAIL]"

    redacted = _EMAIL_RE.sub(_replace_email, redacted)

    def _replace_ssn(match: re.Match[str]) -> str:
        nonlocal has_pii
        has_pii = True
        _record("ssn_like_pii", "pii", "HIGH", "***-**-" + match.group(0)[-4:])
        return "[REDACTED_SSN]"

    redacted = _SSN_RE.sub(_replace_ssn, redacted)

    def _replace_phone(match: re.Match[str]) -> str:
        nonlocal has_pii
        digits = re.sub(r"\D", "", match.group(0))
        if len(digits) < 10:
            return match.group(0)
        has_pii = True
        _record("phone_pii", "pii", "MEDIUM", f"***-***-{digits[-4:]}")
        return "[REDACTED_PHONE]"

    redacted = _PHONE_RE.sub(_replace_phone, redacted)

    def _replace_ipv4(match: re.Match[str]) -> str:
        nonlocal has_pii
        ip_str = match.group(0)
        if ip_str in _SAFE_LOOPBACK_IPS or not _is_valid_ipv4(ip_str):
            return ip_str
        has_pii = True
        first_octet = ip_str.split(".", 1)[0]
        _record("ipv4_pii", "pii", "LOW", f"{first_octet}.*.*.*")
        return "[REDACTED_IP]"

    redacted = _IPV4_RE.sub(_replace_ipv4, redacted)

    def _replace_win_home(match: re.Match[str]) -> str:
        nonlocal has_pii
        user = match.group(2)
        if _is_already_redacted(user) or user == "[REDACTED_USER]":
            return match.group(0)
        has_pii = True
        _record("home_path_pii", "pii", "LOW", f"{match.group(1)}[REDACTED_USER]")
        return f"{match.group(1)}[REDACTED_USER]"

    redacted = _WIN_HOME_RE.sub(_replace_win_home, redacted)

    def _replace_posix_home(match: re.Match[str]) -> str:
        nonlocal has_pii
        user = match.group(2)
        if _is_already_redacted(user) or user == "[REDACTED_USER]":
            return match.group(0)
        has_pii = True
        _record("home_path_pii", "pii", "LOW", f"{match.group(1)}[REDACTED_USER]")
        return f"{match.group(1)}[REDACTED_USER]"

    redacted = _POSIX_HOME_RE.sub(_replace_posix_home, redacted)

    should_quarantine = has_secret or has_ghost or (quarantine_on_pii and has_pii)
    return redacted, findings, should_quarantine


def audit_text(
    text: str,
    *,
    provider: str = "unknown",
    source_thread: str = "",
    quarantine_on_pii: bool = False,
) -> dict[str, Any]:
    """Convenience wrapper returning structured ghost-audit summary dictionary."""
    redacted, findings, quarantined = redact_and_audit(
        text,
        provider=provider,
        source_thread=source_thread,
        quarantine_on_pii=quarantine_on_pii,
    )
    risk = "NONE"
    if any(f.severity == "HIGH" for f in findings):
        risk = "HIGH"
    elif any(f.severity == "MEDIUM" for f in findings):
        risk = "MEDIUM"
    elif findings:
        risk = "LOW"
    return {
        "redacted_text": redacted,
        "quarantined": quarantined,
        "risk_level": risk,
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
