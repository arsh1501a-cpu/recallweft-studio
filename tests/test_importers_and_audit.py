"""Tests for streaming/chunked importers, zip-slip bounds, scope classifier, and ghost auditor."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from recallweft.importers import (
    ImportParseError,
    classify_scope_and_category,
    iter_json_array_items,
    parse_import_file,
    parse_raw_text,
)
from recallweft.security_audit import audit_text, redact_and_audit


def _build_synthetic_secrets() -> dict[str, str]:
    """Assemble low-entropy synthetic secret fixtures at runtime without literal tokens."""
    dash5 = "-" * 5
    return {
        "github": "".join(["gh", "p_", "a" * 24]),
        "aws": "".join(["AK", "IA", "0" * 16]),
        "llm": "".join(["sk-", "proj-", "x" * 20]),
        "google": "".join(["AI", "za", "0" * 35]),
        "slack": "".join(["xox", "b-", "111111-", "abcdef0123"]),
        "pem": f"{dash5}BEGIN RSA PRIVATE KEY{dash5}\nabc123\n{dash5}END RSA PRIVATE KEY{dash5}",
        "generic": "api_key=" + ("Ab12Cd34Ef56" * 2),
    }


def test_secret_and_pii_detection_redacts_and_quarantines() -> None:
    secrets = _build_synthetic_secrets()
    for name, secret_val in secrets.items():
        redacted, findings, should_quarantine = redact_and_audit(
            f"Debug note containing {secret_val} in chat history.",
            provider="chatgpt",
            source_thread=f"t_{name}",
        )
        assert should_quarantine is True, f"Expected quarantine for {name}"
        assert secret_val not in redacted
        assert any(f.category == "secret" and f.severity == "HIGH" for f in findings)
        for f in findings:
            assert secret_val not in f.redacted_excerpt

    pii_text = (
        "Contact alice@example.com or 415-555-0199; SSN 123-45-6789; "
        "host 203.0.113.42; loopback 127.0.0.1; path C:\\Users\\jdoe\\notes.txt"
    )
    redacted_pii, pii_findings, q_flag = redact_and_audit(pii_text, provider="claude")
    assert q_flag is False  # PII alone redacts without blocking safe memory unless requested
    assert "alice@example.com" not in redacted_pii
    assert "415-555-0199" not in redacted_pii
    assert "123-45-6789" not in redacted_pii
    assert "203.0.113.42" not in redacted_pii
    assert "127.0.0.1" in redacted_pii  # local loopback stays intact
    assert "jdoe" not in redacted_pii
    rules = {f.rule for f in pii_findings}
    assert {"email_pii", "phone_pii", "ssn_like_pii", "ipv4_pii", "home_path_pii"} <= rules


def test_preredacted_placeholders_and_ghost_flags() -> None:
    safe_res = audit_text("Example masked tokens: ghp_***redacted*** and AKIA***redacted***")
    assert safe_res["quarantined"] is False
    assert safe_res["finding_count"] == 0

    _, ghost_findings, ghost_q = redact_and_audit(
        "Preference from removed thread.",
        metadata={"is_deleted": True},
        source_thread="deleted_conv_1",
    )
    assert ghost_q is True
    assert any(f.category == "ghost_thread" for f in ghost_findings)


def test_chunked_json_streaming_and_chatgpt_orphan_detection(tmp_path: Path) -> None:
    chatgpt_export = [
        {
            "id": "conv_1",
            "title": "Project Architecture",
            "create_time": 1767225600,
            "mapping": {
                "root": {
                    "id": "root",
                    "parent": None,
                    "children": ["n1"],
                    "message": {
                        "content": {
                            "parts": [
                                "Always prefer concise technical responses without filler."
                            ]
                        },
                        "create_time": 1767225605,
                    },
                },
                "n1": {
                    "id": "n1",
                    "parent": "root",
                    "children": [],
                    "message": {
                        "content": {
                            "parts": [
                                "Chose SQLite WAL for recallweft/memory_graph.py because no daemon."
                            ]
                        },
                        "create_time": 1767225615,
                    },
                },
                "orphan_1": {
                    "id": "orphan_1",
                    "parent": "missing_parent_node",
                    "children": [],
                    "message": {
                        "content": {"parts": ["Orphaned branch fact that should be quarantined."]},
                        "create_time": 1767225625,
                    },
                },
            },
        }
    ]
    json_path = tmp_path / "conversations.json"
    json_path.write_text(json.dumps(chatgpt_export), encoding="utf-8")

    # Force tiny chunk boundaries across raw_decode
    streamed = list(iter_json_array_items(json_path, chunk_size=19))
    assert len(streamed) == 1

    provider, nodes, findings, errors = parse_import_file(json_path, provider="auto")
    assert provider == "chatgpt"
    assert errors == []
    assert len(nodes) == 2
    assert any(n.scope == "global" and n.category == "preference" for n in nodes)
    assert any(n.scope == "project" and "recallweft/memory_graph.py" in n.file_refs for n in nodes)
    assert any(f.category == "ghost_thread" for f in findings)


def test_claude_grok_gemini_zip_and_claude_code_importers(tmp_path: Path) -> None:
    # Claude conversations.json
    claude_file = tmp_path / "claude_conversations.json"
    claude_file.write_text(
        json.dumps(
            [
                {
                    "uuid": "c1",
                    "name": "API Hardening",
                    "created_at": "2026-02-01T10:00:00Z",
                    "chat_messages": [
                        {
                            "uuid": "m1",
                            "sender": "human",
                            "text": "Must never expose server outside 127.0.0.1:8765.",
                        }
                    ],
                }
            ]
        ),
        encoding="utf-8",
    )
    prov, c_nodes, _, c_errs = parse_import_file(claude_file, provider="auto")
    assert prov == "claude"
    assert c_errs == []
    assert any(n.category == "hard_constraint" for n in c_nodes)

    # Grok JSON
    grok_file = tmp_path / "grok_export.json"
    grok_file.write_text(
        json.dumps(
            {
                "conversations": [
                    {
                        "conversation": {
                            "id": "g1",
                            "title": "Cache Eval",
                            "create_time": "2026-02-02T12:00:00Z",
                        },
                        "responses": [
                            {
                                "response": {
                                    "message": "Rejected Redis because host RAM budget is 512 MB."
                                }
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    prov_g, g_nodes, _, g_errs = parse_import_file(grok_file, provider="auto")
    assert prov_g == "grok"
    assert g_errs == []
    assert any(n.category == "decision_rejected" and "512 MB" in n.rationale for n in g_nodes)

    # Gemini Takeout .zip
    takeout_zip = tmp_path / "gemini_takeout.zip"
    with zipfile.ZipFile(takeout_zip, "w") as zf:
        zf.writestr(
            "Takeout/Gemini/MyActivity.json",
            json.dumps(
                [
                    {
                        "title": "Prompted Gemini",
                        "time": "2026-02-03T08:00:00Z",
                        "safeHtmlItem": [
                            {"html": "<p>TODO: Add benchmark checks in tests/test_bench.py.</p>"}
                        ],
                    }
                ]
            ),
        )
    prov_gem, gem_nodes, _, gem_errs = parse_import_file(takeout_zip, provider="gemini")
    assert prov_gem == "gemini"
    assert gem_errs == []
    assert any(
        n.category == "open_loop" and "tests/test_bench.py" in n.file_refs
        for n in gem_nodes
    )

    # Claude Code JSONL with one corrupt middle line
    jsonl_file = tmp_path / "session.jsonl"
    jsonl_lines = [
        json.dumps(
            {
                "sessionId": "sess_9",
                "timestamp": "2026-02-04T09:00:00Z",
                "message": {
                    "role": "assistant",
                    "content": [
                        {"type": "tool_use", "name": "Bash", "input": {"command": "pytest -q"}},
                    ],
                },
            }
        ),
        "{corrupt jsonl line",
        json.dumps(
            {
                "sessionId": "sess_9",
                "timestamp": "2026-02-04T09:05:00Z",
                "summary": "Switched to Python stdlib HTTP server for recallweft/server.py.",
            }
        ),
    ]
    jsonl_file.write_text("\n".join(jsonl_lines), encoding="utf-8")
    prov_cc, cc_nodes, _, cc_errs = parse_import_file(jsonl_file, provider="auto")
    assert prov_cc == "claude_code"
    assert len(cc_errs) == 1
    assert len(cc_nodes) >= 2


def test_zip_slip_corrupt_missing_and_oversized_inputs(tmp_path: Path) -> None:
    evil_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../escape.json", json.dumps([{"text": "escape attempt"}]))
    _, nodes, _, errs = parse_import_file(evil_zip, provider="gemini")
    assert nodes == []
    assert errs and "traversal" in errs[0].lower()

    corrupt_json = tmp_path / "broken.json"
    corrupt_json.write_text("[{broken", encoding="utf-8")
    _, bad_nodes, _, bad_errs = parse_import_file(corrupt_json, provider="chatgpt")
    assert bad_nodes == []
    assert bad_errs

    _, missing_nodes, _, missing_errs = parse_import_file(tmp_path / "does_not_exist.json")
    assert missing_nodes == []
    assert missing_errs

    oversized_json = tmp_path / "big.json"
    oversized_json.write_text('[{"text": "hello world memory item"}]', encoding="utf-8")
    _, ov_nodes, _, ov_errs = parse_import_file(oversized_json, max_file_bytes=5)
    assert ov_nodes == []
    assert ov_errs and "size limit" in ov_errs[0].lower()

    with pytest.raises(ImportParseError):
        list(iter_json_array_items(tmp_path / "nope.json"))


def test_scope_classifier_and_raw_text_parsing() -> None:
    scope_g, cat_g = classify_scope_and_category("I always prefer dark mode and concise answers.")
    assert scope_g == "global"
    assert cat_g == "preference"

    scope_p, cat_p = classify_scope_and_category(
        "Run pytest -q before modifying recallweft/cli.py."
    )
    assert scope_p == "project"
    assert cat_p == "command_port"

    nodes, _, errs = parse_raw_text(
        "- Always prefer clean typed Python.\n- Rejected XML config because verbose."
    )
    assert errs == []
    assert len(nodes) == 2
