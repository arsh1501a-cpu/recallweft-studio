---
description: Run RecallWeft ghost-memory audit and workspace SHA-256 staleness verification
argument-hint: "[optional text or file path]"
---

Audit AI memories, transcripts, or workspace anchors for leaked credentials, PII, deleted/orphaned ghost artifacts, and stale file references:

1. If `$ARGUMENTS` names a file or raw snippet, invoke MCP tool `recallweft_audit_ghosts` (or run `recallweft audit --json --input "<path>"`).
2. Verify workspace SHA-256 anchors via `recallweft_check_staleness` (or `recallweft staleness --json`).
3. Summarize quarantined secrets/ghost artifacts, PII redactions, and any `STALE` or `MISSING` workspace file anchors. Never echo raw credential values.
