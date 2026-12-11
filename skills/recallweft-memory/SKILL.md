---
name: recallweft-memory
description: Portable AI memory graph, ghost-memory secret/PII auditor, SHA-256 staleness verification, cross-chat migration compiler, and compaction-proof PreCompact/SessionStart handoff workflow.
---

# RecallWeft Memory Workflow

Use RecallWeft whenever working across multiple AI assistants (ChatGPT, Claude, Gemini, Grok, Claude Code) or before/after context compaction.

## Capabilities & Interfaces

- **MCP Tools** (`.mcp.json` via `recallweft.mcp_server`):
  - `recallweft_ingest`: Stream and audit ChatGPT/Claude/Gemini/Grok archives or Claude Code `.jsonl` transcripts into SQLite WAL + FTS5.
  - `recallweft_audit_ghosts`: Scan text or inspect quarantined secrets, PII, and deleted/orphaned ghost threads.
  - `recallweft_search_graph`: Punctuation-safe FTS5 search across `global` and `project` memories.
  - `recallweft_check_staleness`: Verify SHA-256 workspace file anchors (`FRESH`, `STALE`, `MISSING`).
  - `recallweft_compile_handoff`: Compile token-budgeted `PreCompact` / `SessionStart` capsules preserving hard constraints, rejected rationales, accepted decisions, commands/ports, and open loops.
  - `recallweft_export_migration`: Export redacted cross-chat packs (`chatgpt`, `claude`, `gemini`, `grok`, `markdown`, `json`).
- **CLI** (`recallweft <command> --json`): `ingest`, `audit`, `graph`, `staleness`, `handoff`, `migrate`, `serve-ui`, `mcp`, `demo-bundle`.
- **Lifecycle Hooks** (`hooks/hooks.json`): `PreCompact` and `SessionStart` hooks via `recallweft.hook_cli`.

## Safety & Hygiene Rules

1. Never store or export unredacted secrets (`quarantine` strips raw credentials and blocks export).
2. Always re-check `recallweft_check_staleness` before trusting older code-anchored memories.
3. Review `rejected_decisions` and `hard_constraints` first after compaction to avoid repeating failed approaches.
