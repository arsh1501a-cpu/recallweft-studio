---
description: Compile a compaction-proof RecallWeft handoff capsule preserving constraints and rejected decisions
argument-hint: "[token budget, e.g. 1200]"
---

Compile a compaction-proof handoff capsule from the local RecallWeft SQLite memory graph:

1. Invoke MCP tool `recallweft_compile_handoff` with `event: "PreCompact"` and `token_budget` from `$ARGUMENTS` (default `1200`), or run `recallweft handoff --event PreCompact --budget 1200`.
2. Present `hard_constraints`, `rejected_decisions` (including failure rationales), `accepted_decisions`, `active_commands_and_ports`, `open_loops`, and any `STALE` file anchor warnings cleanly.
3. Report `estimated_tokens` and `truncated_count` so compaction budget trade-offs stay transparent.
