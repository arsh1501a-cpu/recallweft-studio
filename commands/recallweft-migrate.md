---
description: Export a redacted cross-chat memory migration pack for ChatGPT, Claude, Gemini, or Grok
argument-hint: "<chatgpt|claude|gemini|grok|markdown|json> [all|global|project]"
---

Export a secret-free, scope-filtered memory migration packet from RecallWeft:

1. Parse target provider (`chatgpt`, `claude`, `gemini`, `grok`, `markdown`, `json`) and optional scope (`all`, `global`, `project`) from `$ARGUMENTS`.
2. Invoke MCP tool `recallweft_export_migration` (or run `recallweft migrate --target <provider> --scope <scope>`).
3. Verify `skipped_quarantined` and `stale_warning_count`, and present the ready-to-import memory packet without exposing quarantined items or superseded history.
