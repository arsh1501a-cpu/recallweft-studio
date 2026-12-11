# RecallWeft Studio

**Portable AI Memory Graph, Ghost-Memory Auditor & Compaction Handoff Suite**

RecallWeft Studio eliminates AI memory lock-in across **ChatGPT**, **Claude**, **Gemini**, **Grok**, and **Claude Code** while preventing context-compaction amnesia in coding agents. It runs 100% locally on CPU (`<= 512 MB` RAM, SQLite WAL + FTS5, pure Python 3.11 stdlib core + strict TypeScript UI) with optional Google Colab, Kaggle, and Hugging Face ZeroGPU cloud companions.

## Quickstart

### 1. Install & Run CLI Locally (CPU-Only)

```bash
pip install -e .

# Seed a safe pre-redacted demo SQLite memory graph & snapshot JSON
recallweft demo-bundle --db ./recallweft.sqlite --workspace . --out demo_snapshot.json --json

# Ingest an AI export file (ChatGPT/Claude/Gemini/Grok/Claude Code) or inline note
recallweft ingest --provider auto --input ./conversations.json --db ./recallweft.sqlite --workspace . --json

# Audit ghost memories (leaked keys, PII, orphan threads) and check workspace file staleness
recallweft audit --db ./recallweft.sqlite --json
recallweft staleness --db ./recallweft.sqlite --workspace . --json

# Compile a compaction-proof PreCompact handoff capsule under a 1,200-token budget
recallweft handoff --db ./recallweft.sqlite --event PreCompact --budget 1200 --json

# Export a scrubbed migration pack for Claude, Gemini, ChatGPT, or Grok
recallweft migrate --db ./recallweft.sqlite --target claude --scope global --json

# Launch the interactive Stitch workbench UI on 127.0.0.1
recallweft serve-ui --db ./recallweft.sqlite --workspace .
```

### 2. Use as a Claude Code Plugin & MCP Server

```bash
# Test or load directly in Claude Code (non-destructive --plugin-dir)
claude --plugin-dir /path/to/recallweft-studio
```

The repository bundles:
- [Plugin Manifest](.claude-plugin/plugin.json) & cross-OS [MCP Configuration](.mcp.json) (`recallweft_ingest`, `recallweft_audit_ghosts`, `recallweft_search_graph`, `recallweft_check_staleness`, `recallweft_compile_handoff`, `recallweft_export_migration`)
- [PreCompact & SessionStart Hooks](hooks/hooks.json) preserving rejected-approach rationales, hard negative constraints, failing commands/ports, and open loops across compaction
- Slash commands (`/recallweft-audit`, `/recallweft-handoff`, `/recallweft-migrate`)
- Portable [Agent Skill](skills/recallweft-memory/SKILL.md)

### 3. Optional Cloud Companions

- [Colab / Kaggle Batch Runner](cloud/colab_kaggle_runner.ipynb): Batch-distill multi-year exports on free-tier notebook runtimes.
- [ZeroGPU Gradio Companion](cloud/zerogpu_app.py): Optional Hugging Face Spaces ZeroGPU launcher with CPU fallback.

## Compatibility & Features

- **Cross-Provider Ingestion & Migration:** Streaming `JSONDecoder.raw_decode` parsers for ChatGPT `conversations.json` trees, Claude JSON/Markdown exports, Gemini Takeout JSON/zip archives (with zip-slip & byte guards), Grok dumps, and Claude Code `.jsonl` transcripts.
- **Global-vs-Scoped Memory Classifier:** Separates portable global preferences (`scope: "global"`) from repo-bound facts (`scope: "project"`).
- **Ghost-Memory & Secret/PII Quarantine:** Scans for leaked API keys/tokens (regex + Shannon entropy), emails, phone numbers, SSN-like strings, user paths, and orphaned/deleted threads, redacting sensitive segments before any migration packet is compiled.
- **Temporal Contradiction & File-Anchor Graph:** SQLite WAL + FTS5 store tracking `supersedes` and `conflicts_with` edges plus SHA-256 workspace file anchors that mark memories `FRESH`, `STALE`, or `MISSING` when code changes.
- **Compaction-Proof Handoff Compiler:** Priority-ranked `PreCompact` / `SessionStart` synthesis keeping `hard_constraints` and `rejected_decisions` (why dead ends failed) first within strict token budgets.
- **Responsive Browser Workbench:** Offline-first Stitch dark slate workbench UI (`Memory Graph Explorer`, `Ghost-Memory Quarantine`, `PreCompact Handoff Studio`, `Cross-Chat Migration Mapper`) tested at both `1280x800` desktop and `390x844` mobile viewports.

## Architecture

1. **`recallweft/importers.py` & `recallweft/security_audit.py`**: Streaming parsers, zip-safe Takeout reader, Global-vs-Scoped classifier, and Ghost-Memory PII/secret quarantine engine.
2. **`recallweft/memory_graph.py` & `recallweft/models.py`**: SQLite WAL + FTS5 graph (safe token quoting, `wal_checkpoint(TRUNCATE)` teardown), `supersedes`/`conflicts_with` edges, SHA-256 staleness verification, and cross-chat migration exporters.
3. **`recallweft/handoff_compiler.py`**: Token-budgeted `PreCompact` / `SessionStart` capsule compiler.
4. **`recallweft/mcp_server.py`, `recallweft/hook_cli.py`, `recallweft/cli.py`, `scripts/launch_python.mjs`**: Binary-framed stdio MCP server, cross-OS Node->Python launcher, hooks, and JSON CLI.
5. **`recallweft/server.py`, `src_ts/`, `recallweft/web_ui/`, `cloud/`**: Loopback `127.0.0.1` server, strict TypeScript + Stitch workbench UI, and Colab/Kaggle/ZeroGPU companions.

## FAQ

### Does RecallWeft Studio require any cloud API key or GPU to run?
No. All parsing, secret/PII redaction, SQLite FTS5 indexing, file-hash staleness checks, PreCompact handoff synthesis, MCP tools, and the browser workbench run 100% locally on CPU with zero third-party runtime Python dependencies.

### How does it prevent leaked API keys from spreading between AI accounts?
Every ingested node passes through `security_audit.py` before export. Detected tokens, private-key markers, PII, and deleted-thread ghosts are isolated in the `quarantine` table and scrubbed (`[REDACTED:<kind>]`) before any migration pack is generated.

### Does it modify global `~/.claude` settings during testing or plugin loading?
No. Load the plugin selectively with `claude --plugin-dir` or point `--db` to a project-local `.sqlite` file; automated test suites run in isolated temporary directories and shut down local servers cleanly.

## Limitations & No-Warranty Disclaimer

`recallweft-studio` is an engineering and data-management utility and **can make mistakes** (regex/entropy heuristics, scope classification, and automated compaction prioritization may miss edge cases or produce incomplete/inaccurate outputs depending on input formats).

Always inspect quarantined items, migration packets, and handoff capsules before importing them into production workflows or sharing files externally, and back up original exports beforehand.

THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED. See [LICENSE](LICENSE) for full MIT terms.
