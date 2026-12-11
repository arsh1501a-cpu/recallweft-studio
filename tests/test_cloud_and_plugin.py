"""Tests for Claude Code plugin manifests, Node Python launcher, skill, and cloud companions."""

from __future__ import annotations

import ast
import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_plugin_manifests_hooks_commands_and_skill() -> None:
    plugin_raw = (REPO_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8")
    plugin_json = json.loads(plugin_raw)
    assert plugin_json["name"] == "recallweft-studio"
    assert plugin_json["license"] == "MIT"

    mcp_json = json.loads((REPO_ROOT / ".mcp.json").read_text(encoding="utf-8"))
    server_cfg = mcp_json["mcpServers"]["recallweft"]
    assert server_cfg["command"] == "node"
    assert "${CLAUDE_PLUGIN_ROOT}/scripts/launch_python.mjs" in server_cfg["args"]

    hooks_json = json.loads((REPO_ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))
    assert "PreCompact" in hooks_json["hooks"]
    assert "SessionStart" in hooks_json["hooks"]

    for cmd_name in ("recallweft-audit.md", "recallweft-handoff.md", "recallweft-migrate.md"):
        cmd_file = REPO_ROOT / "commands" / cmd_name
        assert cmd_file.is_file()
        assert "description:" in cmd_file.read_text(encoding="utf-8")

    skill_path = REPO_ROOT / "skills" / "recallweft-memory" / "SKILL.md"
    skill_text = skill_path.read_text(encoding="utf-8")
    assert "name: recallweft-memory" in skill_text
    assert "description:" in skill_text


def test_node_launch_python_works_from_unrelated_cwd(tmp_path: Path) -> None:
    node_exe = shutil.which("node")
    if not node_exe:
        pytest.skip("Node.js not installed on PATH")

    launcher = REPO_ROOT / "scripts" / "launch_python.mjs"
    proc = subprocess.run(
        [node_exe, str(launcher), "-c", "import recallweft; print(recallweft.__version__)"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert "0.1.0" in proc.stdout

    hook_proc = subprocess.run(
        [node_exe, str(launcher), "-m", "recallweft.hook_cli", "--event", "SessionStart"],
        cwd=tmp_path,
        input="",
        capture_output=True,
        text=True,
        check=False,
    )
    assert hook_proc.returncode == 0
    hook_out = json.loads(hook_proc.stdout)
    assert hook_out["hookSpecificOutput"]["hookEventName"] == "SessionStart"


def test_colab_notebook_and_zerogpu_companion() -> None:
    nb_path = REPO_ROOT / "cloud" / "colab_kaggle_runner.ipynb"
    nb_data = json.loads(nb_path.read_text(encoding="utf-8"))
    assert nb_data["nbformat"] == 4
    cells = nb_data["cells"]
    assert len(cells) >= 3
    for idx, cell in enumerate(cells):
        src = "".join(cell["source"])
        assert src.strip(), f"Empty cell {idx}"
        lowered = src.lower()
        for banned in ("ngrok", "cloudflared", "localtunnel"):
            assert banned not in lowered
        if cell["cell_type"] == "code":
            py_lines = [ln for ln in src.splitlines() if not ln.lstrip().startswith(("!", "%"))]
            ast.parse("\n".join(py_lines), filename=f"cell_{idx}")

    # Load cloud/zerogpu_app.py cleanly on CPU without requiring gradio/spaces
    zg_path = REPO_ROOT / "cloud" / "zerogpu_app.py"
    spec = importlib.util.spec_from_file_location("recallweft_zerogpu_app", zg_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    audit_json, handoff_md, migration_txt = mod.analyze_and_compile(
        "- Always prefer concise typed Python.\n- Rejected Redis because 512 MB cap.",
        provider="markdown",
        target_provider="claude",
        token_budget=600,
    )
    assert json.loads(audit_json)["ingest"]["nodes_added"] == 2
    assert "RecallWeft PreCompact Handoff Capsule" in handoff_md
    assert "<recallweft_memory_transfer>" in migration_txt
