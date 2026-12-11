"""Optional Hugging Face Spaces ZeroGPU + Gradio companion UI for RecallWeft Studio."""

from __future__ import annotations

import json
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

from recallweft.handoff_compiler import compile_handoff
from recallweft.memory_graph import MemoryGraph
from recallweft.security_audit import audit_text

try:
    import spaces  # type: ignore[import-untyped]
except ImportError:
    spaces = None

try:
    import gradio as gr  # type: ignore[import-untyped]
except ImportError:
    gr = None

_F = TypeVar("_F", bound=Callable[..., Any])


def _gpu_or_cpu(fn: _F) -> _F:
    """Apply @spaces.GPU when running on Hugging Face Spaces, otherwise run cleanly on CPU."""
    if spaces is not None and hasattr(spaces, "GPU"):
        decorated: _F = spaces.GPU(fn)
        return decorated
    return fn


@_gpu_or_cpu
def analyze_and_compile(
    raw_archive_text: str,
    provider: str = "markdown",
    target_provider: str = "claude",
    token_budget: int = 900,
) -> tuple[str, str, str]:
    """Audit raw archive/memory text, compile a PreCompact handoff, and render a migration pack."""
    if not raw_archive_text.strip():
        return (
            json.dumps({"error": "Provide conversation or memory text to analyze."}, indent=2),
            "",
            "",
        )

    audit_summary = audit_text(raw_archive_text, provider=provider)
    with tempfile.TemporaryDirectory(prefix="recallweft_zg_") as tmp_dir:
        ws = Path(tmp_dir)
        with MemoryGraph(ws / "memory.db") as graph:
            ingest_res = graph.ingest_text(
                raw_archive_text,
                provider=provider,
                workspace_root=ws,
            )
            capsule = compile_handoff(
                graph,
                event="PreCompact",
                token_budget=int(token_budget),
                workspace_root=ws,
            )
            migration = graph.export_migration(target_provider, scope="all")

    audit_report = {
        "ingest": ingest_res.to_dict(),
        "audit_summary": audit_summary,
    }
    return (
        json.dumps(audit_report, indent=2),
        capsule.rendered_markdown,
        migration.payload_text,
    )


def build_demo_blocks() -> Any:
    """Construct the Gradio Blocks UI when gradio is installed, else return None."""
    if gr is None:
        return None

    with gr.Blocks(title="RecallWeft Studio — Cloud Archive Distiller") as demo:
        gr.Markdown(
            "# RecallWeft Studio — Cloud Archive Distiller\n"
            "Audit exports for ghost secrets/PII, compile compaction-proof handoff capsules, "
            "and export portable cross-chat migration packets."
        )
        with gr.Row():
            provider_dd = gr.Dropdown(
                choices=["markdown", "chatgpt", "claude", "gemini", "grok", "json"],
                value="markdown",
                label="Input Format",
            )
            target_dd = gr.Dropdown(
                choices=["claude", "chatgpt", "gemini", "grok", "markdown", "json"],
                value="claude",
                label="Migration Target",
            )
            budget_num = gr.Slider(
                minimum=128,
                maximum=4096,
                step=64,
                value=900,
                label="Token Budget",
            )

        input_box = gr.Textbox(
            lines=8,
            label="Paste Chat Export / Memory Snippet",
            placeholder="Paste exported JSON or Markdown notes here...",
        )
        run_btn = gr.Button("Audit, Compile Handoff & Export Migration", variant="primary")

        with gr.Row():
            audit_out = gr.Code(language="json", label="Ghost-Memory Audit & Ingest Summary")
            handoff_out = gr.Markdown(label="Compiled PreCompact Handoff Capsule")
        migration_out = gr.Textbox(lines=10, label="Redacted Migration Packet")

        run_btn.click(
            fn=analyze_and_compile,
            inputs=[input_box, provider_dd, target_dd, budget_num],
            outputs=[audit_out, handoff_out, migration_out],
        )
    return demo


def main() -> int:
    """Launch Gradio UI if installed."""
    demo = build_demo_blocks()
    if demo is None:
        raise RuntimeError(
            "Optional dependency 'gradio' is not installed. Install with `pip install .[cloud]`."
        )
    demo.launch(server_name="127.0.0.1")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
