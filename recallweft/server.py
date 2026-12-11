"""Local 127.0.0.1 HTTP server serving packaged web_ui/ and RecallWeft JSON APIs."""

from __future__ import annotations

import contextlib
import importlib.resources
import json
import mimetypes
import re
import threading
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from recallweft.handoff_compiler import compile_handoff
from recallweft.memory_graph import MemoryGraph
from recallweft.models import PathSecurityError, __version__, resolve_safe_path
from recallweft.security_audit import audit_text

MAX_HTTP_BODY_BYTES = 2 * 1024 * 1024
_ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_LIVE_META_TAG = '<meta name="recallweft-live" content="1">'
_HEAD_CLOSE_RE = re.compile(r"</head>", re.IGNORECASE)

_CONTENT_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
}


def resolve_web_ui_dir(ui_dir: Path | str | None = None) -> Path | None:
    """Locate packaged web_ui directory via importlib.resources with Path fallback."""
    if ui_dir is not None:
        cand = Path(ui_dir).resolve()
        return cand if cand.is_dir() else None

    try:
        res = importlib.resources.files("recallweft").joinpath("web_ui")
        res_path = Path(str(res))
        if res_path.is_dir():
            return res_path.resolve()
    except (ModuleNotFoundError, OSError, TypeError, ValueError):
        pass

    fallback = (Path(__file__).resolve().parent / "web_ui").resolve()
    return fallback if fallback.is_dir() else None


def inject_live_meta(html_text: str) -> str:
    """Inject `<meta name=\"recallweft-live\" content=\"1\">` into HTML once."""
    if 'name="recallweft-live"' in html_text or "name='recallweft-live'" in html_text:
        return html_text
    if _HEAD_CLOSE_RE.search(html_text):
        return _HEAD_CLOSE_RE.sub(f"  {_LIVE_META_TAG}\n</head>", html_text, count=1)
    return f"{_LIVE_META_TAG}\n{html_text}"


class _RecallWeftThreadingServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        graph: MemoryGraph,
        workspace_root: Path,
        ui_dir: Path | None,
    ) -> None:
        self.graph = graph
        self.workspace_root = workspace_root
        self.ui_dir = ui_dir
        self.lock = threading.Lock()
        super().__init__(server_address, _RecallWeftHandler)


class _RecallWeftHandler(BaseHTTPRequestHandler):
    server: _RecallWeftThreadingServer

    def log_message(self, format: str, *args: object) -> None:
        return None

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        data: bytes,
        *,
        no_store: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if no_store:
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", raw, no_store=True)

    def _read_json_body(self) -> tuple[dict[str, Any] | None, tuple[int, str] | None]:
        raw_len = self.headers.get("Content-Length", "0").strip()
        try:
            length = int(raw_len or "0")
        except ValueError:
            return None, (HTTPStatus.BAD_REQUEST, "Invalid Content-Length header.")
        if length < 0:
            return None, (HTTPStatus.BAD_REQUEST, "Negative Content-Length header.")
        if length > MAX_HTTP_BODY_BYTES:
            return None, (HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Request body exceeds 2 MB limit.")
        if length == 0:
            return {}, None
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, (HTTPStatus.BAD_REQUEST, f"Invalid JSON body: {exc}")
        if not isinstance(parsed, dict):
            return None, (HTTPStatus.BAD_REQUEST, "JSON request body must be an object.")
        return parsed, None

    def _serve_static(self, raw_path: str) -> None:
        ui_dir = self.server.ui_dir
        if ui_dir is None or not ui_dir.is_dir():
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": "Web UI static assets directory not found."},
            )
            return

        unquoted = urllib.parse.unquote(raw_path)
        if "\x00" in unquoted or "\\" in unquoted:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid path rejected."})
            return

        rel = unquoted.lstrip("/")
        if rel == "":
            rel = "index.html"

        if rel == "favicon.ico" and not (ui_dir / "favicon.ico").is_file():
            self.send_response(HTTPStatus.NO_CONTENT)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        try:
            target = resolve_safe_path(ui_dir, rel, must_exist=True)
        except PathSecurityError:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Path traversal rejected."})
            return
        except FileNotFoundError:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Static asset not found: {rel}"})
            return

        if not target.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Asset is not a regular file."})
            return

        suffix = target.suffix.lower()
        ctype = (
            _CONTENT_TYPES.get(suffix)
            or mimetypes.guess_type(target.name)[0]
            or "application/octet-stream"
        )
        if suffix == ".html":
            text = target.read_text(encoding="utf-8", errors="replace")
            if rel == "index.html":
                text = inject_live_meta(text)
            self._send_bytes(HTTPStatus.OK, ctype, text.encode("utf-8"))
            return

        self._send_bytes(HTTPStatus.OK, ctype, target.read_bytes())

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if not path.startswith("/api/"):
            self._serve_static(path)
            return

        if path == "/api/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "version": __version__,
                    "db_path": self.server.graph.db_path,
                    "workspace_root": str(self.server.workspace_root),
                },
            )
            return

        if path == "/api/snapshot":
            q = (qs.get("q") or [""])[0]
            scope = (qs.get("scope") or ["all"])[0]
            category = (qs.get("category") or ["all"])[0]
            with self.server.lock:
                snap = self.server.graph.get_snapshot(query=q, scope=scope, category=category)
            self._send_json(HTTPStatus.OK, snap)
            return

        if path == "/api/audit":
            with self.server.lock:
                findings = self.server.graph.list_quarantine()
            self._send_json(
                HTTPStatus.OK,
                {
                    "quarantined_count": sum(1 for f in findings if f.quarantined),
                    "total_findings": len(findings),
                    "findings": [f.to_dict() for f in findings],
                },
            )
            return

        if path == "/api/staleness":
            with self.server.lock:
                res = self.server.graph.check_staleness(self.server.workspace_root)
            self._send_json(HTTPStatus.OK, res)
            return

        if path == "/api/handoff":
            event = (qs.get("event") or ["PreCompact"])[0]
            scope = (qs.get("scope") or ["all"])[0]
            try:
                budget = int((qs.get("budget") or ["1200"])[0])
            except ValueError:
                budget = 1200
            with self.server.lock:
                capsule = compile_handoff(
                    self.server.graph,
                    event=event,
                    token_budget=budget,
                    workspace_root=self.server.workspace_root,
                    scope_filter=scope,
                    persist=False,
                )
            self._send_json(HTTPStatus.OK, capsule.to_dict())
            return

        if path == "/api/migrate":
            target = (qs.get("target") or ["claude"])[0]
            scope = (qs.get("scope") or ["all"])[0]
            include_stale = (qs.get("include_stale") or ["false"])[0].lower() in (
                "1",
                "true",
                "yes",
            )
            try:
                with self.server.lock:
                    pack = self.server.graph.export_migration(
                        target,
                        scope=scope,
                        include_stale=include_stale,
                    )
                self._send_json(HTTPStatus.OK, pack.to_dict())
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown API endpoint: {path}"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        body, err = self._read_json_body()
        if err is not None:
            self._send_json(err[0], {"error": err[1]})
            return
        if body is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Empty request body."})
            return

        if path == "/api/audit":
            text = str(body.get("text") or "")
            provider = str(body.get("provider") or "manual")
            source_thread = str(body.get("source_thread") or "ui_audit")
            quarantine_on_pii = bool(body.get("quarantine_on_pii", False))
            res = audit_text(
                text,
                provider=provider,
                source_thread=source_thread,
                quarantine_on_pii=quarantine_on_pii,
            )
            self._send_json(HTTPStatus.OK, res)
            return

        if path == "/api/ingest":
            provider = str(body.get("provider") or "auto")
            raw_path = body.get("path")
            raw_content = body.get("content")
            if not raw_path and not raw_content:
                self._send_json(
                    HTTPStatus.BAD_REQUEST,
                    {"error": "Provide 'content' or 'path' in POST /api/ingest body."},
                )
                return
            try:
                with self.server.lock:
                    if raw_path:
                        safe_file = resolve_safe_path(
                            self.server.workspace_root,
                            str(raw_path),
                            must_exist=True,
                        )
                        ingest_res = self.server.graph.ingest_file(
                            safe_file,
                            provider=provider,
                            workspace_root=self.server.workspace_root,
                        )
                    else:
                        ingest_res = self.server.graph.ingest_text(
                            str(raw_content),
                            provider="markdown" if provider == "auto" else provider,
                            source_thread=str(body.get("source_thread") or "ui_ingest"),
                            title=str(body.get("title") or "UI Imported Memory"),
                            workspace_root=self.server.workspace_root,
                        )
                    snap = self.server.graph.get_snapshot()
                payload = ingest_res.to_dict()
                payload["stats"] = snap["stats"]
                self._send_json(HTTPStatus.OK, payload)
            except (PathSecurityError, FileNotFoundError) as exc:
                status = (
                    HTTPStatus.FORBIDDEN
                    if isinstance(exc, PathSecurityError)
                    else HTTPStatus.NOT_FOUND
                )
                self._send_json(status, {"error": str(exc)})
            return

        if path == "/api/handoff":
            event = str(body.get("event") or "PreCompact")
            scope = str(body.get("scope") or "all")
            try:
                budget = int(body.get("token_budget") or 1200)
            except (TypeError, ValueError):
                budget = 1200
            with self.server.lock:
                capsule = compile_handoff(
                    self.server.graph,
                    event=event,
                    token_budget=budget,
                    workspace_root=self.server.workspace_root,
                    scope_filter=scope,
                    persist=True,
                )
            self._send_json(HTTPStatus.OK, capsule.to_dict())
            return

        if path == "/api/migrate":
            target = str(body.get("target_provider") or body.get("target") or "claude")
            scope = str(body.get("scope") or "all")
            include_stale = bool(body.get("include_stale", False))
            try:
                with self.server.lock:
                    pack = self.server.graph.export_migration(
                        target,
                        scope=scope,
                        include_stale=include_stale,
                    )
                self._send_json(HTTPStatus.OK, pack.to_dict())
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path == "/api/staleness":
            with self.server.lock:
                res = self.server.graph.check_staleness(self.server.workspace_root)
            self._send_json(HTTPStatus.OK, res)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown API endpoint: {path}"})


class RecallWeftHTTPServer:
    """Managed local 127.0.0.1 HTTP server with deterministic teardown."""

    def __init__(
        self,
        *,
        db_path: Path | str,
        workspace_root: Path | str,
        host: str = "127.0.0.1",
        port: int = 0,
        ui_dir: Path | str | None = None,
    ) -> None:
        if host not in _ALLOWED_LOOPBACK_HOSTS:
            raise ValueError(f"Refusing to bind non-loopback host '{host}'; use 127.0.0.1.")
        self.host = host
        self.workspace_root = Path(workspace_root).resolve()
        self.graph = MemoryGraph(db_path)
        self.ui_dir = resolve_web_ui_dir(ui_dir)
        self._httpd = _RecallWeftThreadingServer(
            (host, int(port)),
            graph=self.graph,
            workspace_root=self.workspace_root,
            ui_dir=self.ui_dir,
        )
        self._thread: threading.Thread | None = None
        self.port = int(self._httpd.server_address[1])
        self.base_url = f"http://{self.host}:{self.port}"

    def start(self) -> RecallWeftHTTPServer:
        """Start serving requests in a background daemon thread."""
        if self._thread is None:
            self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
            self._thread.start()
        return self

    def serve_forever(self) -> None:
        """Run server synchronously on the current thread until shutdown."""
        self._httpd.serve_forever()

    def stop(self) -> None:
        """Shut down HTTP server, join background thread, and checkpoint/close SQLite."""
        with contextlib.suppress(OSError):
            self._httpd.shutdown()
            self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None
        self.graph.close()

    def __enter__(self) -> RecallWeftHTTPServer:
        return self.start()

    def __exit__(self, *args: object) -> None:
        self.stop()
