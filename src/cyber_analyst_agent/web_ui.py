"""Zero-Dependency Loopback Local SOC Triage Console (127.0.0.1:8080).

Security & Compliance Controls Enforced:
- NIST SP 800-53 SC-7 / OWASP LLM03 (REQ-11): Enforces strict loopback socket binding
  (127.0.0.1, localhost, ::1) so the SOC console is never reachable over LAN/WAN.
- OWASP CWE-352 (REQ-12): Per-session cryptographic CSRF token (secrets.token_hex)
  validated via constant-time hmac.compare_digest() on every POST /analyze request.
- OWASP LLM05 / CWE-79 (REQ-13): Strict html.escape(..., quote=True) on all rendered
  telemetry, summaries, and SHA-256 digests paired with a zero-script Content-Security-Policy
  (`default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'`).
- OWASP CWE-113 (HTTP Header Injection Defense): Restricts Content-Disposition filenames
  to strict `[A-Za-z0-9._-]` characters so hostnames cannot inject header attributes.
- OWASP LLM10 / CWE-400 (REQ-14): Rejects unsupported Content-Types (HTTP 415), rejects
  POST bodies > 1 MiB (HTTP 413) before reading, handles Slowloris timeouts (HTTP 408),
  and bounds listen backlog (`request_queue_size = 16`).
- OWASP LLM06 (REQ-08): Strictly read-only advisory UI with human-approval checkboxes
  and JSON/CSV/Markdown report downloads; zero OS shell execution.
"""

from __future__ import annotations

import html
import hmac
import re
import secrets
import threading
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from cyber_analyst_agent import __version__
from cyber_analyst_agent.ai_guardrails import DEFAULT_OLLAMA_URL, GuardrailViolationError
from cyber_analyst_agent.cli import ALLOWED_BIND_HOSTS, DEFAULT_MODEL_NAME, run_triage_pipeline
from cyber_analyst_agent.response_engine import (
    IncidentReport,
    render_report_csv,
    render_report_json,
    render_report_markdown,
)
from cyber_analyst_agent.telemetry_fusion import TelemetrySecurityError, sanitize_untrusted_text

MAX_POST_BYTES = 1_048_576  # 1 MiB POST body ceiling (CWE-400 / OWASP LLM10)
SOCKET_TIMEOUT_SEC = 180.0
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")

def _esc(value: Any) -> str:
    """Escape HTML special characters and quotes for strict XSS defense (CWE-79)."""
    return html.escape(str(value if value is not None else ""), quote=True)

def _safe_download_stem(host: str) -> str:
    """Restrict download filename prefix to alphanumeric/dot/underscore/dash (CWE-113)."""
    cleaned = _SAFE_FILENAME_RE.sub("_", host.strip())[:48]
    return cleaned or "host"

def _severity_badge_class(severity: str) -> str:
    """Map normalized severity string to CSS badge class."""
    upper = severity.upper().strip()
    if upper in {"CRITICAL", "HIGH"}:
        return "sev-crit"
    if upper in {"MEDIUM", "LOW"}:
        return "sev-warn"
    return "sev-info"

def render_dashboard_html(
    csrf_token: str,
    model_name: str,
    endpoint_url: str,
    report: IncidentReport | None = None,
    error_message: str | None = None,
    form_values: dict[str, str] | None = None,
) -> str:
    """Render the self-contained, zero-script dark-slate SOC Triage Console HTML."""
    vals = form_values or {}
    audit_val = _esc(vals.get("audit_path", ""))
    net_val = _esc(vals.get("net_path", ""))
    rt_val = _esc(vals.get("runtime_path", ""))
    sha_val = _esc(vals.get("sha256_path", ""))

    error_banner = ""
    if error_message:
        error_banner = f'<div class="alert-err"><strong>Security / Input Guardrail Blocked:</strong> {_esc(error_message)}</div>'

    verdict_section = ""
    if report is not None:
        badge_cls = _severity_badge_class(report.final_severity)
        mitre_tags = " ".join(f'<span class="tag">{_esc(m)}</span>' for m in report.mitre_techniques) or '<span class="muted">None mapped</span>'
        ev_tags = " ".join(f'<span class="tag tag-ev">{_esc(e)}</span>' for e in report.verified_evidence_ids) or '<span class="muted">None</span>'

        playbook_rows = []
        for idx, step in enumerate(report.playbook_steps, start=1):
            playbook_rows.append(
                "<tr>"
                f"<td><code>{_esc(step.evidence_id)}</code></td>"
                f"<td>{_esc(step.nist_phase)}</td>"
                f"<td><code>{_esc(step.control_ref)}</code></td>"
                f"<td>{_esc(step.recommended_command_or_step)}</td>"
                f'<td><label class="chk"><input type="checkbox" name="approve_{idx}"> Analyst Sign-Off Required</label></td>'
                "</tr>"
            )
        rows_html = "\n".join(playbook_rows)

        prov_items = "".join(
            f"<li><code>{_esc(k)}</code>: <code>{_esc(v)}</code></li>"
            for k, v in report.provenance_sha256.items()
        )
        notes_html = ""
        if report.guardrail_notes:
            notes_list = "".join(f"<li>{_esc(n)}</li>" for n in report.guardrail_notes)
            notes_html = f'<div class="gov-note"><strong>Guardrail &amp; Grounding Notes:</strong><ul>{notes_list}</ul></div>'

        verdict_section = f"""
        <section class="card">
          <div class="verdict-top">
            <span class="badge {badge_cls}">{_esc(report.final_severity)} (Exit {_esc(report.exit_code)})</span>
            <div><strong>Host:</strong> <code>{_esc(report.host)}</code> &nbsp;|&nbsp; <strong>Stage:</strong> {_esc(report.kill_chain_stage)}</div>
            <div class="muted">UTC: <code>{_esc(report.timestamp_utc)}</code></div>
          </div>
          <p class="summary">{_esc(report.correlated_summary)}</p>
          <div class="meta-grid">
            <div><strong>MITRE ATT&amp;CK:</strong> {mitre_tags}</div>
            <div><strong>Verified Evidence:</strong> {ev_tags}</div>
          </div>
          <div class="gov-note"><strong>Perimeter Governance:</strong> {_esc(report.perimeter_shield_note)}</div>
          {notes_html}
          <div class="dl-bar">
            <a class="btn-sec" href="/download?fmt=json">Download JSON Report</a>
            <a class="btn-sec" href="/download?fmt=csv">Download CSV (CWE-117 Safe)</a>
            <a class="btn-sec" href="/download?fmt=md">Download NIST 800-61 Markdown</a>
          </div>
        </section>

        <section class="card">
          <h2>NIST SP 800-61 Incident Response Playbook (OWASP LLM06 Human-Gated)</h2>
          <table>
            <thead>
              <tr><th>Evidence ID</th><th>NIST IR Phase</th><th>Control Ref</th><th>Recommended Action</th><th>Governance Gate</th></tr>
            </thead>
            <tbody>{rows_html}</tbody>
          </table>
          <details class="prov-box">
            <summary>Cryptographic Telemetry Provenance (SHA-256 Digests)</summary>
            <ul>{prov_items}</ul>
          </details>
        </section>
        """

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>cyber-analyst-agent v{_esc(__version__)} — Local SOC Triage Console</title>
  <style>
    :root {{ --bg:#0b1120; --card:#111827; --border:#1f2937; --text:#e5e7eb; --muted:#9ca3af; --accent:#38bdf8; }}
    * {{ box-sizing: border-box; }}
    body {{ margin:0; font-family: system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
    header {{ background:#0f172a; border-bottom:1px solid var(--border); padding:14px 24px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; }}
    .brand {{ font-weight:700; font-size:1.1rem; color:#f8fafc; }}
    .pills {{ display:flex; gap:8px; flex-wrap:wrap; font-size:0.8rem; }}
    .pill {{ background:#1e293b; border:1px solid #334155; padding:3px 10px; border-radius:999px; color:#cbd5e1; }}
    main {{ max-width:1100px; margin:24px auto; padding:0 16px; display:grid; gap:20px; }}
    .card {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:20px; }}
    h2 {{ margin:0 0 14px; font-size:1.05rem; color:#f1f5f9; }}
    .grid-2 {{ display:grid; grid-template-columns:repeat(auto-fit, minmax(260px, 1fr)); gap:14px; }}
    label {{ display:block; font-size:0.85rem; color:#cbd5e1; margin-bottom:4px; font-weight:600; }}
    input[type="text"] {{ width:100%; padding:9px 11px; border-radius:6px; border:1px solid #374151; background:#0f172a; color:#f8fafc; font-family:ui-monospace, monospace; font-size:0.88rem; }}
    .btn-primary {{ margin-top:14px; background:#0284c7; color:#fff; border:none; padding:10px 18px; border-radius:6px; font-weight:600; cursor:pointer; }}
    .btn-primary:hover {{ background:#0369a1; }}
    .btn-sec {{ display:inline-block; background:#1e293b; color:#e2e8f0; border:1px solid #334155; padding:7px 12px; border-radius:6px; text-decoration:none; font-size:0.84rem; font-weight:600; }}
    .btn-sec:hover {{ background:#334155; }}
    .alert-err {{ background:#450a0a; border:1px solid #dc2626; color:#fecaca; padding:12px 16px; border-radius:8px; }}
    .verdict-top {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:12px; }}
    .badge {{ padding:5px 12px; border-radius:6px; font-weight:700; font-size:0.9rem; }}
    .sev-crit {{ background:#7f1d1d; color:#fecaca; border:1px solid #ef4444; }}
    .sev-warn {{ background:#78350f; color:#fde68a; border:1px solid #f59e0b; }}
    .sev-info {{ background:#064e3b; color:#a7f3d0; border:1px solid #10b981; }}
    .summary {{ font-size:0.98rem; background:#0f172a; padding:12px; border-radius:6px; border-left:3px solid var(--accent); }}
    .meta-grid {{ display:flex; gap:20px; flex-wrap:wrap; margin:12px 0; font-size:0.88rem; }}
    .tag {{ background:#1e293b; border:1px solid #475569; padding:2px 8px; border-radius:4px; font-family:ui-monospace, monospace; font-size:0.8rem; }}
    .tag-ev {{ border-color:#0284c7; color:#7dd3fc; }}
    .gov-note {{ background:#0f172a; border:1px solid #1e293b; padding:10px 12px; border-radius:6px; font-size:0.86rem; margin-top:10px; }}
    .dl-bar {{ display:flex; gap:10px; flex-wrap:wrap; margin-top:16px; }}
    table {{ width:100%; border-collapse:collapse; font-size:0.86rem; }}
    th, td {{ text-align:left; padding:10px; border-bottom:1px solid var(--border); vertical-align:top; }}
    th {{ color:#94a3b8; font-weight:600; background:#0f172a; }}
    code {{ font-family:ui-monospace, monospace; color:#93c5fd; }}
    .chk {{ font-weight:400; color:#fde68a; display:flex; align-items:center; gap:6px; }}
    .prov-box {{ margin-top:14px; font-size:0.84rem; color:var(--muted); }}
    .muted {{ color:var(--muted); font-size:0.84rem; }}
  </style>
</head>
<body>
  <header>
    <div class="brand">cyber-analyst-agent v{_esc(__version__)} &mdash; Local SOC Triage Console</div>
    <div class="pills">
      <span class="pill">Loopback Air-Gapped (NIST SC-7)</span>
      <span class="pill">SLM: {_esc(model_name)}</span>
      <span class="pill">Endpoint: {_esc(endpoint_url)}</span>
      <span class="pill">OWASP LLM01&ndash;LLM10 Hardened</span>
    </div>
  </header>
  <main>
    {error_banner}
    <section class="card">
      <h2>Cross-Layer Telemetry Ingestion (Workspace-Contained Paths)</h2>
      <form method="POST" action="/analyze">
        <input type="hidden" name="csrf_token" value="{_esc(csrf_token)}">
        <div class="grid-2">
          <div>
            <label for="audit_path">Layer 1: Host Baseline CSV (sec-audit-lab)</label>
            <input type="text" id="audit_path" name="audit_path" placeholder="samples/audit_report.csv" value="{audit_val}">
          </div>
          <div>
            <label for="net_path">Layer 2: Network/TLS/DB JSON (net-db-sentinel)</label>
            <input type="text" id="net_path" name="net_path" placeholder="samples/net_report.json" value="{net_val}">
          </div>
          <div>
            <label for="runtime_path">Layer 3: Kernel Runtime JSON (runtime-watchdog)</label>
            <input type="text" id="runtime_path" name="runtime_path" placeholder="samples/runtime_summary.json" value="{rt_val}">
          </div>
          <div>
            <label for="sha256_path">Layer 3 SHA-256 Sidecar Digest (Optional)</label>
            <input type="text" id="sha256_path" name="sha256_path" placeholder="samples/runtime_summary.sha256" value="{sha_val}">
          </div>
        </div>
        <button class="btn-primary" type="submit">Run Neuro-Symbolic AI Triage</button>
      </form>
    </section>
    {verdict_section}
  </main>
</body>
</html>
"""

class DashboardState:
    """Thread-safe state container holding the session CSRF token and latest IncidentReport."""

    def __init__(self, base_dir: Path, model_name: str, endpoint_url: str) -> None:
        self.base_dir = base_dir
        self.model_name = model_name
        self.endpoint_url = endpoint_url
        self.csrf_token = secrets.token_hex(16)
        self._lock = threading.Lock()
        self._latest_report: IncidentReport | None = None

    def set_latest_report(self, report: IncidentReport) -> None:
        with self._lock:
            self._latest_report = report

    def get_latest_report(self) -> IncidentReport | None:
        with self._lock:
            return self._latest_report

class _BoundedSOCServer(ThreadingHTTPServer):
    """Loopback ThreadingHTTPServer with bounded accept queue (anti-Slowloris / CWE-400)."""

    request_queue_size = 16
    daemon_threads = True

def create_dashboard_server(
    base_dir: Path,
    bind_host: str = "127.0.0.1",
    port: int = 8080,
    model_name: str = DEFAULT_MODEL_NAME,
    endpoint_url: str = DEFAULT_OLLAMA_URL,
) -> ThreadingHTTPServer:
    """Instantiate a loopback-bound _BoundedSOCServer for the local SOC console."""
    if bind_host not in ALLOWED_BIND_HOSTS:
        raise GuardrailViolationError(f"Non-loopback bind_host rejected (NIST SC-7): {bind_host}")

    state = DashboardState(base_dir=base_dir.resolve(strict=True), model_name=model_name, endpoint_url=endpoint_url)

    class _SOCRequestHandler(BaseHTTPRequestHandler):
        """Hardened HTTP request handler enforcing CSP, CSRF, and bounded POST size."""

        timeout = SOCKET_TIMEOUT_SEC

        def log_message(self, format: str, *args: Any) -> None:
            # Suppress noisy default stderr access logs
            return

        def _send_security_headers(self, content_type: str, content_len: int, disposition: str | None = None) -> None:
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(content_len))
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            if disposition:
                self.send_header("Content-Disposition", disposition)

        def _send_html(self, status: HTTPStatus, body: str) -> None:
            encoded = body.encode("utf-8")
            self.send_response(status)
            self._send_security_headers("text/html; charset=utf-8", len(encoded))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/":
                page = render_dashboard_html(
                    csrf_token=state.csrf_token,
                    model_name=state.model_name,
                    endpoint_url=state.endpoint_url,
                    report=state.get_latest_report(),
                )
                self._send_html(HTTPStatus.OK, page)
                return

            if parsed.path == "/download":
                report = state.get_latest_report()
                if report is None:
                    self._send_html(HTTPStatus.NOT_FOUND, "<h1>No triage report generated yet.</h1>")
                    return
                qs = urllib.parse.parse_qs(parsed.query)
                fmt = (qs.get("fmt") or ["json"])[0].lower()
                stem = _safe_download_stem(report.host)
                if fmt == "csv":
                    payload = render_report_csv(report).encode("utf-8")
                    ctype, fname = "text/csv; charset=utf-8", f"{stem}_triage.csv"
                elif fmt == "md":
                    payload = render_report_markdown(report).encode("utf-8")
                    ctype, fname = "text/markdown; charset=utf-8", f"{stem}_playbook.md"
                else:
                    payload = render_report_json(report).encode("utf-8")
                    ctype, fname = "application/json; charset=utf-8", f"{stem}_triage.json"

                self.send_response(HTTPStatus.OK)
                self._send_security_headers(ctype, len(payload), disposition=f'attachment; filename="{fname}"')
                self.end_headers()
                self.wfile.write(payload)
                return

            self._send_html(HTTPStatus.NOT_FOUND, "<h1>404 Not Found</h1>")

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != "/analyze":
                self._send_html(HTTPStatus.NOT_FOUND, "<h1>404 Not Found</h1>")
                return

            # Require standard URL-encoded form submission (prevent CSRF via text/plain)
            ctype_hdr = (self.headers.get("Content-Type") or "").lower()
            if not ctype_hdr.startswith("application/x-www-form-urlencoded"):
                self._send_html(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "<h1>415 Unsupported Media Type</h1>")
                return

            # Enforce strict POST body ceiling before reading bytes from socket (CWE-400 / LLM10)
            try:
                content_len = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                self._send_html(HTTPStatus.BAD_REQUEST, "<h1>400 Invalid Content-Length</h1>")
                return

            if content_len <= 0 or content_len > MAX_POST_BYTES:
                self._send_html(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "<h1>413 Payload Too Large (Max 1 MiB)</h1>")
                return

            # Read exact Content-Length bytes in a loop with explicit Slowloris timeout handling (HTTP 408)
            chunks: list[bytes] = []
            remaining = content_len
            try:
                while remaining > 0:
                    chunk = self.rfile.read(remaining)
                    if not chunk:
                        self._send_html(HTTPStatus.BAD_REQUEST, "<h1>400 Truncated Request Body</h1>")
                        return
                    chunks.append(chunk)
                    remaining -= len(chunk)
            except TimeoutError:
                self._send_html(HTTPStatus.REQUEST_TIMEOUT, "<h1>408 Request Timeout</h1>")
                return

            raw_form = b"".join(chunks).decode("utf-8", errors="replace")
            fields = urllib.parse.parse_qs(raw_form, keep_blank_values=True)
            submitted_csrf = (fields.get("csrf_token") or [""])[0]

            # Constant-time CSRF token verification (OWASP CWE-352)
            if not hmac.compare_digest(submitted_csrf, state.csrf_token):
                self._send_html(HTTPStatus.FORBIDDEN, "<h1>403 Forbidden: Invalid CSRF Token (CWE-352)</h1>")
                return

            form_vals = {
                "audit_path": sanitize_untrusted_text((fields.get("audit_path") or [""])[0], 240),
                "net_path": sanitize_untrusted_text((fields.get("net_path") or [""])[0], 240),
                "runtime_path": sanitize_untrusted_text((fields.get("runtime_path") or [""])[0], 240),
                "sha256_path": sanitize_untrusted_text((fields.get("sha256_path") or [""])[0], 240),
            }

            try:
                report = run_triage_pipeline(
                    base_dir=state.base_dir,
                    audit_csv=Path(form_vals["audit_path"]) if form_vals["audit_path"] else None,
                    network_json=Path(form_vals["net_path"]) if form_vals["net_path"] else None,
                    runtime_json=Path(form_vals["runtime_path"]) if form_vals["runtime_path"] else None,
                    runtime_sha256=Path(form_vals["sha256_path"]) if form_vals["sha256_path"] else None,
                    model_name=state.model_name,
                    endpoint_url=state.endpoint_url,
                )
                state.set_latest_report(report)
                page = render_dashboard_html(
                    csrf_token=state.csrf_token,
                    model_name=state.model_name,
                    endpoint_url=state.endpoint_url,
                    report=report,
                    form_values=form_vals,
                )
                self._send_html(HTTPStatus.OK, page)
            except (TelemetrySecurityError, GuardrailViolationError, OSError) as exc:
                page = render_dashboard_html(
                    csrf_token=state.csrf_token,
                    model_name=state.model_name,
                    endpoint_url=state.endpoint_url,
                    report=state.get_latest_report(),
                    error_message=str(exc),
                    form_values=form_vals,
                )
                self._send_html(HTTPStatus.BAD_REQUEST, page)

    return _BoundedSOCServer((bind_host, port), _SOCRequestHandler)

def serve_local_dashboard(
    base_dir: Path,
    bind_host: str = "127.0.0.1",
    port: int = 8080,
    model_name: str = DEFAULT_MODEL_NAME,
    endpoint_url: str = DEFAULT_OLLAMA_URL,
) -> None:
    """Start the loopback-bound SOC Triage Console until interrupted (Ctrl+C)."""
    server = create_dashboard_server(
        base_dir=base_dir,
        bind_host=bind_host,
        port=port,
        model_name=model_name,
        endpoint_url=endpoint_url,
    )
    print(f"[cyber-analyst-agent] Local SOC Triage Console running at http://{bind_host}:{port}/ (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[cyber-analyst-agent] Shutting down Local SOC Triage Console cleanly.")
    finally:
        server.server_close()
