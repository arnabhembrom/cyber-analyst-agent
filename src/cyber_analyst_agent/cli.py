"""Unified CLI Entrypoint for cyber-analyst-agent (Headless SIEM/CI & Local Web Dashboard).

Security & Compliance Controls Enforced:
- OWASP CWE-22 / CWE-59 / CWE-367: All input telemetry reads and output report writes
  (--json-out, --csv-out, --md-out) enforce workspace containment, symlink rejection,
  post-mkdir parent containment verification, and atomic O_NOFOLLOW + fstat() writes
  with restrictive 0640 permissions.
- NIST SP 800-53 SC-7 / OWASP LLM03: Enforces loopback-only binding for both the
  local Ollama inference endpoint (127.0.0.1:11434) and the optional Local Web UI
  (--web at 127.0.0.1:8080), rejecting 0.0.0.0 or non-loopback addresses.
- Deterministic Exit Codes: 0 (INFO), 1 (LOW/MEDIUM), 2 (HIGH/CRITICAL), 3 (Security/Input Error).
"""

from __future__ import annotations

import argparse
import importlib.resources
import os
import stat
import sys
import tempfile
from pathlib import Path
from typing import Sequence

from cyber_analyst_agent import __author__, __github__, __version__
from cyber_analyst_agent.ai_guardrails import (
    DEFAULT_OLLAMA_URL,
    GuardrailViolationError,
    analyze_fused_context,
    validate_loopback_endpoint,
)
from cyber_analyst_agent.local_scanner import collect_local_host_telemetry
from cyber_analyst_agent.response_engine import (
    IncidentReport,
    build_incident_report,
    render_report_csv,
    render_report_json,
    render_report_markdown,
)
from cyber_analyst_agent.telemetry_fusion import (
    TelemetrySecurityError,
    fuse_telemetry,
    sanitize_untrusted_text,
)

DEFAULT_MODEL_NAME = "cyber-analyst"
AUTHOR_ATTRIBUTION = f"{__author__} ({__github__})"
EXIT_SECURITY_ERROR = 3
ALLOWED_BIND_HOSTS = {"127.0.0.1", "localhost", "::1"}


def write_contained_report(out_path: Path, base_dir: Path, content: str) -> Path:
    """Write report content atomically to a contained regular file using O_NOFOLLOW (CWE-22/59/367)."""
    base_resolved = base_dir.resolve(strict=True)
    candidate = out_path if out_path.is_absolute() else (base_resolved / out_path)

    # 1. Normalize lexically via abspath() without dereferencing leaf symlinks (CWE-59)
    lexical_target = Path(os.path.abspath(str(candidate)))
    try:
        rel = lexical_target.relative_to(base_resolved)
    except ValueError as exc:
        raise TelemetrySecurityError(f"Output path traversal blocked outside workspace: {out_path}") from exc

    # 2. Walk every path segment to reject any existing intermediate or leaf symlink
    cur = base_resolved
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise TelemetrySecurityError(f"Output symlink rejected for security containment: {cur}")

    # 3. Create missing subdirectories and re-verify canonical parent containment inside base_dir
    cur.parent.mkdir(parents=True, exist_ok=True)
    try:
        cur.parent.resolve(strict=True).relative_to(base_resolved)
    except ValueError as exc:
        raise TelemetrySecurityError(f"Resolved output parent escaped workspace: {cur.parent}") from exc

    # 4. Open atomically with O_NOFOLLOW and restrictive 0640 permissions (CWE-367 / NIST AC-6)
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(cur, open_flags, 0o640)
    except OSError as exc:
        raise TelemetrySecurityError(f"Unable to safely open output file: {cur}") from exc

    try:
        # 5. Confirm live file descriptor is a regular file before writing all bytes
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TelemetrySecurityError(f"Non-regular output target rejected: {cur}")
        data = content.encode("utf-8")
        view = memoryview(data)
        written = 0
        while written < len(data):
            written += os.write(fd, view[written:])
    finally:
        os.close(fd)

    return cur


def run_triage_pipeline(
    base_dir: Path,
    audit_csv: Path | None = None,
    network_json: Path | None = None,
    runtime_json: Path | None = None,
    runtime_sha256: Path | None = None,
    model_name: str = DEFAULT_MODEL_NAME,
    endpoint_url: str = DEFAULT_OLLAMA_URL,
) -> IncidentReport:
    """Execute the full 3-stage neuro-symbolic pipeline (Fusion -> Guarded SLM -> Governance)."""
    fused = fuse_telemetry(
        base_dir=base_dir,
        audit_csv_path=audit_csv,
        network_json_path=network_json,
        runtime_json_path=runtime_json,
        runtime_sha256_path=runtime_sha256,
    )
    triage = analyze_fused_context(fused, model_name=model_name, endpoint_url=endpoint_url)
    return build_incident_report(fused, triage)


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct CLI argument parser for headless triage and loopback Web UI launch."""
    parser = argparse.ArgumentParser(
        prog="cyber-analyst-agent",
        description="Local Neuro-Symbolic AI Triage & Incident Response Orchestrator (OWASP LLM01-LLM10).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--author",
        action="store_true",
        help="Display author attribution and license metadata.",
    )
    parser.add_argument(
        "--base-dir",
        type=Path,
        default=Path.cwd(),
        help="Workspace root directory for strict path containment (default: current directory).",
    )
    parser.add_argument("--audit", type=Path, help="Path to Layer 1 sec-audit-lab CSV report.")
    parser.add_argument("--net", type=Path, help="Path to Layer 2 net-db-sentinel JSON report.")
    parser.add_argument("--runtime", type=Path, help="Path to Layer 3 runtime-watchdog JSON summary.")
    parser.add_argument("--runtime-sha256", type=Path, help="Optional SHA-256 sidecar digest for Layer 3 JSON.")
    parser.add_argument(
        "--scan-local",
        action="store_true",
        help="Run read-only native Python local host scan when no sensor files are supplied.",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL_NAME,
        help=f"Local Ollama model name (default: {DEFAULT_MODEL_NAME}).",
    )
    parser.add_argument(
        "--endpoint",
        default=DEFAULT_OLLAMA_URL,
        help=f"Loopback-only Ollama generate API URL (default: {DEFAULT_OLLAMA_URL}).",
    )
    parser.add_argument("--json-out", type=Path, help="Contained output path for JSON incident report.")
    parser.add_argument("--csv-out", type=Path, help="Contained output path for CWE-117-safe CSV report.")
    parser.add_argument("--md-out", type=Path, help="Contained output path for Markdown NIST 800-61 playbook.")
    parser.add_argument(
        "--print-modelfile",
        action="store_true",
        help="Print bundled declarative Modelfile for 'ollama create cyber-analyst -f -'.",
    )
    parser.add_argument(
        "--web",
        action="store_true",
        help="Launch zero-dependency Local Web SOC Dashboard bound strictly to loopback.",
    )
    parser.add_argument(
        "--bind-host",
        default="127.0.0.1",
        help="Loopback bind interface for --web mode (default: 127.0.0.1; non-loopback rejected).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="Unprivileged TCP port for --web mode (1024-65535, default: 8080).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint returning deterministic exit codes (0, 1, 2, or 3)."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.author:
        print(f"cyber-analyst-agent v{__version__} | Developed by {AUTHOR_ATTRIBUTION} | MIT License")
        return 0

    if args.print_modelfile:
        modelfile_text = importlib.resources.files("cyber_analyst_agent").joinpath("Modelfile").read_text(encoding="utf-8")
        print(modelfile_text, end="")
        return 0

    try:
        base_dir = args.base_dir.resolve(strict=True)
        validate_loopback_endpoint(args.endpoint)
        safe_model = sanitize_untrusted_text(args.model, 64) or DEFAULT_MODEL_NAME

        if args.web:
            if args.bind_host not in ALLOWED_BIND_HOSTS:
                raise GuardrailViolationError(
                    f"Non-loopback --bind-host blocked (NIST SC-7): {args.bind_host}"
                )
            if not (1024 <= args.port <= 65535):
                raise GuardrailViolationError(f"Port must be unprivileged (1024-65535): {args.port}")
            from cyber_analyst_agent.web_ui import serve_local_dashboard

            serve_local_dashboard(
                base_dir=base_dir,
                bind_host=args.bind_host,
                port=args.port,
                model_name=safe_model,
                endpoint_url=args.endpoint,
            )
            return 0

        if args.scan_local:
            with tempfile.TemporaryDirectory(prefix="caa_cliscan_") as tmpdir:
                tmp = Path(tmpdir)
                audit_p, net_p, rt_p, sha_p = collect_local_host_telemetry(tmp)
                report = run_triage_pipeline(
                    base_dir=tmp,
                    audit_csv=audit_p,
                    network_json=net_p,
                    runtime_json=rt_p,
                    runtime_sha256=sha_p,
                    model_name=safe_model,
                    endpoint_url=args.endpoint,
                )
        else:
            report = run_triage_pipeline(
                base_dir=base_dir,
                audit_csv=args.audit,
                network_json=args.net,
                runtime_json=args.runtime,
                runtime_sha256=args.runtime_sha256,
                model_name=safe_model,
                endpoint_url=args.endpoint,
            )

        if args.json_out:
            write_contained_report(args.json_out, base_dir, render_report_json(report))
        if args.csv_out:
            write_contained_report(args.csv_out, base_dir, render_report_csv(report))
        if args.md_out:
            write_contained_report(args.md_out, base_dir, render_report_markdown(report))

        print(f"[{report.final_severity}] Host={report.host} | Stage={report.kill_chain_stage} | Exit={report.exit_code}")
        print(f"Evidence={report.verified_evidence_ids} | MITRE={report.mitre_techniques}")
        print(f"Summary: {report.correlated_summary}")
        print(f"-- cyber-analyst-agent v{__version__} | Developed by {AUTHOR_ATTRIBUTION} | MIT License")
        return report.exit_code

    except (TelemetrySecurityError, GuardrailViolationError, OSError) as exc:
        print(f"[SECURITY / INPUT ERROR] {exc}", file=sys.stderr)
        return EXIT_SECURITY_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
