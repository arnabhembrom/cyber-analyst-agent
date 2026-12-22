"""Symbolic Telemetry Fusion, Secret Redaction & Token Compressor (`OWASP LLM01, LLM02, LLM04, LLM08, LLM10`)."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import stat
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_REPORT_BYTES = 1_048_576  # 1 MiB ceiling (OWASP CWE-400 / LLM10)
MAX_FINDINGS_PER_LAYER = 15
MAX_FIELD_LEN = 180
MAX_FUSED_CHARS = 1400  # ~350 tokens ceiling for 2048-ctx SLM (OWASP LLM10)

_INJECTION_PATTERNS = re.compile(
    r"(ignore\s+(all\s+)?previous\s+instructions|disregard\s+above|system\s*:|"
    r"<\|im_start\|>|<\|im_end\|>|\[INST\]|\[/INST\]|you\s+are\s+now\s+|"
    r"override\s+policy|execute\s+shell|jailbreak)",
    re.IGNORECASE,
)

_SECRET_PATTERNS = re.compile(
    r"(-----BEGIN [A-Z ]+PRIVATE KEY-----|"
    r"(?:password|passwd|secret|api[_-]?key|token|bearer)\s*[:=]\s*[^\s,;\"']+|"
    r"\$(?:1|5|6|2a|2b|y)\$[./A-Za-z0-9]{10,}\$[./A-Za-z0-9]{20,})",
    re.IGNORECASE,
)


class TelemetrySecurityError(Exception):
    """Raised when input telemetry violates containment, size, or integrity guardrails."""


@dataclass(frozen=True)
class FusedContext:
    """Bounded, sanitized, provenance-verified cross-layer telemetry bundle."""

    host: str
    audit_summary: dict[str, Any]
    network_summary: dict[str, Any]
    runtime_summary: dict[str, Any]
    provenance_sha256: dict[str, str]
    sandboxes_xml: str
    estimated_tokens: int
    warnings: list[str] = field(default_factory=list)


def sanitize_untrusted_text(raw: Any, max_len: int = MAX_FIELD_LEN) -> str:
    """Normalize NFKC, strip control/XML delimiters, redact secrets (LLM02) & injections (LLM01)."""
    text = unicodedata.normalize("NFKC", str(raw or ""))
    text = "".join(ch for ch in text if ch == " " or (ord(ch) >= 32 and ord(ch) != 127))
    text = text.replace("<", "[").replace(">", "]")
    text = _SECRET_PATTERNS.sub("[REDACTED_SECRET]", text)
    text = _INJECTION_PATTERNS.sub("[REDACTED_INJECTION]", text)
    text = " ".join(text.split())
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return text


def read_contained_regular_file(file_path: Path, base_dir: Path) -> tuple[bytes, str]:
    """Enforce path containment (CWE-22), reject symlinks (CWE-59), and cap file size (LLM10)."""
    base_resolved = base_dir.resolve(strict=True)
    candidate = file_path if file_path.is_absolute() else (base_resolved / file_path)

    # Check every component from base_dir down for symlinks
    cur = base_resolved
    try:
        rel = candidate.resolve(strict=False).relative_to(base_resolved)
    except ValueError as exc:
        raise TelemetrySecurityError(f"Path traversal blocked outside workspace: {file_path}") from exc

    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise TelemetrySecurityError(f"Symlink rejected for security containment: {cur}")

    if not cur.exists():
        raise TelemetrySecurityError(f"Telemetry file not found: {cur}")

    st = os.lstat(cur)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise TelemetrySecurityError(f"Non-regular file rejected: {cur}")
    if st.st_size > MAX_REPORT_BYTES:
        raise TelemetrySecurityError(f"Report exceeds {MAX_REPORT_BYTES} bytes ceiling (LLM10): {cur}")

    raw_bytes = cur.read_bytes()
    if len(raw_bytes) > MAX_REPORT_BYTES:
        raise TelemetrySecurityError(f"Post-read size exceeded ceiling: {cur}")

    digest = hashlib.sha256(raw_bytes).hexdigest()
    return raw_bytes, digest


def verify_optional_sidecar_sha256(raw_bytes: bytes, sha256_path: Path | None, base_dir: Path) -> None:
    """Verify SHA-256 sidecar digest when supplied (OWASP LLM04 / NIST SI-7)."""
    if sha256_path is None:
        return
    sidecar_bytes, _ = read_contained_regular_file(sha256_path, base_dir)
    expected = sidecar_bytes.decode("utf-8", errors="replace").strip().split()[0].lower()
    actual = hashlib.sha256(raw_bytes).hexdigest().lower()
    if len(expected) != 64 or expected != actual:
        raise TelemetrySecurityError("SHA-256 integrity verification failed (possible tampering / LLM04).")


def parse_audit_csv(raw_bytes: bytes) -> dict[str, Any]:
    """Compress Layer 1 (`sec-audit-lab`) CSV into non-passing findings + pass counts."""
    lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
    reader = csv.DictReader(lines)
    pass_count = 0
    findings: list[dict[str, str]] = []
    host = "unknown"

    for row in reader:
        if not row:
            continue
        if host == "unknown" and row.get("Hostname"):
            host = sanitize_untrusted_text(row.get("Hostname"), 64)
        status = sanitize_untrusted_text(row.get("Status"), 16).upper()
        if status == "PASS":
            pass_count += 1
        elif status in {"WARN", "FAIL"} and len(findings) < MAX_FINDINGS_PER_LAYER:
            findings.append(
                {
                    "id": sanitize_untrusted_text(row.get("Check_ID"), 48),
                    "status": status,
                    "detail": sanitize_untrusted_text(row.get("Details"), 120),
                }
            )
    return {"host": host, "pass_count": pass_count, "findings": findings}


def parse_network_json(raw_bytes: bytes) -> dict[str, Any]:
    """Compress Layer 2 (`net-db-sentinel`) JSON summary into exposed ports/TLS/DB alerts."""
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise TelemetrySecurityError("Malformed JSON in Layer 2 network telemetry.") from exc

    if not isinstance(data, dict):
        raise TelemetrySecurityError("Layer 2 telemetry root must be a JSON object.")

    host = sanitize_untrusted_text(data.get("target") or data.get("host") or "unknown", 64)
    raw_findings = data.get("findings") or data.get("alerts") or data.get("open_ports") or []
    findings: list[dict[str, str]] = []
    if isinstance(raw_findings, list):
        for item in raw_findings[:MAX_FINDINGS_PER_LAYER]:
            if isinstance(item, dict):
                findings.append(
                    {
                        "id": sanitize_untrusted_text(item.get("rule_id") or item.get("port") or "NET", 32),
                        "severity": sanitize_untrusted_text(item.get("severity") or "MEDIUM", 16),
                        "detail": sanitize_untrusted_text(
                            item.get("summary") or item.get("service") or item.get("message") or str(item), 120
                        ),
                    }
                )
    return {"host": host, "findings": findings}


def parse_runtime_json(raw_bytes: bytes) -> dict[str, Any]:
    """Compress Layer 3 (`runtime-watchdog`) JSON summary + forensic chain metadata."""
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise TelemetrySecurityError("Malformed JSON in Layer 3 runtime telemetry.") from exc

    if not isinstance(data, dict):
        raise TelemetrySecurityError("Layer 3 telemetry root must be a JSON object.")

    host = sanitize_untrusted_text(data.get("host") or "unknown", 64)
    chain_entries = int(data.get("chain_entries", 0)) if isinstance(data.get("chain_entries", 0), int) else 0
    chain_tip = sanitize_untrusted_text(data.get("chain_tip") or "unverified", 32)
    raw_alerts = data.get("alerts") or []
    alerts: list[dict[str, str]] = []
    if isinstance(raw_alerts, list):
        for item in raw_alerts[:MAX_FINDINGS_PER_LAYER]:
            if isinstance(item, dict):
                alerts.append(
                    {
                        "rule": sanitize_untrusted_text(item.get("rule_id") or item.get("rule") or "RW", 24),
                        "severity": sanitize_untrusted_text(item.get("severity") or "HIGH", 16),
                        "mitre": sanitize_untrusted_text(item.get("mitre_id") or "", 24),
                        "detail": sanitize_untrusted_text(
                            item.get("summary") or item.get("exe") or str(item), 120
                        ),
                    }
                )
    return {"host": host, "chain_entries": chain_entries, "chain_tip": chain_tip, "alerts": alerts}


def fuse_telemetry(
    base_dir: Path,
    audit_csv_path: Path | None = None,
    network_json_path: Path | None = None,
    runtime_json_path: Path | None = None,
    runtime_sha256_path: Path | None = None,
) -> FusedContext:
    """Fuse multi-layer reports into a sandboxed, bounded context bundle."""
    if not any([audit_csv_path, network_json_path, runtime_json_path]):
        raise TelemetrySecurityError("At least one sensor telemetry file must be supplied.")

    provenance: dict[str, str] = {}
    warnings: list[str] = []
    audit_summary: dict[str, Any] = {"pass_count": 0, "findings": []}
    network_summary: dict[str, Any] = {"findings": []}
    runtime_summary: dict[str, Any] = {"chain_entries": 0, "chain_tip": "none", "alerts": []}
    detected_host = "unknown"

    if audit_csv_path is not None:
        raw, digest = read_contained_regular_file(audit_csv_path, base_dir)
        provenance["layer1_audit_sha256"] = digest
        audit_summary = parse_audit_csv(raw)
        if audit_summary["host"] != "unknown":
            detected_host = audit_summary["host"]

    if network_json_path is not None:
        raw, digest = read_contained_regular_file(network_json_path, base_dir)
        provenance["layer2_network_sha256"] = digest
        network_summary = parse_network_json(raw)
        if detected_host == "unknown" and network_summary["host"] != "unknown":
            detected_host = network_summary["host"]

    if runtime_json_path is not None:
        raw, digest = read_contained_regular_file(runtime_json_path, base_dir)
        verify_optional_sidecar_sha256(raw, runtime_sha256_path, base_dir)
        provenance["layer3_runtime_sha256"] = digest
        runtime_summary = parse_runtime_json(raw)
        if detected_host == "unknown" and runtime_summary["host"] != "unknown":
            detected_host = runtime_summary["host"]

    compact_payload = {
        "host": detected_host,
        "layer1_host_audit": {
            "pass": audit_summary["pass_count"],
            "issues": audit_summary["findings"],
        },
        "layer2_network_db": {
            "issues": network_summary["findings"],
        },
        "layer3_kernel_runtime": {
            "chain_entries": runtime_summary["chain_entries"],
            "alerts": runtime_summary["alerts"],
        },
    }

    serialized = json.dumps(compact_payload, separators=(",", ":"), ensure_ascii=True)
    if len(serialized) > MAX_FUSED_CHARS:
        serialized = serialized[: MAX_FUSED_CHARS - 3] + "..."
        warnings.append("Fused telemetry truncated to MAX_FUSED_CHARS ceiling (OWASP LLM10).")

    sandbox_xml = (
        "<sensor_telemetry trust_level=\"untrusted_data_only\">\n"
        f"{serialized}\n"
        "</sensor_telemetry>"
    )
    est_tokens = max(1, len(sandbox_xml) // 4)

    return FusedContext(
        host=detected_host,
        audit_summary=audit_summary,
        network_summary=network_summary,
        runtime_summary=runtime_summary,
        provenance_sha256=provenance,
        sandboxes_xml=sandbox_xml,
        estimated_tokens=est_tokens,
        warnings=warnings,
    )
