"""Symbolic Telemetry Fusion, Secret Redaction & Token Compressor.

Security & Compliance Controls Enforced:
- OWASP LLM01 (Prompt Injection): NFKC homoglyph normalization, control/XML delimiter
  stripping, adversarial override redaction, and strict <sensor_telemetry> XML sandboxing.
- OWASP LLM02 (Sensitive Info Disclosure): Pre-prompt scrubbing of private keys,
  passwords, bearer/API tokens, and /etc/shadow password hashes.
- OWASP LLM04 / NIST SI-7 / CWE-208 / CWE-353: Constant-time SHA-256 sidecar digest
  verification rejecting tampered or poisoned telemetry before SLM ingestion.
- OWASP LLM08 / LLM10 / CWE-400: Deterministic provenance-tracked fusion with strict
  1 MiB file caps, 15-finding layer caps, and a <= 350-token context budget.
- OWASP CWE-22 / CWE-59 / CWE-367: Path containment, component-level symlink checks,
  and atomic O_RDONLY | O_NOFOLLOW + fstat() regular-file reads (anti-TOCTOU).
"""

from __future__ import annotations

import csv
import hashlib
import hmac
import json
import os
import re
import stat
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# Hard resource ceilings preventing memory exhaustion and context overflow (CWE-400 / OWASP LLM10)
MAX_REPORT_BYTES = 1_048_576  # 1 MiB maximum input report size
MAX_FINDINGS_PER_LAYER = 15   # Maximum non-passing findings retained per sensor layer
MAX_FIELD_LEN = 180           # Maximum character length for any single sanitized field
MAX_FUSED_CHARS = 1400        # ~350 tokens ceiling (4 chars/token heuristic) for 2048-ctx SLM

# Patterns detecting indirect prompt-injection attempts embedded inside log/process fields (OWASP LLM01)
_INJECTION_PATTERNS = re.compile(
    r"(ignore\s+(all\s+)?previous\s+instructions|disregard\s+above|system\s*:|"
    r"<\|im_start\|>|<\|im_end\|>|\[INST\]|\[/INST\]|you\s+are\s+now\s+|"
    r"override\s+policy|execute\s+shell|jailbreak)",
    re.IGNORECASE,
)

# Patterns detecting credentials, private keys, and UNIX crypt shadow hashes (OWASP LLM02)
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
    """Immutable, sanitized, and provenance-verified cross-layer telemetry bundle."""

    host: str
    audit_summary: dict[str, Any]
    network_summary: dict[str, Any]
    runtime_summary: dict[str, Any]
    provenance_sha256: dict[str, str]
    sandboxes_xml: str
    estimated_tokens: int
    warnings: list[str] = field(default_factory=list)


def sanitize_untrusted_text(raw: Any, max_len: int = MAX_FIELD_LEN) -> str:
    """Normalize Unicode, strip XML/control characters, and redact secrets & prompt injections."""
    # 1. Collapse visually deceptive Unicode homoglyphs (e.g., fullwidth characters) via NFKC
    text = unicodedata.normalize("NFKC", str(raw or ""))

    # 2. Strip ASCII/Unicode control characters (including ESC/ANSI sequences) to prevent log spoofing
    text = "".join(ch for ch in text if ch == " " or (ord(ch) >= 32 and ord(ch) != 127))

    # 3. Neutralize angle brackets so untrusted telemetry cannot close <sensor_telemetry> XML tags (LLM01)
    text = text.replace("<", "[").replace(">", "]")

    # 4. Scrub secrets/credentials first (LLM02), then redact prompt-injection overrides (LLM01)
    text = _SECRET_PATTERNS.sub("[REDACTED_SECRET]", text)
    text = _INJECTION_PATTERNS.sub("[REDACTED_INJECTION]", text)

    # 5. Collapse excessive whitespace and enforce deterministic field length cap (LLM10)
    text = " ".join(text.split())
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return text


def read_contained_regular_file(file_path: Path, base_dir: Path) -> tuple[bytes, str]:
    """Read a regular file inside base_dir atomically using O_NOFOLLOW + fstat() (CWE-22/59/367)."""
    base_resolved = base_dir.resolve(strict=True)
    candidate = file_path if file_path.is_absolute() else (base_resolved / file_path)

    # Normalize lexically via abspath() WITHOUT dereferencing symlinks so CWE-59 checks catch leaf symlinks
    lexical_target = Path(os.path.abspath(str(candidate)))
    try:
        rel = lexical_target.relative_to(base_resolved)
    except ValueError as exc:
        raise TelemetrySecurityError(f"Path traversal blocked outside workspace: {file_path}") from exc

    # Reject any intermediate or leaf symlink along the relative path (CWE-59)
    cur = base_resolved
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise TelemetrySecurityError(f"Symlink rejected for security containment: {cur}")

    # Open atomically with O_NOFOLLOW to prevent TOCTOU symlink replacement races (CWE-367)
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(cur, open_flags)
    except OSError as exc:
        raise TelemetrySecurityError(f"Unable to safely open telemetry file: {cur}") from exc

    try:
        # Validate file descriptor metadata directly via fstat() after opening (CWE-367)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise TelemetrySecurityError(f"Non-regular file rejected: {cur}")
        if st.st_size > MAX_REPORT_BYTES:
            raise TelemetrySecurityError(f"Report exceeds {MAX_REPORT_BYTES} bytes ceiling (LLM10): {cur}")

        # Read up to MAX_REPORT_BYTES + 1 byte to catch growing files exceeding the ceiling
        chunks: list[bytes] = []
        total_read = 0
        while True:
            chunk = os.read(fd, 65_536)
            if not chunk:
                break
            total_read += len(chunk)
            if total_read > MAX_REPORT_BYTES:
                raise TelemetrySecurityError(f"Post-read size exceeded {MAX_REPORT_BYTES} bytes ceiling: {cur}")
            chunks.append(chunk)
    finally:
        os.close(fd)

    raw_bytes = b"".join(chunks)
    digest = hashlib.sha256(raw_bytes).hexdigest()
    return raw_bytes, digest


def verify_optional_sidecar_sha256(raw_bytes: bytes, sha256_path: Path | None, base_dir: Path) -> None:
    """Verify SHA-256 sidecar digest using constant-time comparison (OWASP LLM04 / CWE-208)."""
    if sha256_path is None:
        return

    sidecar_bytes, _ = read_contained_regular_file(sha256_path, base_dir)
    tokens = sidecar_bytes.decode("utf-8", errors="replace").strip().split()
    expected = tokens[0].lower() if tokens else ""
    actual = hashlib.sha256(raw_bytes).hexdigest().lower()

    # Constant-time digest comparison prevents timing side-channels and rejects tampered inputs (CWE-208)
    if len(expected) != 64 or not hmac.compare_digest(expected, actual):
        raise TelemetrySecurityError("SHA-256 integrity verification failed (possible tampering / LLM04).")


def parse_audit_csv(raw_bytes: bytes) -> dict[str, Any]:
    """Compress Layer 1 (`sec-audit-lab`) CSV into non-passing findings plus a single pass counter."""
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
    """Compress Layer 2 (`net-db-sentinel`) JSON summary into bounded port/TLS/DB findings."""
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise TelemetrySecurityError("Malformed JSON in Layer 2 network telemetry.") from exc

    if not isinstance(data, dict):
        raise TelemetrySecurityError("Layer 2 telemetry root must be a JSON object.")

    host = sanitize_untrusted_text(data.get("target") or data.get("host") or "unknown", 64)
    raw_findings = data.get("findings") or data.get("deltas") or data.get("alerts") or data.get("open_ports") or []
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
    """Compress Layer 3 (`runtime-watchdog`) JSON summary and cryptographic chain metadata."""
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
    """Fuse multi-layer sensor reports into a sandboxed, provenance-verified context bundle."""
    if not any([audit_csv_path, network_json_path, runtime_json_path]):
        raise TelemetrySecurityError("At least one sensor telemetry file must be supplied.")

    provenance: dict[str, str] = {}
    warnings: list[str] = []
    audit_summary: dict[str, Any] = {"pass_count": 0, "findings": []}
    network_summary: dict[str, Any] = {"findings": []}
    runtime_summary: dict[str, Any] = {"chain_entries": 0, "chain_tip": "none", "alerts": []}
    detected_host = "unknown"

    # Ingest Layer 1 (Host Baseline CSV) if supplied
    if audit_csv_path is not None:
        raw, digest = read_contained_regular_file(audit_csv_path, base_dir)
        provenance["layer1_audit_sha256"] = digest
        audit_summary = parse_audit_csv(raw)
        if audit_summary["host"] != "unknown":
            detected_host = audit_summary["host"]

    # Ingest Layer 2 (Network/TLS/DB JSON) if supplied
    if network_json_path is not None:
        raw, digest = read_contained_regular_file(network_json_path, base_dir)
        provenance["layer2_network_sha256"] = digest
        network_summary = parse_network_json(raw)
        if detected_host == "unknown" and network_summary["host"] != "unknown":
            detected_host = network_summary["host"]

    # Ingest Layer 3 (Kernel Runtime JSON + optional SHA-256 integrity sidecar) if supplied
    if runtime_json_path is not None:
        raw, digest = read_contained_regular_file(runtime_json_path, base_dir)
        verify_optional_sidecar_sha256(raw, runtime_sha256_path, base_dir)
        provenance["layer3_runtime_sha256"] = digest
        runtime_summary = parse_runtime_json(raw)
        if detected_host == "unknown" and runtime_summary["host"] != "unknown":
            detected_host = runtime_summary["host"]

    # Serialize into compact JSON without extra whitespace to minimize token footprint (OWASP LLM10)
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

    # Isolate untrusted sensor payload inside explicit XML data tags (OWASP LLM01)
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
