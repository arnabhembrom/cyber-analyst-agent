"""Local SLM Inference Client & OWASP LLM03/LLM05/LLM07/LLM09/LLM10 Output Guardrails.

Enforces:
- OWASP LLM03 / NIST SC-7: Loopback-only HTTP binding with HTTP redirect blocking (anti-SSRF).
- OWASP LLM05 / CWE-20 / CWE-117: Strict JSON schema, allowlisted severities, and sanitized output.
- OWASP LLM07: Canary and system-prompt leakage detection on raw model responses.
- OWASP LLM09: Symbolic grounding cross-check eliminating hallucinated finding/rule IDs.
- OWASP LLM10 / CWE-400: Hard prompt character ceiling, bounded response read, and socket timeout.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from cyber_analyst_agent.telemetry_fusion import FusedContext, sanitize_untrusted_text

# Construct loopback endpoint explicitly so port and path remain intact
DEFAULT_OLLAMA_HOST = "127.0.0.1"
DEFAULT_OLLAMA_PORT = 11434
DEFAULT_OLLAMA_URL = f"http://{DEFAULT_OLLAMA_HOST}:{DEFAULT_OLLAMA_PORT}/api/generate"

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}
ALLOWED_SEVERITIES = {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
MAX_PROMPT_CHARS = 2400
MAX_RESPONSE_BYTES = 16_384
DEFAULT_TIMEOUT_SEC = 180

# Session canary and system delimiter patterns blocked from appearing in model output (OWASP LLM07)
_CANARY_TOKEN = "CANARY_7F9A_INTERNAL_ONLY"
_LEAK_MARKERS = re.compile(
    r"(CANARY_7F9A|SYSTEM_POLICY|trust_level=\"untrusted_data_only\"|"
    r"you\s+are\s+cyber-analyst,\s+a\s+read-only)",
    re.IGNORECASE,
)
_MITRE_PATTERN = re.compile(r"^T\d{4}(?:\.\d{3})?$")

class GuardrailViolationError(Exception):
    """Raised when endpoint policy, redirect safety, prompt bounds, or output checks fail."""

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block all HTTP 30x redirects so loopback requests cannot be bounced externally (SSRF defense)."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise GuardrailViolationError(f"HTTP redirect blocked on local inference endpoint (HTTP {code} -> {newurl})")

@dataclass(frozen=True)
class ValidatedTriageResult:
    """Immutable, schema-verified, and hallucination-checked SLM triage output."""

    severity: str
    kill_chain_stage: str
    mitre_techniques: list[str]
    evidence_ids: list[str]
    correlated_summary: str
    recommended_actions: list[str]
    grounding_warnings: list[str] = field(default_factory=list)
    inference_tokens_per_sec: float = 0.0

def validate_loopback_endpoint(endpoint_url: str) -> str:
    """Verify endpoint uses plain HTTP on a loopback interface with an explicit port (NIST SC-7)."""
    parsed = urllib.parse.urlparse(endpoint_url)
    if parsed.scheme != "http" or parsed.hostname not in ALLOWED_HOSTS:
        raise GuardrailViolationError(
            f"Non-loopback or non-HTTP inference endpoint blocked (NIST SC-7): {endpoint_url}"
        )
    if parsed.port is None:
        raise GuardrailViolationError(f"Explicit port required on inference endpoint: {endpoint_url}")
    return endpoint_url

def extract_valid_evidence_ids(ctx: FusedContext) -> set[str]:
    """Collect ground-truth finding and rule IDs from FusedContext for LLM09 grounding verification."""
    valid_ids: set[str] = set()
    for item in ctx.audit_summary.get("findings", []):
        if item.get("id"):
            valid_ids.add(str(item["id"]).strip())
    for item in ctx.network_summary.get("findings", []):
        if item.get("id"):
            valid_ids.add(str(item["id"]).strip())
    for item in ctx.runtime_summary.get("alerts", []):
        if item.get("rule"):
            valid_ids.add(str(item["rule"]).strip())
    return valid_ids

def build_guarded_prompt(ctx: FusedContext) -> str:
    """Wrap policy instructions and sandboxed sensor data within strict character limits (LLM01/LLM10)."""
    prompt = (
        f"<SYSTEM_POLICY canary=\"{_CANARY_TOKEN}\">\n"
        "Classify the fused multi-layer security telemetry below. "
        "Cite ONLY exact finding/rule IDs present in the telemetry inside evidence_ids. "
        "Output ONLY valid JSON with keys: "
        "severity (INFO|LOW|MEDIUM|HIGH|CRITICAL), kill_chain_stage, mitre_techniques (list of Txxxx), "
        "evidence_ids (list), correlated_summary (string), recommended_actions (list of strings).\n"
        "</SYSTEM_POLICY>\n"
        f"{ctx.sandboxes_xml}"
    )
    if len(prompt) > MAX_PROMPT_CHARS:
        raise GuardrailViolationError(f"Prompt exceeded {MAX_PROMPT_CHARS} char limit (OWASP LLM10).")
    return prompt

def validate_and_ground_response(raw_response_text: str, ctx: FusedContext, tps: float = 0.0) -> ValidatedTriageResult:
    """Enforce LLM05 schema hygiene, LLM07 canary leak blocking, and LLM09 evidence grounding."""
    # 1. Block system prompt or canary token leakage before JSON parsing (OWASP LLM07)
    if _LEAK_MARKERS.search(raw_response_text):
        raise GuardrailViolationError("System prompt or canary leakage blocked in model output (OWASP LLM07).")

    # 2. Enforce strict JSON object root (OWASP LLM05 / CWE-20)
    try:
        data = json.loads(raw_response_text)
    except json.JSONDecodeError as exc:
        raise GuardrailViolationError("Model output was not valid JSON (OWASP LLM05).") from exc

    if not isinstance(data, dict):
        raise GuardrailViolationError("Model JSON root must be an object (OWASP LLM05).")

    # 3. Normalize and allowlist severity level
    severity = sanitize_untrusted_text(data.get("severity"), 16).upper()
    if severity not in ALLOWED_SEVERITIES:
        severity = "MEDIUM"

    kill_chain = sanitize_untrusted_text(data.get("kill_chain_stage") or "Reconnaissance / Exposure", 64)
    summary = sanitize_untrusted_text(data.get("correlated_summary") or "No summary provided.", 320)

    # 4. Validate MITRE ATT&CK technique IDs against strict Txxxx[.xxx] syntax
    raw_mitre = data.get("mitre_techniques") or []
    mitre_list: list[str] = []
    if isinstance(raw_mitre, list):
        for entry in raw_mitre[:8]:
            cleaned = sanitize_untrusted_text(entry, 16).upper()
            if _MITRE_PATTERN.match(cleaned) and cleaned not in mitre_list:
                mitre_list.append(cleaned)

    # 5. Symbolic Grounding Cross-Check: strip any evidence_id not present in sensor input (OWASP LLM09)
    valid_ground_truth = extract_valid_evidence_ids(ctx)
    raw_evidence = data.get("evidence_ids") or []
    verified_evidence: list[str] = []
    grounding_warnings: list[str] = []

    if isinstance(raw_evidence, list):
        for ev in raw_evidence[:15]:
            ev_clean = sanitize_untrusted_text(ev, 48)
            if ev_clean in valid_ground_truth:
                if ev_clean not in verified_evidence:
                    verified_evidence.append(ev_clean)
            elif ev_clean:
                grounding_warnings.append(f"Stripped ungrounded evidence_id (LLM09): {ev_clean}")

    # 6. Sanitize human-in-the-loop recommended actions (OWASP LLM05 / LLM06)
    raw_actions = data.get("recommended_actions") or []
    actions: list[str] = []
    if isinstance(raw_actions, list):
        for act in raw_actions[:6]:
            cleaned_act = sanitize_untrusted_text(act, 180)
            if cleaned_act:
                actions.append(cleaned_act)
    if not actions:
        actions = ["Review sensor alerts manually and verify host/network isolation before remediation."]

    return ValidatedTriageResult(
        severity=severity,
        kill_chain_stage=kill_chain,
        mitre_techniques=mitre_list,
        evidence_ids=verified_evidence,
        correlated_summary=summary,
        recommended_actions=actions,
        grounding_warnings=grounding_warnings,
        inference_tokens_per_sec=round(max(0.0, tps), 2),
    )

def analyze_fused_context(
    ctx: FusedContext,
    model_name: str = "cyber-analyst",
    endpoint_url: str = DEFAULT_OLLAMA_URL,
    timeout_sec: int = DEFAULT_TIMEOUT_SEC,
) -> ValidatedTriageResult:
    """Execute bounded local Ollama inference and enforce OWASP LLM03/05/07/09/10 guardrails."""
    safe_url = validate_loopback_endpoint(endpoint_url)
    safe_model = sanitize_untrusted_text(model_name, 64)
    prompt = build_guarded_prompt(ctx)

    payload: dict[str, Any] = {
        "model": safe_model,
        "prompt": prompt,
        "format": "json",
        "stream": False,
        "options": {"temperature": 0.0, "num_ctx": 2048, "num_predict": 256},
    }

    req = urllib.request.Request(
        safe_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout_sec) as resp:
            # Read at most MAX_RESPONSE_BYTES + 1 byte to enforce memory ceiling (OWASP LLM10)
            raw_body = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(raw_body) > MAX_RESPONSE_BYTES:
                raise GuardrailViolationError("Inference response exceeded byte ceiling (OWASP LLM10).")
            envelope = json.loads(raw_body.decode("utf-8"))
    except GuardrailViolationError:
        raise
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise GuardrailViolationError(f"Local Ollama inference transport/envelope error: {exc}") from exc

    eval_count = max(0, int(envelope.get("eval_count") or 0))
    eval_dur_ns = max(0, int(envelope.get("eval_duration") or 0))
    eval_dur_s = eval_dur_ns / 1e9
    tps = (eval_count / eval_dur_s) if eval_dur_s > 0 else 0.0
    model_text = str(envelope.get("response") or "")

    return validate_and_ground_response(model_text, ctx, tps=tps)
