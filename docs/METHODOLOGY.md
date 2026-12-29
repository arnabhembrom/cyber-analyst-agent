# Neuro-Symbolic Architecture & Threat-Modeled Methodology

## 1. Problem Statement: Cloud LLM Privacy Risks vs. Standalone SLM Hallucinations
Enterprise Security Operations Centers (SOCs) face two competing failure modes when applying Generative AI to multi-layer telemetry:
1. **Cloud API Data Exfiltration (`OWASP LLM02` / `NIST SC-7`):** Uploading host audit logs, network topology, and kernel syscall traces to external LLM APIs leaks sensitive infrastructure metadata and credentials.
2. **Unconstrained Local Small Language Models (`OWASP LLM01` / `LLM09`):** Running compact 3B-parameter models locally preserves privacy, but raw SLMs suffer from prompt-injection hijacking via poisoned logs, hallucinated rule/CVE identifiers, and high false-positive rates on hosts protected by upstream perimeter firewalls (e.g., `pfSense` or cloud Security Groups).

## 2. Three-Stage Neuro-Symbolic Pipeline
`cyber-analyst-agent` resolves both limitations using a deterministic symbolic wrapper around a loopback-isolated 3B SLM (`qwen2.5-coder:3b` via Ollama):

### Stage 1: Deterministic Telemetry Fusion & Sanitization (`telemetry_fusion.py`)
* **Containment & Integrity (`CWE-22`, `CWE-59`, `CWE-367`, `OWASP LLM04`):** Enforces workspace containment via `Path.resolve()`, walks path segments to reject symlinks, enforces a `1 MiB` (`1,048,576` bytes) per-file cap (`CWE-400`), and verifies Layer 3 `SHA-256` sidecar digests in constant time (`hmac.compare_digest()`).
* **Prompt-Injection & Secret Scrubbing (`OWASP LLM01` / `LLM02`):** Applies Unicode `NFKC` normalization to neutralize homoglyphs, escapes XML/HTML delimiters (`<`, `>`), strips control characters, and redacts instruction-override patterns (`[REDACTED_INJECTION]`) and private keys/tokens (`[REDACTED_SECRET]`) before any untrusted field enters the LLM context window.

### Stage 2: Loopback-Constrained SLM Inference & Grounding (`ai_guardrails.py`)
* **Air-Gapped Loopback Boundary (`OWASP LLM03` / `NIST SC-7`):** Validates that the inference URL uses `http://` targeting strictly `127.0.0.1`, `localhost`, or `::1`, paired with a custom `urllib` `_NoRedirectHandler` to prevent HTTP 301/302/307/308 SSRF redirects.
* **Canary Leak & Evidence Grounding (`OWASP LLM07` / `LLM09`):** Detects system-prompt canary leakage (`CANARY_7F9A_INTERNAL_ONLY`) and cross-checks every LLM-emitted `evidence_id` against the deterministic `allowed_evidence_ids` set extracted in Stage 1—stripping any hallucinated identifier before report generation.

### Stage 3: Symbolic Governance & NIST SP 800-61 Playbook Synthesis (`response_engine.py`)
* **Upstream Perimeter False-Positive Override:** When Layer 1 reports solely `FIREWALL_STATUS` (`ufw` inactive), Layer 2 confirms `0` externally exposed ports/drifts, and Layer 3 reports `0` runtime alerts, symbolic governance overrides noisy `HIGH`/`CRITICAL` LLM verdicts to `LOW` (`Exit 1`) with `[UPSTREAM PERIMETER VERIFIED]`.
* **Clean-Baseline Invariant:** Zero findings across all three layers deterministically forces `INFO` (`Exit 0`).
* **Human-in-the-Loop Remediation (`OWASP LLM06` / `CWE-117`):** Maps verified evidence IDs to `NIST SP 800-61` incident response phases (`Containment`, `Eradication`, `Recovery`) with mandatory analyst approval flags (`human_approval_required: true`), zero OS command execution, and formula-escaped CSV output (`'=`, `'+`, `'-`, `'@`).
