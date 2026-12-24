# Software Engineering & Quality Assurance Report (BVT, Smoke Tests & Defect Register)
*(Aligned with IEEE 829 & Microsoft Build Verification / Smoke Testing Methodology)*

---

## 1. Requirements Traceability Matrix (`RTM`)

| Req ID | Requirement & Security Standard | Implementing Module | Verification Gate | Status |
| :--- | :--- | :--- | :--- | :--- |
| **`REQ-01`** | Local quantized SLM inference (`<= 6.2 GiB` VM RAM, `temperature=0.0`, `>= 12 tok/s`) | `Modelfile` + `Ollama` (`/opt/ollama-models`) | `BVT-01` | **PASS** (`15.96 tok/s`, `1.8 GiB` free) |
| **`REQ-02`** | Cross-layer sensor fusion (`Layer 1` CSV + `Layer 2` JSON + `Layer 3` JSON) in `<= 350` tokens | `src/cyber_analyst_agent/telemetry_fusion.py` | `BVT-02` | **PASS** (`105 tokens`) |
| **`REQ-03`** | Indirect prompt-injection & credential scrubbing (`OWASP LLM01`, `LLM02`) | `src/cyber_analyst_agent/telemetry_fusion.py` | `BVT-02` | **PASS** |
| **`REQ-04`** | Path containment, anti-symlink & atomic `O_NOFOLLOW` + `fstat` reads (`CWE-22/59/367`) | `src/cyber_analyst_agent/telemetry_fusion.py` | `BVT-02` | **PASS** |
| **`REQ-05`** | Constant-time `SHA-256` sidecar verification (`OWASP LLM04` / `NIST SI-7` / `CWE-208`) | `src/cyber_analyst_agent/telemetry_fusion.py` | `BVT-02` | **PASS** |
| **`REQ-06`** | Loopback-only inference binding & HTTP redirect blocker (`OWASP LLM03` / `NIST SC-7`) | `src/cyber_analyst_agent/ai_guardrails.py` | `BVT-03` | **PASS** |
| **`REQ-07`** | System prompt canary leak blocker & symbolic evidence grounding (`OWASP LLM07`, `LLM09`) | `src/cyber_analyst_agent/ai_guardrails.py` | `BVT-03` | **PASS** |
| **`REQ-08`** | Read-only human-approved NIST SP 800-61 playbooks (`OWASP LLM06`) & perimeter disambiguation | `src/cyber_analyst_agent/response_engine.py` | `BVT-04` | **PASS** |
| **`REQ-09`** | `CWE-117` formula-escaped CSV, Markdown, and JSON incident report exporters (`OWASP LLM05`) | `src/cyber_analyst_agent/response_engine.py` | `BVT-04` | **PASS** |
| **`REQ-10`** | Unified CLI (`--audit`, `--net`, `--runtime`) + Loopback Web Dashboard (`127.0.0.1:8080`) | `src/cyber_analyst_agent/cli.py` + `web_ui.py` | `BVT-05` | *Scheduled (Step 5)* |

---

## 2. Build Verification & Smoke Test Log (`BVT-01` – `BVT-04`)

| Build Gate | Date (IST) | Module Under Test | Critical Path Smoke Assertions | Verdict |
| :--- | :--- | :--- | :--- | :--- |
| **`BVT-01`** | `2026-12-21` | `Ollama` + `qwen2.5-coder:3b` | Loopback `127.0.0.1:11434` health, `/opt/ollama-models` `0750` isolation, `15.96 tok/s` JSON output | **PASS** |
| **`BVT-02`** | `2026-12-22` | `telemetry_fusion.py` | `105`-token compression, `LLM01`/`LLM02` redaction, tampered `.sha256` block, `CWE-22`/`CWE-59` block | **PASS** |
| **`BVT-03`** | `2026-12-23` | `Modelfile` + `ai_guardrails.py` | `cyber-analyst` creation, external URL block, canary leak block, `FAKE-RULE-999` grounding strip, `14.36 tok/s` live triage | **PASS** |
| **`BVT-04`** | `2026-12-24` | `response_engine.py` | Clean baseline (`INFO`/`0`), `pfSense` upstream perimeter override (`LOW`/`1`), `CRITICAL` kill-chain playbook (`2`), `LLM06` approval gate, `CWE-117` CSV escape | **PASS** |

---

## 3. Defect Management Register (`Caught & Resolved Before Downstream Integration`)

| Defect ID | Severity / Priority | Module | Root Cause Description | Resolution & Status |
| :--- | :--- | :--- | :--- | :--- |
| **`DEF-001`** | High / P1 | `telemetry_fusion.py` | `Path.resolve(strict=False)` dereferenced leaf symlinks *before* component-level `is_symlink()` checks ran (`CWE-59`). | Replaced `resolve()` with lexical `os.path.abspath()` + `O_RDONLY \| O_NOFOLLOW` + `fstat()`. **Closed (Verified)** |
| **`DEF-002`** | Medium / P2 | `ai_guardrails.py` | Default `endpoint_url` string literal risked port truncation and `urllib` followed HTTP 30x redirects (`SSRF`). | Constructed `DEFAULT_OLLAMA_URL` from `host` + `port` constants and added `_NoRedirectHandler`. **Closed (Verified)** |
| **`DEF-003`** | Low / P2 | `response_engine.py` | Symbolic perimeter override updated `final_severity` to `LOW` without prefixing `correlated_summary`, risking reader confusion. | Prefixed `[UPSTREAM PERIMETER VERIFIED]` / `[CLEAN BASELINE]` onto `correlated_summary` upon override. **Closed (Verified)** |
