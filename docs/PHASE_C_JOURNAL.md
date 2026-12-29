# Phase C Research & Engineering Lab Journal — `cyber-analyst-agent`

## 2026-12-21 — Step 1: VirtualBox Hardware Sizing & Local `Ollama` Inference Engine Setup
* **Host & Testbed Memory Allocation (`16 GB` Physical Host):**
  * **Workstation (`192.168.56.10`):** Allocated `6144 MB` (`6 GB`) RAM + `8` vCPUs (`Intel Core Ultra 7 255H` with `AVX2` + `SHA-NI`).
  * **Target Testbed (`seclab01` — `192.168.56.20`):** Allocated `2048 MB` (`2 GB`) RAM (leaves `8 GB` headroom on physical host OS).
  * **Storage Hygiene:** Cleaned APT package cache (`sudo apt-get clean`), maintaining `~8.5–9.5 GB` free disk space on `/dev/sda3` (`75 GB` virtual disk).
* **Model Selection Rationale (`qwen2.5-coder:3b`, `Q4_K_M` 4-bit quantized, `~1.9 GB`):**
  * Selected over `7B+` models to guarantee zero swap thrashing inside `6 GB` VM RAM (`~2.2 GB` active footprint) while achieving fast CPU inference (`AVX2`) and strong deterministic `temperature=0.0` JSON schema adherence on pre-compressed (`~350-token`) multi-layer security telemetry (`sec-audit-lab` + `net-db-sentinel` + `runtime-watchdog`).
  * Selected official instruction-tuned model over uncensored variants (`Dolphin`) to preserve strict instruction-hierarchy defenses against indirect prompt injection (`OWASP LLM01`).

### Step 1C — Empirical Cold-Start & Inference Benchmark (`2026-12-21`)
* **Inference Endpoint:** `http://127.0.0` (`model="qwen2.5-coder:3b"`, `temperature=0.0`, `format="json"`, `num_ctx=2048`)
* **Cold Model Load + Inference Wall Time:** `100.30s` (first load from `/opt/ollama-models` into VM RAM)
* **Steady-State Generation Speed:** `15.96 tokens/sec` (`78` output tokens)
* **Memory Footprint:** `4.4 GiB` used / `6.2 GiB` total (`1.8 GiB` available headroom remaining inside VM)
* **Schema Compliance:** `100%` valid JSON output (`severity`, `mitre_technique`, `summary`, `recommended_action`)

### Step 2 — Cross-Layer Telemetry Fusion & OWASP LLM01/LLM02/LLM04/LLM08/LLM10 Guardrails (`2026-12-22`)
* **Implemented `src/cyber_analyst_agent/telemetry_fusion.py`:** Ingests Layer 1 (`sec-audit-lab` CSV), Layer 2 (`net-db-sentinel` JSON), and Layer 3 (`runtime-watchdog` JSON) reports with path/symlink containment (`CWE-22`, `CWE-59`), `SHA-256` sidecar integrity verification (`LLM04` / `NIST SI-7`), credential redaction (`LLM02`), `NFKC` + indirect prompt-injection sanitization (`LLM01`), and `<sensor_telemetry>` XML sandboxing.
* **Dual-Hat Smoke Test Verified:** Compressed cross-layer alerts to **`105 tokens`** (`<= 350` ceiling) while blocking tampered `.sha256` sidecars and out-of-workspace path traversal.

### Step 3 — Declarative `Modelfile` & OWASP LLM03/LLM05/LLM07/LLM09/LLM10 Guardrails (`2026-12-23`)
* **Provisioned `cyber-analyst:latest` (`Modelfile`):** Pinned `FROM qwen2.5-coder:3b` (`temperature=0.0`, `top_p=0.1`, `num_ctx=2048`, `num_predict=256`) with read-only cross-layer SOC instructions and upstream perimeter firewall (`pfSense`/cloud firewall) disambiguation.
* **Implemented `src/cyber_analyst_agent/ai_guardrails.py`:** Enforces loopback-only HTTP binding with anti-SSRF redirect blocking (`LLM03` / `NIST SC-7`), strict JSON schema & `MITRE ATT&CK` validation (`LLM05`), canary/system-prompt leak blocking (`LLM07`), symbolic evidence grounding cross-checks (`LLM09`), and bounded prompt/response ceilings (`LLM10`).
* **Dual-Hat Verification (`14.36 tok/s`):** Verified blocking of external URLs, canary leaks, and fabricated rule IDs (`FAKE-RULE-999`), while correlating live Layer 2 + Layer 3 telemetry (`['NET-DB-01', 'RW-003']` -> `CRITICAL`).

### Step 4 — Governance-Bounded Incident Response & QA/BVT Framework (`2026-12-24`)
* **Implemented `src/cyber_analyst_agent/response_engine.py`:** Enforces `OWASP LLM06` (zero autonomous shell execution; all NIST SP 800-61 playbooks require explicit human approval), symbolic clean-baseline (`INFO`/`0`) & upstream perimeter firewall disambiguation (`UPSTREAM_PERIMETER_VERIFIED`, `LOW`/`1`), and `CWE-117`-safe JSON/CSV/Markdown report rendering.
* **Established Formal SE/QA Governance (`docs/QA_BVT_REPORT.md`):** Documented Requirements Traceability Matrix (`REQ-01`–`REQ-10`), Build Verification Gates (`BVT-01`–`BVT-04`), and Defect Management Register (`DEF-001`–`DEF-003`).

### Step 5 — Unified CLI (`cli.py`), Zero-Dependency Loopback Web SOC Console (`web_ui.py`) & `BVT-05` (`2026-12-26`)
* **Implemented Packaging & Supply-Chain Governance:** Added `pyproject.toml` (`dependencies = []`, `Modelfile` bundled in package data), `MIT LICENSE`, and `SECURITY.md`.
* **Implemented `src/cyber_analyst_agent/cli.py`:** Unified headless SIEM/CI entrypoint (`exit 0/1/2/3`) with atomic `O_NOFOLLOW` + `fstat()` `0640` report exports (`CWE-22/59/367`) and `--print-modelfile`.
* **Implemented `src/cyber_analyst_agent/web_ui.py` (`127.0.0.1:8080`):** Zero-dependency dark-slate SOC Triage Console protected by `NIST SC-7` loopback binding, `CWE-352` constant-time CSRF tokens, `CWE-79` HTML escaping + zero-script `Content-Security-Policy`, `CWE-113` download filename sanitization, and `CWE-400` (`HTTP 413/415/408`) request bounds.
* **`BVT-05` Security Smoke Gate Verified (`TC-01`–`TC-05`):** Passed all automated HTTP attack rejections and live `cyber-analyst` inference across CLI and Web UI modes.

### Step 5 — Unified CLI (`cli.py`), Zero-Dependency Loopback Web SOC Console (`web_ui.py`) & `BVT-05` (`2026-12-26`)
* **Implemented Packaging & Supply-Chain Governance:** Added `pyproject.toml` (`dependencies = []`, `Modelfile` bundled in package data), `MIT LICENSE`, and `SECURITY.md`.
* **Implemented `src/cyber_analyst_agent/cli.py`:** Unified headless SIEM/CI entrypoint (`exit 0/1/2/3`) with atomic `O_NOFOLLOW` + `fstat()` `0640` report exports (`CWE-22/59/367`) and `--print-modelfile`.
* **Implemented `src/cyber_analyst_agent/web_ui.py` (`127.0.0.1:8080`):** Zero-dependency dark-slate SOC Triage Console protected by `NIST SC-7` loopback binding, `CWE-352` constant-time CSRF tokens, `CWE-79` HTML escaping + zero-script `Content-Security-Policy`, `CWE-113` download filename sanitization, and `CWE-400` (`HTTP 413/415/408`) request bounds.
* **`BVT-05` Security Smoke Gate Verified (`TC-01`–`TC-05`):** Passed all automated HTTP attack rejections and live `cyber-analyst` inference across CLI and Web UI modes.

### Step 6A — Live Two-VM Purple-Team Validation, CLI/GUI Parity (`local_scanner.py`) & AppSec Adversarial Suite (`2026-12-28`)
* **Live Two-VM Validation (`seclab01` `192.168.56.20` -> Workstation `192.168.56.10`):** Verified Scenario A (`[LOW] [UPSTREAM PERIMETER VERIFIED] Exit=1`) and Scenario B (`[CRITICAL] Evidence=['PERMIT_ROOT_LOGIN', 'ROGUE_SUID_SGID', 'RW-001', 'RW-003'] Exit=2` despite embedded `OWASP LLM01` prompt-injection payload).
* **Unified CLI/GUI Feature Parity (`local_scanner.py`, `cli.py`, `web_ui.py`):** Extracted read-only native Python host scanner (`collect_local_host_telemetry`) into `local_scanner.py`, added `--scan-local`, `--author`, and clean footer attribution to `cli.py`, and added graphical `multipart/form-data` uploads + CSRF-protected `POST /shutdown` to `web_ui.py`.
* **Built & Executed `tests/test_agent.py` (`12/12` Passing — `BVT-06`):** Automated AppSec adversarial suite verifying `CWE-22`, `59`, `79`, `113`, `117`, `208`, `352`, `367`, `400`, and `OWASP LLM01–LLM10`.

### Step 6B — Final Release Documentation (`README.md`, `METHODOLOGY.md`, `BENCHMARKS.md`, `CITATION.cff`) (`2026-12-29`)
* Completed publication-ready `README.md` (with embedded Web SOC Console screenshot, Mermaid architecture diagram, deployment patterns, and `v1.1.0` `--watch-dir` roadmap), `docs/METHODOLOGY.md`, `docs/BENCHMARKS.md`, and `CITATION.cff` dynamically synchronized with `__init__.py` author metadata.
