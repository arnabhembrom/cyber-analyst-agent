# cyber-analyst-agent

**Air-Gapped Neuro-Symbolic AI Triage & Incident Response Orchestrator**  
*Zero-Dependency Python Standard Library Orchestrator | Local Ollama SLM (`qwen2.5-coder:3b`) | OWASP LLM Top 10 (2025) & NIST SP 800-61 Hardened*

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](pyproject.toml)
[![Dependencies: Zero](https://img.shields.io/badge/Third--Party%20Dependencies-0%20(stdlib%20only)-success.svg)](pyproject.toml)
[![OWASP LLM Top 10](https://img.shields.io/badge/OWASP%20LLM%20Top%2010-Hardened-informational.svg)](docs/BENCHMARKS.md)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25760479.svg)](https://doi.org/10.5281/zenodo.25760479)

---

## Overview

`cyber-analyst-agent` correlates multi-layer host, network, and kernel syscall telemetry into grounded **MITRE ATT&CK** classifications and human-gated **NIST SP 800-61** incident response playbooks—operating **100% offline over loopback (`127.0.0.1`)** with zero cloud API calls and zero third-party Python packages.

We deliberately bound `cyber-analyst-agent` as a **Human-in-the-Loop Neuro-Symbolic Triage Agent** (`OWASP LLM06` compliant): while telemetry ingestion, cross-layer correlation, and `NIST SP 800-61` playbook synthesis execute deterministically without cloud dependencies, destructive containment commands remain strictly read-only and gated behind human analyst sign-off to prevent prompt-injection-induced Denial of Service.

It completes a four-tool defensive security suite:
1. **Layer 1 (`sec-audit-lab`):** Host configuration & privilege baseline auditing (`CSV`).
2. **Layer 2 (`net-db-sentinel`):** Governance-bounded TCP/TLS/Database drift scanning (`JSON`).
3. **Layer 3 (`runtime-watchdog`):** Linux kernel `auditd` syscall telemetry with `SHA-256` hash-chained logs (`JSON` + `.sha256`).
4. **Layer 4 (`cyber-analyst-agent` — *This Repository*):** Neuro-symbolic cross-layer correlation, prompt-injection sanitization, anti-hallucination grounding, upstream perimeter disambiguation (`pfSense` / cloud Security Groups), and unified CLI + Local Web SOC Console orchestration.

---

## Neuro-Symbolic Architecture

```mermaid
flowchart TD
    L1["Layer 1: Host Baseline CSV<br/>(sec-audit-lab)"] --> FUSE
    L2["Layer 2: Network/TLS/DB JSON<br/>(net-db-sentinel)"] --> FUSE
    L3["Layer 3: Kernel Syscall JSON + SHA-256<br/>(runtime-watchdog)"] --> FUSE
    SCAN["Native Local Host Scanner<br/>(--scan-local / POST /scan-local)"] --> FUSE

    subgraph STAGE1["Stage 1: Deterministic Telemetry Fusion (telemetry_fusion.py)"]
        FUSE["Containment (CWE-22/59), 1 MiB Cap (CWE-400),<br/>SHA-256 Verify (LLM04) & NFKC Injection/Secret Redaction (LLM01/02)"]
    end

    subgraph STAGE2["Stage 2: Loopback-Isolated SLM Inference (ai_guardrails.py)"]
        SLM["Ollama Local API (http://127.0.0.1:11434 — NIST SC-7)<br/>qwen2.5-coder:3b (T=0.1, JSON Schema)"]
        GROUND["Canary Leak Block (LLM07) &<br/>Deterministic Evidence Grounding (LLM09)"]
        SLM --> GROUND
    end

    subgraph STAGE3["Stage 3: Symbolic Governance & Playbook Engine (response_engine.py)"]
        GOV["Upstream Perimeter Override (pfSense/SG) &<br/>Clean-Baseline Invariant"]
        OUT["Deterministic Exit Codes (0/1/2/3)<br/>JSON | CWE-117 Safe CSV | NIST SP 800-61 Markdown | Local Web UI (:8080)"]
        GOV --> OUT
    end

    FUSE --> SLM
    GROUND --> GOV
```
## Local Web SOC Triage Console (`127.0.0.1:8080`)

![Neuro-Symbolic SOC Triage Console](docs/images/soc_web_console_seclab01.png)
---

## Quick Start

### 1. Install `cyber-analyst-agent` (Zero Dependencies)
```bash
git clone https://github.com/arnabhembrom/cyber-analyst-agent.git
cd cyber-analyst-agent
python3 -m pip install -e .
```

### 2. Provision the Local Ollama Model (`127.0.0.1:11434`)
```bash
ollama pull qwen2.5-coder:3b
cyber-analyst-agent --print-modelfile | ollama create cyber-analyst -f -
```

### 3. Run Headless CLI Triage (CI/CD & SIEM Mode)
```bash
# Correlate multi-layer telemetry reports from seclab01
cyber-analyst-agent \
  --audit samples/sample_audit_report.csv \
  --net samples/sample_net_report.json \
  --runtime samples/sample_runtime_summary.json \
  --runtime-sha256 samples/sample_runtime_summary.sha256 \
  --json-out triage_report.json \
  --csv-out triage_report.csv \
  --md-out incident_playbook.md

# Or run a zero-file read-only local host scan directly
cyber-analyst-agent --scan-local --md-out local_host_playbook.md
```

**Deterministic Exit Codes:**
* `0`: `INFO` (Clean baseline across all sensor layers)
* `1`: `LOW` or `MEDIUM` (Includes `[UPSTREAM PERIMETER VERIFIED]` disambiguation)
* `2`: `HIGH` or `CRITICAL` (Verified multi-stage threat or privilege escalation)
* `3`: Security guardrail violation, path traversal, SHA-256 mismatch, or malformed input

### 4. Launch the Local Web SOC Triage Console (`127.0.0.1:8080`)
```bash
cyber-analyst-agent --web --bind-host 127.0.0.1 --port 8080
```
Open `http://127.0.0.1:8080/` in your browser to upload sensor files graphically (`<input type="file">`), run a 1-click **Scan This Host & Run Triage**, review `NIST SP 800-61` analyst sign-off checkboxes, download reports, or shut down the server cleanly via the top-left **Power Off** button.

---

## Defensive Deployment Patterns & Roadmap (`v1.1.0`)
* **Scheduled SIEM / Cron Triage:** Run `cyber-analyst-agent` via `systemd` timer or `cron` on an air-gapped SOC management node ingesting signed reports from target hosts and routing Exit `2` (`CRITICAL`) alerts to PagerDuty/Slack/TheHive.
* **CI/CD Golden-Image Security Gate:** Validate hardened Ubuntu VM/container builds before deployment and fail the pipeline automatically if exit code `!= 0`.
* **Roadmap (`v1.1.0` — Near-Real-Time Event-Driven Watcher):** Add `--watch-dir` (`inotify`) daemon mode for sub-second wake-up on `runtime-watchdog` alert drops alongside optional JSON adapters for Wazuh and Falco.

---

## Verification & Documentation
* **AppSec Adversarial & Unit Test Suite (`12/12` Passing):**
  ```bash
  python3 -m unittest discover -v -s tests
  ```
* **Methodology & Threat Model:** [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md)
* **Empirical Two-VM Benchmarks & OWASP/CWE Matrix:** [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md)
* **QA & Build Verification Report (`BVT-01`–`BVT-06`):** [`docs/QA_BVT_REPORT.md`](docs/QA_BVT_REPORT.md)

---

## Author & Attribution
* **Author:** Arnab Hembrom (`@arnabhembrom`)
* **License:** [MIT License](LICENSE)
