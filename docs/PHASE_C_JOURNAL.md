# Phase C Research & Engineering Lab Journal — `cyber-analyst-agent`

## 2026-12-21 — Step 1: VirtualBox Hardware Sizing & Local `Ollama` Inference Engine Setup
* **Host & Testbed Memory Allocation (`16 GB` Physical Host):**
  * **Workstation (`192.168.56.10`):** Allocated `6144 MB` (`6 GB`) RAM + `8` vCPUs (`Intel Core Ultra 7 255H` with `AVX2` + `SHA-NI`).
  * **Target Testbed (`seclab01` — `192.168.56.20`):** Allocated `2048 MB` (`2 GB`) RAM (leaves `8 GB` headroom on physical host OS).
  * **Storage Hygiene:** Cleaned APT package cache (`sudo apt-get clean`), maintaining `~8.5–9.5 GB` free disk space on `/dev/sda3` (`75 GB` virtual disk).
* **Model Selection Rationale (`qwen2.5-coder:3b`, `Q4_K_M` 4-bit quantized, `~1.9 GB`):**
  * Selected over `7B+` models to guarantee zero swap thrashing inside `6 GB` VM RAM (`~2.2 GB` active footprint) while achieving fast CPU inference (`AVX2`) and strong deterministic `temperature=0.0` JSON schema adherence on pre-compressed (`~350-token`) multi-layer security telemetry (`sec-audit-lab` + `net-db-sentinel` + `runtime-watchdog`).
  * Selected official instruction-tuned model over uncensored variants (`Dolphin`) to preserve strict instruction-hierarchy defenses against indirect prompt injection (`OWASP LLM01`).
