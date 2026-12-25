# Security Policy & Threat Model (`NIST SP 800-218 SSDF` / `OWASP LLM01–LLM10`)

## Supported Versions
| Version | Security Support |
| :--- | :--- |
| `1.0.x` | Supported |

## Architectural Security Guarantees
1. **Air-Gapped Loopback Execution (`NIST SC-7` / `OWASP LLM03`):** Both the Ollama inference client (`127.0.0.1:11434`) and optional Local Web Dashboard (`127.0.0.1:8080`) enforce strict loopback binding with HTTP redirect blocking (`anti-SSRF`).
2. **Untrusted Telemetry Isolation (`OWASP LLM01`, `LLM02`, `LLM04`, `LLM10`):** Sensor inputs are bounded (`<= 1 MiB`), verified via constant-time `SHA-256` sidecars (`hmac.compare_digest`), scrubbed of secrets/credentials, stripped of prompt-injection delimiters, and sandboxed inside `<sensor_telemetry>` XML tags.
3. **Hallucination & Excessive Agency Defenses (`OWASP LLM06`, `LLM07`, `LLM09`):** All cited `evidence_ids` are cross-checked against ground-truth sensor inputs; zero shell execution primitives (`subprocess` / `os.system`) exist in the codebase.

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories (`@notdisclose`) rather than opening public issues with exploit payloads.
