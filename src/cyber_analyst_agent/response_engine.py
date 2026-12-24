"""Governance-Bounded Incident Response & Playbook Engine (OWASP LLM06 & NIST SP 800-61).

Enforces:
- OWASP LLM06 (Excessive Agency Prevention): Strictly read-only advisory output; zero
  shell execution (`subprocess`/`os.system` forbidden). Every remediation step carries
  explicit `human_approval_required=True` governance metadata.
- OWASP LLM05 / CWE-117 (Improper Output Handling): Escapes spreadsheet formula triggers
  (`=`, `+`, `-`, `@`, `\t`, `\r`) on all RFC-4180 CSV exports and escapes Markdown table
  delimiters (`|`) to prevent report structure injection.
- NIST SP 800-61 Rev. 2: Maps correlated multi-layer evidence to structured Incident
  Response phases (Detection & Analysis, Containment, Eradication & Recovery) and
  deterministic CI/CD exit codes (0 = Clean/Info, 1 = Warn/Low/Medium, 2 = High/Critical).
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from cyber_analyst_agent.ai_guardrails import ValidatedTriageResult
from cyber_analyst_agent.telemetry_fusion import FusedContext, sanitize_untrusted_text

# Deterministic exit codes aligned with sec-audit-lab, net-db-sentinel, and runtime-watchdog
EXIT_CLEAN = 0
EXIT_WARNING = 1
EXIT_CRITICAL = 2

# Deterministic NIST SP 800-61 playbook catalog for verified sensor rule/check IDs
_PLAYBOOK_CATALOG: dict[str, dict[str, str]] = {
    "FIREWALL_STATUS": {
        "phase": "Containment",
        "control": "CIS 3.5 / NIST SC-7",
        "action": "Verify upstream perimeter firewall (pfSense/cloud SG); if host is directly reachable, enable ufw default deny incoming.",
    },
    "PERMIT_ROOT_LOGIN": {
        "phase": "Eradication & Recovery",
        "control": "CIS 5.2 / NIST AC-6",
        "action": "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload sshd after verifying sudo key access.",
    },
    "ROGUE_SUID_SGID": {
        "phase": "Containment",
        "control": "CIS 6.1 / MITRE T1548.001",
        "action": "Inspect unauthorized SUID/SGID binary hashes, strip SUID bit (chmod u-s), and preserve forensic copy.",
    },
    "NET-DB-01": {
        "phase": "Containment",
        "control": "NIST SC-7 / MITRE T1190",
        "action": "Bind database listener to 127.0.0.1 or private VLAN interface and enforce TLS + SCRAM authentication.",
    },
    "RW-001": {
        "phase": "Containment",
        "control": "NIST SI-4 / MITRE T1059",
        "action": "Suspend suspicious /tmp or /dev/shm process (kill -STOP <pid>) for memory/file forensics before termination.",
    },
    "RW-002": {
        "phase": "Containment",
        "control": "NIST SI-4 / MITRE T1059.004",
        "action": "Isolate web/service account shell spawn, inspect parent process tree, and rotate compromised service credentials.",
    },
    "RW-003": {
        "phase": "Containment",
        "control": "NIST AC-6 / MITRE T1548",
        "action": "Quarantine host immediately; investigate unexpected setuid(0) privilege escalation and verify auditd hash chain.",
    },
}

@dataclass(frozen=True)
class PlaybookStep:
    """Immutable, human-approved remediation step compliant with OWASP LLM06."""

    evidence_id: str
    nist_phase: str
    control_ref: str
    recommended_command_or_step: str
    human_approval_required: bool = True

@dataclass(frozen=True)
class IncidentReport:
    """Complete governance-validated cross-layer incident report ready for CLI, Web UI, or SIEM."""

    timestamp_utc: str
    host: str
    final_severity: str
    exit_code: int
    kill_chain_stage: str
    mitre_techniques: list[str]
    verified_evidence_ids: list[str]
    correlated_summary: str
    perimeter_shield_note: str
    playbook_steps: list[PlaybookStep]
    slm_advisory_actions: list[str]
    provenance_sha256: dict[str, str]
    guardrail_notes: list[str] = field(default_factory=list)

def escape_csv_formula(value: Any) -> str:
    """Prevent spreadsheet CSV formula injection (OWASP CWE-117 / LLM05)."""
    cleaned = sanitize_untrusted_text(value, 320)
    if cleaned and cleaned[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + cleaned
    return cleaned

def escape_markdown_cell(value: Any) -> str:
    """Escape Markdown table pipes so untrusted text cannot corrupt report columns (OWASP LLM05)."""
    return sanitize_untrusted_text(value, 320).replace("|", "\\|")

def severity_to_exit_code(severity: str) -> int:
    """Map normalized severity string to deterministic CI/CD & SIEM exit code (0, 1, or 2)."""
    upper = severity.upper().strip()
    if upper in {"CRITICAL", "HIGH"}:
        return EXIT_CRITICAL
    if upper in {"MEDIUM", "LOW"}:
        return EXIT_WARNING
    return EXIT_CLEAN

def build_incident_report(ctx: FusedContext, triage: ValidatedTriageResult) -> IncidentReport:
    """Combine verified SLM triage with symbolic NIST SP 800-61 playbooks and perimeter governance."""
    audit_issues = ctx.audit_summary.get("findings", [])
    net_issues = ctx.network_summary.get("findings", [])
    rt_alerts = ctx.runtime_summary.get("alerts", [])

    final_severity = triage.severity
    final_summary = triage.correlated_summary
    perimeter_note = "Standard multi-layer evaluation applied."
    guardrail_notes = list(triage.grounding_warnings)

    # Symbolic Clean-Baseline Invariant: zero issues across all 3 layers always maps to INFO (exit 0)
    if len(audit_issues) == 0 and len(net_issues) == 0 and len(rt_alerts) == 0:
        final_severity = "INFO"
        perimeter_note = "CLEAN_BASELINE: Zero non-passing findings across host, network, and runtime layers."
        final_summary = f"[CLEAN BASELINE] {final_summary}"
    else:
        # Symbolic Perimeter Governance Override: if ONLY Layer 1 FIREWALL_STATUS failed while Layer 2
        # confirms 0 externally exposed ports and Layer 3 confirms 0 runtime alerts, avoid false-positive
        # CRITICAL escalation (e.g., server shielded upstream by pfSense or cloud security groups).
        only_firewall_issue = (
            len(audit_issues) == 1
            and audit_issues[0].get("id") == "FIREWALL_STATUS"
            and len(net_issues) == 0
            and len(rt_alerts) == 0
        )
        if only_firewall_issue:
            final_severity = "LOW"
            perimeter_note = (
                "UPSTREAM_PERIMETER_VERIFIED: Local firewall inactive in Layer 1, but Layer 2 confirms "
                "zero externally exposed ports and Layer 3 confirms zero runtime alerts."
            )
            final_summary = f"[UPSTREAM PERIMETER VERIFIED] {final_summary}"
            guardrail_notes.append("Symbolic perimeter override prevented false-positive escalation.")

    # Map verified evidence IDs to deterministic NIST SP 800-61 human-approved playbook steps (LLM06)
    playbook_steps: list[PlaybookStep] = []
    seen_ids: set[str] = set()
    candidate_ids = (
        list(triage.evidence_ids)
        + [item.get("id", "") for item in audit_issues + net_issues]
        + [alert.get("rule", "") for alert in rt_alerts]
    )

    for ev_id in candidate_ids:
        clean_id = sanitize_untrusted_text(ev_id, 48)
        if not clean_id or clean_id in seen_ids:
            continue
        seen_ids.add(clean_id)
        if clean_id in _PLAYBOOK_CATALOG:
            entry = _PLAYBOOK_CATALOG[clean_id]
            playbook_steps.append(
                PlaybookStep(
                    evidence_id=clean_id,
                    nist_phase=entry["phase"],
                    control_ref=entry["control"],
                    recommended_command_or_step=entry["action"],
                    human_approval_required=True,
                )
            )
        else:
            playbook_steps.append(
                PlaybookStep(
                    evidence_id=clean_id,
                    nist_phase="Detection & Analysis",
                    control_ref="NIST SP 800-61",
                    recommended_command_or_step=f"Audit finding {clean_id} against host baseline and verify change ticket.",
                    human_approval_required=True,
                )
            )

    return IncidentReport(
        timestamp_utc=datetime.now(timezone.utc).isoformat(),
        host=ctx.host,
        final_severity=final_severity,
        exit_code=severity_to_exit_code(final_severity),
        kill_chain_stage=triage.kill_chain_stage,
        mitre_techniques=list(triage.mitre_techniques),
        verified_evidence_ids=sorted(seen_ids),
        correlated_summary=final_summary,
        perimeter_shield_note=perimeter_note,
        playbook_steps=playbook_steps,
        slm_advisory_actions=list(triage.recommended_actions),
        provenance_sha256=dict(ctx.provenance_sha256),
        guardrail_notes=guardrail_notes,
    )

def render_report_json(report: IncidentReport) -> str:
    """Serialize IncidentReport to deterministic, pretty-printed JSON."""
    payload = {
        "timestamp_utc": report.timestamp_utc,
        "host": report.host,
        "final_severity": report.final_severity,
        "exit_code": report.exit_code,
        "kill_chain_stage": report.kill_chain_stage,
        "mitre_techniques": report.mitre_techniques,
        "verified_evidence_ids": report.verified_evidence_ids,
        "correlated_summary": report.correlated_summary,
        "perimeter_shield_note": report.perimeter_shield_note,
        "playbook_steps": [
            {
                "evidence_id": step.evidence_id,
                "nist_phase": step.nist_phase,
                "control_ref": step.control_ref,
                "recommended_action": step.recommended_command_or_step,
                "human_approval_required": step.human_approval_required,
            }
            for step in report.playbook_steps
        ],
        "slm_advisory_actions": report.slm_advisory_actions,
        "provenance_sha256": report.provenance_sha256,
        "guardrail_notes": report.guardrail_notes,
    }
    return json.dumps(payload, indent=2, ensure_ascii=True)

def render_report_csv(report: IncidentReport) -> str:
    """Serialize IncidentReport to RFC-4180 CSV with CWE-117 formula-injection escaping."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "Timestamp_UTC",
            "Host",
            "Severity",
            "Exit_Code",
            "Kill_Chain_Stage",
            "MITRE_Techniques",
            "Evidence_IDs",
            "Correlated_Summary",
            "Perimeter_Note",
            "Human_Approval_Required",
        ]
    )
    writer.writerow(
        [
            escape_csv_formula(report.timestamp_utc),
            escape_csv_formula(report.host),
            escape_csv_formula(report.final_severity),
            report.exit_code,
            escape_csv_formula(report.kill_chain_stage),
            escape_csv_formula(";".join(report.mitre_techniques)),
            escape_csv_formula(";".join(report.verified_evidence_ids)),
            escape_csv_formula(report.correlated_summary),
            escape_csv_formula(report.perimeter_shield_note),
            "TRUE",
        ]
    )
    return buf.getvalue()

def render_report_markdown(report: IncidentReport) -> str:
    """Serialize IncidentReport to clean Markdown for human analyst sign-off (NIST SP 800-61)."""
    lines = [
        f"# Neuro-Symbolic Incident Triage Report — `{report.host}`",
        "",
        f"- **Timestamp (UTC):** `{report.timestamp_utc}`",
        f"- **Final Severity:** `{report.final_severity}` (Exit Code: `{report.exit_code}`)",
        f"- **Kill-Chain Stage:** `{report.kill_chain_stage}`",
        f"- **MITRE ATT&CK Techniques:** `{', '.join(report.mitre_techniques) or 'None mapped'}`",
        f"- **Verified Evidence IDs:** `{', '.join(report.verified_evidence_ids) or 'None'}`",
        f"- **Perimeter Governance Note:** {report.perimeter_shield_note}",
        "",
        "## Correlated Analyst Summary",
        report.correlated_summary,
        "",
        "## NIST SP 800-61 Playbook Steps (Human Approval Required — OWASP LLM06)",
        "| Evidence ID | NIST IR Phase | Control Ref | Recommended Action | Approval Required |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ]
    for step in report.playbook_steps:
        lines.append(
            f"| `{escape_markdown_cell(step.evidence_id)}` | {escape_markdown_cell(step.nist_phase)} | "
            f"`{escape_markdown_cell(step.control_ref)}` | "
            f"{escape_markdown_cell(step.recommended_command_or_step)} | `{step.human_approval_required}` |"
        )
    lines.extend(["", "## Telemetry Cryptographic Provenance (`SHA-256`)"])
    for layer, digest in report.provenance_sha256.items():
        lines.append(f"- **`{escape_markdown_cell(layer)}`:** `{escape_markdown_cell(digest)}`")
    return "\n".join(lines) + "\n"
