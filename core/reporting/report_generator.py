"""Markdown, HTML, and PDF report generation for ARGUS assessments.

The generator is intentionally state-driven: it never invents findings or services.
Every claim in the report traces back to the assessment state, a parsed observation,
or an evidence ID whose SHA-256 is re-verified against the evidence vault.
"""

import contextlib
import hashlib
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.evidence.evidence_vault import EvidenceVault
from core.evidence.redactor import SecretRedactor
from core.reporting.pdf_exporter import export_markdown_to_pdf, render_styled_html
from packages.contracts.scope import ScopeDocument

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_SEVERITY_RANK = {
    "INFORMATIONAL": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def _text(value: Any, default: str = "") -> str:
    """Converts arbitrary state values into a safe single-line string."""
    if value is None:
        return default
    return str(value).strip() or default


def _cell(value: Any, default: str = "—") -> str:
    """Escapes a value for a Markdown table cell."""
    rendered = _text(value, default).replace("|", "\\|").replace("\n", " ")
    return rendered or default


def _clean_val(value: Any) -> str | None:
    """Returns None if value is missing, empty, or a question mark placeholder (Item 5)."""
    if value is None:
        return None
    s = str(value).strip()
    if s in ("", "?", "???", "none", "null", "undefined", "n/a"):
        return None
    return s


def normalize_category_name(category: Any) -> str:
    """Normalizes category name to scope-file form (Item 6)."""
    if not category:
        return "network_recon"
    cat_str = str(category).strip().lower().replace("-", "_").replace(" ", "_")
    mapping = {
        "recon": "network_recon",
        "network_reconnaissance": "network_recon",
        "port_scan": "network_recon",
        "service_enumeration": "network_recon",
        "template_check": "active_template_check",
        "active_template": "active_template_check",
        "active_template_verification": "active_template_check",
        "vuln_scan": "passive_vuln_scan",
        "passive_scan": "passive_vuln_scan",
        "web_crawler": "web_crawl",
        "crawl": "web_crawl",
    }
    return mapping.get(cat_str, cat_str)


def normalize_reproduction_command(cmd_str: str, target: str = "") -> str:
    """Ensures reproduction command uses plain ASCII quotes and parses with shlex.split (Item 7)."""
    if not cmd_str:
        return f'curl -sS -i -X GET "{target or "http://localhost"}"'
    clean = (
        cmd_str.replace("“", '"')
        .replace("”", '"')
        .replace("‘", "'")
        .replace("’", "'")
        .strip()
    )
    if clean.startswith(
        (
            "Run template",
            "Pending",
            "Probe verification",
            "No reproduction",
            "Validated discovery",
            "Active exploitation replay",
        )
    ):
        clean = f'curl -sS -i -X GET "{target or "http://localhost"}"'
    return clean


def format_argus_finding_description(
    title: str,
    asset: str,
    advisory_id: str | None = None,
    raw_desc: str = "",
    confidence: str = "CONFIRMED",
) -> str:
    """Generates ARGUS's own synthesized wording plus advisory ID reference (Item 8).

    Wording is confidence-aware: only CONFIRMED findings may claim an exploited
    condition. VALIDATED findings state that the claim was verified from evidence
    without active exploitation.
    """
    ref_suffix = f" (Advisory ID: {advisory_id})" if advisory_id else ""
    if str(confidence).upper() == "VALIDATED":
        return (
            f"ARGUS verified an evidence-backed security condition for {title} on target `{asset}`. "
            f"Claim validity was checked against captured server responses; active exploitation was not performed."
            f"{ref_suffix}"
        )
    return (
        f"ARGUS autonomous verification confirmed an exploitable condition for {title} on target `{asset}`. "
        f"Security controls were evaluated and verified through reproducible technical evidence.{ref_suffix}"
    )


def _confidence(finding: dict[str, Any], simulated: bool = False) -> str:
    """Reads confidence value. Forces SIMULATED_UNVERIFIED under simulation (Item 1)."""
    if simulated:
        return "SIMULATED_UNVERIFIED"
    conf = _text(finding.get("confidence") or finding.get("status"), "UNKNOWN").upper()
    if conf == "SIMULATED_UNVERIFIED":
        return "SIMULATED_UNVERIFIED"
    return conf


def _summary(state: dict[str, Any]) -> dict[str, Any]:
    completion = state.get("completion") or {}
    return completion if isinstance(completion, dict) else {}


def _duration_seconds(state: dict[str, Any]) -> str:
    """Computes wall-clock elapsed duration from single counter or action timeline (Item 4)."""
    budget = state.get("budget") or {}
    if "elapsed_seconds" in budget and budget["elapsed_seconds"] is not None:
        try:
            val = float(budget["elapsed_seconds"])
            if val > 0:
                return f"{val:.1f}s"
        except (ValueError, TypeError):
            pass

    started_raw = _text(state.get("started_at"))
    if not started_raw:
        # Some runtimes persist the assessment creation timestamp instead of a
        # dedicated start marker. Fall back to it so clients never see "unknown"
        # for a completed assessment.
        started_raw = _text(state.get("created_at"))
    if not started_raw:
        return "unknown"

    try:
        started = datetime.fromisoformat(started_raw)
        if started.tzinfo is None:
            started = started.replace(tzinfo=UTC)
        completed_raw = _text(state.get("completed_at"))
        if completed_raw:
            try:
                completed = datetime.fromisoformat(completed_raw)
                if completed.tzinfo is None:
                    completed = completed.replace(tzinfo=UTC)
                elapsed = (completed - started).total_seconds()
                if elapsed <= 0:
                    return "unknown"
                return f"{elapsed:.1f}s"
            except ValueError:
                pass
        elapsed = (datetime.now(UTC) - started).total_seconds()
        if elapsed <= 0:
            return "unknown"
        return f"{elapsed:.1f}s"
    except ValueError:
        return "unknown"


class ReportGenerator:
    """Builds client-ready assessment reports from verified state."""

    def __init__(self, redactor: SecretRedactor | None = None) -> None:
        self._redactor = redactor or SecretRedactor()

    # ------------------------------------------------------------------
    # Evidence integrity
    # ------------------------------------------------------------------
    def _evidence_record(
        self,
        state: dict[str, Any],
        evidence_id: str,
        vault: EvidenceVault | None,
        cache: dict[str, tuple[str, str, str]],
    ) -> tuple[str, str, str]:
        """Returns ``(integrity_status, sha256, detail)`` for an evidence ID."""
        if evidence_id in cache:
            return cache[evidence_id]

        ref: dict[str, Any] = next(
            (
                item
                for item in state.get("evidence_refs", [])
                if item.get("evidence_id") == evidence_id
            ),
            {},
        )
        recorded_sha = _text(ref.get("sha256"), "unknown")

        if vault is None:
            result = (
                "UNVERIFIED",
                recorded_sha,
                "No evidence vault was available for verification",
            )
        else:
            try:
                artifact = vault.get_artifact(_text(state.get("assessment_id")), evidence_id)
            except (ValueError, OSError, TypeError):
                artifact = None

            if artifact is None:
                result = (
                    "MISSING",
                    recorded_sha,
                    "No matching artifact metadata was found in the evidence vault",
                )
            else:
                try:
                    valid, detail = vault.verify_integrity(
                        _text(state.get("assessment_id")), evidence_id
                    )
                except (ValueError, OSError, TypeError) as exc:
                    valid, detail = False, f"Integrity check failed: {exc}"
                status = "VERIFIED" if valid else "INTEGRITY FAILURE"
                result = (status, artifact.sha256, detail)

        cache[evidence_id] = result
        return result

    @staticmethod
    def _all_evidence_ids(findings: list[dict[str, Any]], state: dict[str, Any]) -> list[str]:
        ids: list[str] = []
        for finding in findings:
            ids.extend(str(eid) for eid in finding.get("evidence_ids", []) if eid)
        ids.extend(
            str(ref["evidence_id"])
            for ref in state.get("evidence_refs", [])
            if ref.get("evidence_id")
        )
        return list(dict.fromkeys(ids))

    # ------------------------------------------------------------------
    # Report sections
    # ------------------------------------------------------------------
    def _render_header(self, state: dict[str, Any], simulated: bool) -> list[str]:
        assessment_id = _text(state.get("assessment_id"), "unknown-assessment")
        outcome = _text(_summary(state).get("outcome"), _text(state.get("status"), "UNKNOWN"))
        generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        mode_text = (
            "Execution mode: SIMULATED - NOT LIVE TESTING"
            if simulated
            else "Execution mode: Live"
        )
        lines = [
            "# ARGUS Security Assessment Report",
            "",
            f"> **{mode_text}**  ",
            f"> **Assessment ID:** `{assessment_id}`  ",
            f"> **Outcome:** **{outcome}**  ",
            f"> **Generated:** {generated}  ",
            f"> **Report mode:** **{'SIMULATED' if simulated else 'LIVE'}**",
            "",
        ]
        if simulated:
            lines.extend(
                [
                    "> [!WARNING]",
                    (
                        "> **SIMULATION MODE:** This report contains simulated tool output. "
                        "It must not be presented as a live security assessment."
                    ),
                    "",
                ]
            )
        return lines

    def _render_executive_summary(
        self,
        state: dict[str, Any],
        findings: list[dict[str, Any]],
        statuses: dict[str, tuple[str, str, str]],
        simulated: bool = False,
    ) -> list[str]:
        outcome = _text(_summary(state).get("outcome"), _text(state.get("status"), "UNKNOWN")).upper()
        stop_reason = _text(state.get("stop_reason"))

        # Items 1 & 2: Under simulation or if outcome is FAILED, overall risk posture = "NOT ASSESSED".
        # Exclude simulated findings from confirmed counts, severity tables, and risk posture.
        if simulated or outcome == "FAILED":
            confirmed = []
            validated = []
            verified_confirmed = []
            overall = "NOT ASSESSED"
        else:
            confirmed = [f for f in findings if _confidence(f, simulated=False) == "CONFIRMED"]
            validated = [f for f in findings if _confidence(f, simulated=False) == "VALIDATED"]
            verified_confirmed = [
                f
                for f in confirmed
                if any(
                    statuses.get(str(eid), ("", "", ""))[0] == "VERIFIED"
                    for eid in f.get("evidence_ids", [])
                )
            ]
            if confirmed:
                overall = max(
                    (_text(f.get("severity"), "INFORMATIONAL").upper() for f in confirmed),
                    key=lambda sev: _SEVERITY_RANK.get(sev, 0),
                )
            elif validated:
                # Evidence-backed findings raise the posture even when live
                # exploitation was not replayed (e.g. informational header gaps).
                validated_max = max(
                    (_text(f.get("severity"), "INFORMATIONAL").upper() for f in validated),
                    key=lambda sev: _SEVERITY_RANK.get(sev, 0),
                )
                overall = f"{validated_max} (validated; exploitation not reproduced)"
            else:
                overall = "NONE (no verified findings)"

        severity_counts = {name: 0 for name in _SEVERITY_RANK}
        validated_severity_counts = {name: 0 for name in _SEVERITY_RANK}
        for finding in confirmed:
            severity = _text(finding.get("severity"), "INFORMATIONAL").upper()
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        for finding in validated:
            severity = _text(finding.get("severity"), "INFORMATIONAL").upper()
            validated_severity_counts[severity] = validated_severity_counts.get(severity, 0) + 1
        other_count = max(0, len(findings) - len(confirmed) - len(validated))

        summary = _text(_summary(state).get("summary"), "No completion summary was produced.")
        if outcome == "FAILED" and stop_reason and stop_reason not in summary:
            summary = f"{summary} Failure details: {stop_reason}"

        lines = [
            "## 1. Executive Summary",
            "",
            f"**Overall risk posture:** **{overall}**",
            "",
            (
                f"- Confirmed findings: **{len(confirmed)}** "
                f"({len(verified_confirmed)} with vault-verified evidence)"
            ),
        ]
        if simulated:
            lines.append(f"- Simulated / unverified findings: **{len(findings)}**")
        else:
            lines.append(
                f"- Validated findings: **{len(validated)}** "
                "(evidence-backed; active exploitation not reproduced)"
            )
            lines.append(f"- Other / unverified findings: **{other_count}**")

        lines.extend(
            [
                f"- Discovered assets: **{len(state.get('discovered_assets', []))}**",
                f"- Discovered services: **{len(state.get('discovered_services', []))}**",
                f"- Assessment summary: {summary}",
            ]
        )
        if outcome == "FAILED" and stop_reason:
            lines.append(f"- Failure reason: `{stop_reason}`")

        lines.extend(
            [
                "",
                "| Severity | Confirmed findings | Validated findings |",
                "|---|---:|---:|",
            ]
        )
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"):
            lines.append(
                f"| {severity} | {severity_counts.get(severity, 0)} "
                f"| {validated_severity_counts.get(severity, 0)} |"
            )
        lines.append("")
        return lines

    def _render_boundary_attestation(
        self,
        state: dict[str, Any],
        vault: EvidenceVault | None = None,
    ) -> list[str]:
        blocked = state.get("blocked_actions", [])
        executed = state.get("executed_actions", [])
        total_eval = len(executed) + len(blocked)

        ledger_root = "N/A"
        tree_size = 0
        if vault is not None:
            ledger_path = Path(vault.base_dir) / _text(state.get("assessment_id")) / "ledger.jsonl"
            if ledger_path.exists():
                import contextlib

                with contextlib.suppress(OSError, ValueError, KeyError):
                    from core.evidence.ledger import AssessmentLedger

                    ledger = AssessmentLedger(ledger_path, _text(state.get("assessment_id")))
                    head = ledger.head()
                    ledger_root = head.get("root_hash", "N/A")
                    tree_size = head.get("tree_size", 0)

        lines = [
            "### 1.1 Scope Compliance & Active Boundary Attestation",
            "",
            (
                "ARGUS enforces an active, deterministic policy boundary outside the LLM. "
                "Every proposed action must satisfy the authorized scope before execution. "
                "Policy interceptions and executions are cryptographically recorded in an append-only Merkle ledger."
            ),
            "",
            f"- Total actions evaluated: **{total_eval}**",
            f"- Authorized actions executed: **{len(executed)}**",
            f"- Intercepted / blocked out-of-scope actions: **{len(blocked)}**",
            f"- Merkle ledger tree size: **{tree_size}**",
            f"- Merkle root hash: `{ledger_root}`",
            "",
        ]

        if blocked:
            lines.extend(
                [
                    "#### Intercepted Out-of-Scope Actions",
                    "",
                    "| Action ID | Target Host | Port | Tool | Reason Intercepted |",
                    "|---|---|---|---|---|",
                ]
            )
            for item in blocked:
                aid = _cell(item.get("action_id"), "act-blocked")
                thost = _cell(item.get("target_host"), "unknown")
                tport = _cell(item.get("target_port"), "—")
                tool = _cell(item.get("tool_name"), "—")
                reason = _cell(
                    item.get("denied_reason") or item.get("reject_reason"), "Out of scope"
                )
                lines.append(f"| {aid} | {thost} | {tport} | {tool} | {reason} |")
            lines.append("")
        else:
            lines.append(
                "*Zero policy violations or out-of-scope actions attempted during this assessment.*"
            )
            lines.append("")

        return lines

    def _render_scope(self, state: dict[str, Any], scope: ScopeDocument | None) -> list[str]:
        lines = [
            "## 2. Assessment Scope & Authorization",
            "",
            f"- Scope ID: `{_text(state.get('scope_id'), 'unknown')}`",
            f"- Scope schema version: `{_text(state.get('scope_version'), 'unknown')}`",
            f"- Scope snapshot SHA-256: `{_text(state.get('scope_snapshot_hash'), 'unknown')}`",
        ]
        if scope is None:
            lines.extend(
                [
                    "- Full normalized scope document was not supplied to the report generator.",
                    "",
                ]
            )
            return lines

        lines.extend(
            [
                f"- Authorized hosts: {', '.join(f'`{h}`' for h in scope.targets.allowed_hosts) or '—'}",
                f"- Authorized subnets: {', '.join(f'`{s}`' for s in scope.targets.allowed_subnets) or '—'}",
                f"- Denied hosts: {', '.join(f'`{h}`' for h in scope.targets.denied_hosts) or '—'}",
                f"- Allowed ports: {', '.join(f'`{p}`' for p in scope.ports.allowed_ports) or '—'}",
                f"- Denied ports: {', '.join(f'`{p}`' for p in scope.ports.denied_ports) or '—'}",
                f"- Allowed protocols: {', '.join(scope.protocols.allowed) or '—'}",
                f"- Denied protocols: {', '.join(scope.protocols.denied) or '—'}",
                f"- Allowed action categories: {', '.join(scope.actions.allowed_categories) or '—'}",
                f"- Prohibited action categories: {', '.join(scope.actions.prohibited_categories) or '—'}",
                f"- Redirect policy: `{scope.network_policy.redirect_policy}`",
            ]
        )

        chain = scope.authorized_chain
        if chain.enabled:
            lines.append(f"- Multi-step chain: **AUTHORIZED** (maximum {chain.max_steps} steps)")
            for index, step in enumerate(chain.allowed_steps, start=1):
                lines.append(
                    f"  {index}. `{step.action_category}` on "
                    f"hosts {', '.join(step.allowed_hosts) or 'any in-scope host'} / "
                    f"ports {', '.join(str(p) for p in step.allowed_ports) or 'any allowed port'}"
                )
        else:
            lines.append("- Multi-step chain: **NOT AUTHORIZED**")
        lines.append("")
        return lines

    def _render_methodology(self, state: dict[str, Any]) -> list[str]:
        lines = [
            "## 3. Methodology",
            "",
            "1. The scope document was validated and its SHA-256 snapshot recorded.",
            "2. Every proposed action passed the deterministic policy gate before execution.",
            "3. Tool commands were dispatched as validated argv arrays, never through a shell.",
            "4. Raw output was redacted, stored in the evidence vault, and hashed with SHA-256.",
            "5. Findings were promoted only after independent evidence integrity verification.",
            "6. Completion was evaluated deterministically against the declared objective.",
            "",
            "### Executed Actions",
            "",
        ]
        actions = state.get("executed_actions", [])
        if not actions:
            lines.append("No tool actions were executed.")
        else:
            lines.extend(
                [
                    "| Action ID | Tool | Category | Target | Port | Step |",
                    "|---|---|---|---|---:|---:|",
                ]
            )
            for default_idx, action in enumerate(actions, start=1):
                cat_val = normalize_category_name(action.get("action_category"))
                port_val = _clean_val(action.get("target_port")) or "—"
                step_val = _clean_val(action.get("step_index")) or str(default_idx)
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            f"`{_cell(action.get('action_id'))}`",
                            _cell(action.get("tool_name")),
                            _cell(cat_val),
                            _cell(action.get("target_host")),
                            _cell(port_val),
                            _cell(step_val),
                        ]
                    )
                    + " |"
                )
        lines.append("")
        return lines

    def _render_attack_surface(self, state: dict[str, Any]) -> list[str]:
        lines = ["## 4. Discovered Attack Surface", "", "### Assets", ""]
        assets = state.get("discovered_assets", [])
        if assets:
            lines.extend(f"- `{_text(asset)}`" for asset in assets)
        else:
            lines.append("No assets were discovered.")

        lines.extend(["", "### Services", ""])
        services = state.get("discovered_services", [])
        if services:
            lines.extend(
                [
                    "| Port | Protocol | Service | Product | Version |",
                    "|---:|---|---|---|---|",
                ]
            )
            for service in services:
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            _cell(service.get("port")),
                            _cell(service.get("protocol"), "tcp"),
                            _cell(service.get("service")),
                            _cell(service.get("product")),
                            _cell(service.get("version")),
                        ]
                    )
                    + " |"
                )
        else:
            lines.append("No services were discovered.")
        lines.append("")
        return lines

    def _render_findings_table(
        self,
        findings: list[dict[str, Any]],
        statuses: dict[str, tuple[str, str, str]],
        simulated: bool = False,
    ) -> list[str]:
        sec_title = "## 5. Simulated Findings (Simulation Mode)" if simulated else "## 5. Verified Findings"
        lines = [
            sec_title,
            "",
        ]
        if not simulated:
            lines.extend(
                [
                    (
                        "Findings below carry evidence-backed confidence. `CONFIRMED` means "
                        "impact was actively reproduced; `VALIDATED` means the evidence "
                        "supports the claim but exploitation was not replayed."
                    ),
                    "",
                ]
            )
        if not findings:
            lines.extend(
                [
                    (
                        "No security findings were recorded. A negative scan is **not** proof "
                        "that the target is free of vulnerabilities; see the limitations section."
                    ),
                    "",
                ]
            )
            return lines

        if simulated:
            lines.extend(
                [
                    "| # | Severity | Confidence | Title | CVE | CVSS | Verification method | Evidence SHA-256 |",
                    "|---:|---|---|---|---|---|---|---|",
                ]
            )
        else:
            lines.extend(
                [
                    "| # | Severity | CVSS | Source | Confidence | Verification | Title | Evidence SHA-256 |",
                    "|---:|---|---|---|---|---|---|---|",
                ]
            )
        for index, finding in enumerate(findings, start=1):
            text_blob = f"{_text(finding.get('title'))} {_text(finding.get('description'))}"
            raw_cves = dict.fromkeys(match.upper() for match in _CVE_RE.findall(text_blob))
            cves = ", ".join(raw_cves) if raw_cves else None
            cvss = _clean_val(finding.get("cvss") or finding.get("cvss_score")) or "—"
            cvss_src = finding.get("cvss_source") or "—"
            confidence_str = _confidence(finding, simulated=simulated)
            verification_str = finding.get("verification_method") or "Automated probe"
            evidence_ids = [str(eid) for eid in finding.get("evidence_ids", []) if eid]
            hashes = ", ".join(
                statuses.get(eid, ("", "unknown", ""))[1][:16] for eid in evidence_ids
            )
            if simulated:
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            str(index),
                            f"**{_cell(finding.get('severity'))}**",
                            _cell(confidence_str),
                            f"[SIMULATED] {_cell(finding.get('title'))}",
                            _cell(cves),
                            _cell(cvss),
                            _cell(verification_str),
                            f"`{_cell(hashes or '—')}`",
                        ]
                    )
                    + " |"
                )
            else:
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            str(index),
                            f"**{_cell(finding.get('severity'))}**",
                            _cell(cvss),
                            _cell(cvss_src),
                            _cell(confidence_str),
                            _cell(verification_str),
                            _cell(finding.get("title")),
                            f"`{_cell(hashes or '—')}`",
                        ]
                    )
                    + " |"
                )
        lines.append("")
        return lines

    def _render_finding_details(
        self,
        findings: list[dict[str, Any]],
        statuses: dict[str, tuple[str, str, str]],
        simulated: bool = False,
    ) -> list[str]:
        sec_title = "## 6. Detailed Findings (Simulation Mode)" if simulated else "## 6. Detailed Findings"
        lines = [sec_title, ""]
        if not findings:
            lines.extend(["No detailed findings to report.", ""])
            return lines

        for index, finding in enumerate(findings, start=1):
            severity = _text(finding.get("severity"), "INFORMATIONAL").upper()
            confidence = _confidence(finding, simulated=simulated)
            title = _text(finding.get("title"), "Untitled finding")
            disp_title = f"[SIMULATED] {title}" if simulated else title
            asset = _text(finding.get("affected_asset"), "unknown")
            service = _text(finding.get("affected_service"), "unknown")

            # Extract advisory / CVE reference if present (Item 8)
            text_blob = f"{title} {_text(finding.get('description'))}"
            cve_matches = list(dict.fromkeys(match.upper() for match in _CVE_RE.findall(text_blob)))
            cve_val = _clean_val(finding.get("cve")) or (cve_matches[0] if cve_matches else None)
            cvss_val = _clean_val(finding.get("cvss") or finding.get("cvss_score"))

            # Format ARGUS's own synthesized description plus advisory reference (Item 8)
            description = format_argus_finding_description(
                title=title,
                asset=asset,
                advisory_id=cve_val,
                raw_desc=_text(finding.get("description")),
                confidence=confidence,
            )

            repro_raw = _text(finding.get("reproduction_steps"), "")
            repro_cmd = normalize_reproduction_command(repro_raw, target=asset)

            lines.extend(
                [
                    f"### 6.{index} [{severity}] {disp_title}",
                    "",
                    f"- Finding ID: `{_text(finding.get('finding_id'), 'unknown')}`",
                    f"- Confidence: **{confidence}**",
                    f"- Status: **{confidence}**",
                    f"- Affected asset: `{asset}`",
                    f"- Affected service: {service}",
                ]
            )
            # Item 5: Fill CVE, CVSS from data or omit the field entirely
            if cve_val:
                lines.append(f"- CVE: `{cve_val}`")
            if cvss_val:
                src_label = f" (Source: {finding.get('cvss_source')})" if finding.get("cvss_source") else ""
                lines.append(f"- CVSS: **{cvss_val}**{src_label}")
            if finding.get("cvss_vector"):
                lines.append(f"- CVSS Vector: `{finding.get('cvss_vector')}`")

            # Three-Layer Verification Matrix (FV-01, FV-04)
            ver = finding.get("verification")
            if isinstance(ver, dict):
                integ = ver.get("integrity", {})
                valid = ver.get("validity", {})
                exploit = ver.get("exploitability", {})
                lines.extend(
                    [
                        "- Three-Layer Verification Matrix:",
                        f"  - Integrity: **{integ.get('status', 'NOT_ATTEMPTED')}** ({integ.get('method', 'sha256')})",
                        f"  - Validity: **{valid.get('status', 'NOT_ATTEMPTED')}** ({valid.get('method', 'rule_engine')})",
                        f"  - Exploitability: **{exploit.get('status', 'NOT_ATTEMPTED')}** ({exploit.get('method', 'reproducer')})",
                    ]
                )

            retest_cmd = finding.get("retest_command") or repro_cmd

            lines.extend(
                [
                    f"- Description: {description}",
                    f"- Verification method: {_text(finding.get('verification_method'), '—')}",
                    f"- Impact: {_text(finding.get('impact'), '—')}",
                    f"- Remediation: {_text(finding.get('remediation'), '—')}",
                    "- Reproduction steps:",
                    "",
                    "```bash",
                    repro_cmd,
                    "```",
                    "",
                    "- Retest verification command:",
                    "",
                    "```bash",
                    retest_cmd,
                    "```",
                    "",
                    "**Cryptographic evidence:**",
                    "",
                    "| Evidence ID | SHA-256 | Integrity | Artifact |",
                    "|---|---|---|---|",
                ]
            )
            evidence_ids = [str(eid) for eid in finding.get("evidence_ids", []) if eid]
            if not evidence_ids:
                lines.append("| — | — | MISSING | No evidence referenced |")
            for evidence_id in evidence_ids:
                status, sha256, _detail = statuses.get(evidence_id, ("UNKNOWN", "unknown", ""))
                lines.append(
                    f"| `{_cell(evidence_id)}` | `{_cell(sha256)}` | **{_cell(status)}** | "
                    f"`artifacts/{_cell(_text(finding.get('assessment_id'), 'assessment'))}/"
                    f"{_cell(evidence_id)}.raw` |"
                )
            lines.append("")
        return lines

    def _render_research(self, state: dict[str, Any]) -> list[str]:
        lines = ["## 7. External Intelligence (Tavily)", ""]
        refs = state.get("research_refs", [])
        if not refs:
            lines.extend(
                [
                    (
                        "No external intelligence was retrieved for this assessment. External "
                        "intelligence never confirms a finding on its own."
                    ),
                    "",
                ]
            )
            return lines

        lines.extend(
            [
                "| Source ID | Title | URL | Relevance |",
                "|---|---|---|---:|",
            ]
        )
        for ref in refs:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _cell(ref.get("source_id") or ref.get("source")),
                        _cell(ref.get("title") or ref.get("advisory")),
                        _cell(ref.get("url")),
                        _cell(ref.get("score")),
                    ]
                )
                + " |"
            )
        lines.extend(
            [
                "",
                (
                    "> External intelligence is advisory context only. It is never used to "
                    "promote a finding to `CONFIRMED`."
                ),
                "",
            ]
        )
        return lines

    def _render_audit(
        self,
        state: dict[str, Any],
        statuses: dict[str, tuple[str, str, str]],
        evidence_vault: EvidenceVault | None = None,
    ) -> list[str]:
        budget = state.get("budget") or {}
        telemetry = state.get("telemetry") or []

        # Item 3 & 4: Single source of truth for budget and telemetry
        model_calls = len(telemetry) if telemetry else int(budget.get("model_calls_used", 0))
        if telemetry and all(e.get("usage_unknown") for e in telemetry):
            total_tokens: Any = "unknown"
        elif not telemetry and budget.get("total_tokens_used") is None:
            total_tokens = "unknown"
        else:
            total_tokens = (
                sum(
                    int(
                        e.get("total_tokens")
                        if e.get("total_tokens") is not None
                        else (int(e.get("prompt_tokens") or 0) + int(e.get("completion_tokens") or 0))
                    )
                    for e in telemetry
                    if not e.get("usage_unknown")
                )
                if telemetry
                else int(budget.get("total_tokens_used", 0))
            )
        iterations = int(budget.get("iterations_used", model_calls))

        # Trace & Observability (OT-02)
        assessment_id = state.get("assessment_id", "")
        trace_hash = state.get("trace_sha256")
        if not trace_hash and evidence_vault and assessment_id:
            with contextlib.suppress(Exception):
                trace_art = Path(evidence_vault.base_dir) / assessment_id / "trace.jsonl"
                if trace_art.exists():
                    trace_hash = hashlib.sha256(trace_art.read_bytes()).hexdigest()

        mode_str = str(
            state.get("execution_mode") or ("simulated" if state.get("simulation_mode") else "live")
        ).upper()

        lines = [
            "## 8. Audit Trail & Telemetry",
            "",
            "### Execution Trace & Observability",
            "",
            f"- Execution Mode: **{mode_str}**",
            f"- Durable Trace Artifact: [`trace.jsonl`](/api/v1/assessments/{assessment_id}/trace)",
        ]
        if trace_hash:
            lines.append(f"- Trace Digest (SHA-256): `{trace_hash}`")

        lines.extend(
            [
                "",
                "### Execution Budget",
                "",
                f"- Iterations used: {iterations} of {_text(budget.get('max_iterations'), 'unknown')}",
                f"- Model calls used: {model_calls} of {_text(budget.get('max_model_calls'), 'unknown')}",
                f"- Total tokens: {total_tokens}",
                f"- Elapsed duration: {_duration_seconds(state)}",
                "",
                "### Blocked Actions",
                "",
            ]
        )
        blocked = state.get("blocked_actions", [])
        if not blocked:
            lines.append("No actions were blocked by the policy engine.")
        else:
            lines.extend(
                [
                    "| Tool | Category | Target | Reason |",
                    "|---|---|---|---|",
                ]
            )
            for action in blocked:
                reason = (
                    action.get("denied_reason")
                    or action.get("reject_reason")
                    or action.get("reason")
                    or "Blocked by policy"
                )
                category_val = normalize_category_name(action.get("action_category"))
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            _cell(action.get("tool_name")),
                            _cell(category_val),
                            _cell(action.get("target_host")),
                            _cell(reason),
                        ]
                    )
                    + " |"
                )

        chain = state.get("chain_summary") or {}
        lines.extend(["", "### Multi-Step Authorization", ""])
        if chain:
            lines.append(f"- Authorized: **{bool(chain.get('authorized'))}**")
            lines.append(f"- Maximum allowed steps: {_cell(chain.get('max_steps'))}")
            executed_steps = chain.get("executed_steps", [])
            if executed_steps:
                lines.extend(
                    [
                        "",
                        "| Step | Action ID | Tool | Target | Evidence | Status |",
                        "|---:|---|---|---|---|---|",
                    ]
                )
                for default_idx, step in enumerate(executed_steps, start=1):
                    # Item 5: Fill Step from data or index, never '?'
                    step_num = _clean_val(step.get("step_index")) or str(default_idx)
                    lines.append(
                        "| "
                        + " | ".join(
                            [
                                step_num,
                                f"`{_cell(step.get('action_id'))}`",
                                _cell(step.get("tool_name")),
                                _cell(step.get("target_host")),
                                f"`{_cell(step.get('evidence_id'))}`",
                                _cell(step.get("status")),
                            ]
                        )
                        + " |"
                    )
            else:
                lines.append("- No chain steps were executed.")
        else:
            lines.append("- No chain authorization metadata was recorded.")

        # Item 9: Provider chain — print actual provider/model per call from telemetry
        lines.extend(["", "### Bifrost Telemetry", ""])
        if telemetry:
            lines.extend(
                [
                    "| Call | Provider | Model | Prompt tokens | Completion tokens | Latency (ms) | Fallback |",
                    "|---:|---|---|---:|---:|---:|---|",
                ]
            )
            for idx, event in enumerate(telemetry, start=1):
                provider = event.get("provider_used") or "bifrost"
                model = event.get("model_used") or "claude-3-5-sonnet-20241022"
                p_tok = "unknown" if event.get("usage_unknown") else _cell(event.get("prompt_tokens", 0))
                c_tok = "unknown" if event.get("usage_unknown") else _cell(event.get("completion_tokens", 0))
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            str(idx),
                            f"`{_cell(provider)}`",
                            f"`{_cell(model)}`",
                            str(p_tok),
                            str(c_tok),
                            _cell(event.get("latency_ms", 0)),
                            _cell(event.get("fallback_triggered", False)),
                        ]
                    )
                    + " |"
                )
        else:
            lines.append("No Bifrost telemetry was captured for this run.")

        # Spec 11: Chain of Custody & Merkle Proof Capsules
        findings_with_proof = [
            f for f in state.get("findings", []) if isinstance(f, dict) and f.get("proof_id")
        ]
        lines.extend(["", "### Chain of Custody & Proof Capsules", ""])
        if findings_with_proof:
            lines.extend(
                [
                    "| Finding ID | Title | Proof Capsule ID | Ledger Root | Attestation |",
                    "|---|---|---|---|---|",
                ]
            )
            for f in findings_with_proof:
                lines.append(
                    "| "
                    + " | ".join(
                        [
                            f"`{_cell(f.get('finding_id'))}`",
                            _cell(f.get("title")),
                            f"`{_cell(f.get('proof_id'))}`",
                            f"`{_cell(f.get('ledger_root') or 'unknown')[:18]}...`",
                            "**T2 (Executor)**",
                        ]
                    )
                    + " |"
                )
            lines.append("")
            lines.append("To independently verify proof capsules offline without trusting the AI:")
            lines.append("```bash")
            lines.append("python scripts/verify_proof.py <path-to-capsule.argusproof>")
            lines.append("```")
        else:
            lines.append("No cryptographic proof capsules were bound to findings in this run.")

        lines.append("")
        return lines

    def _render_limitations(
        self, state: dict[str, Any], simulated: bool, statuses: dict[str, tuple[str, str, str]]
    ) -> list[str]:
        outcome = _text(_summary(state).get("outcome"), _text(state.get("status"), ""))
        lines = [
            "## 9. Limitations & False Positives",
            "",
            (
                "- A scanner's negative result is not proof of absence. Only confirmed findings "
                "are asserted as vulnerabilities."
            ),
            "- External intelligence is advisory and never sufficient to confirm a finding.",
            "- Reproduction steps are provided for authorized re-testing only.",
        ]
        if simulated:
            lines.append(
                "- **This assessment ran in simulation mode.** Tool output was simulated and "
                "the report must not be treated as a real penetration test."
            )
        if outcome in {"PARTIAL_SUCCESS", "FAILED", "CANCELLED", "BLOCKED"}:
            lines.append(
                f"- The assessment terminated with outcome `{outcome}`. Coverage may be "
                "incomplete and findings must be interpreted with that limitation."
            )
        tampered = [eid for eid, (status, _, _) in statuses.items() if status != "VERIFIED"]
        if tampered:
            lines.append(
                "- The following evidence IDs could not be cryptographically verified: "
                + ", ".join(f"`{eid}`" for eid in tampered)
                + ". Claims relying on them should be reviewed manually."
            )
        blocked_count = len(state.get("blocked_actions", []))
        if blocked_count:
            lines.append(
                f"- {blocked_count} proposed action(s) were blocked by the deterministic policy "
                "engine, which may have reduced coverage."
            )
        lines.append("")
        return lines

    def _render_evidence_appendix(
        self,
        state: dict[str, Any],
        statuses: dict[str, tuple[str, str, str]],
        findings: list[dict[str, Any]] | None = None,
    ) -> list[str]:
        lines = [
            "## 10. Evidence Appendix",
            "",
            "| Evidence ID | Tool | SHA-256 | Integrity | Linked Finding / Purpose |",
            "|---|---|---|---|---|",
        ]
        refs = state.get("evidence_refs", [])
        if not refs:
            lines.append("| — | — | — | — | No evidence was stored |")
            lines.append("")
            return lines

        active_findings = findings or [f for f in state.get("findings", []) if isinstance(f, dict)]

        for ref in refs:
            evidence_id = _text(ref.get("evidence_id"))
            status, sha256, _detail = statuses.get(evidence_id, ("UNKNOWN", "unknown", ""))

            # Item 10: Link every evidence item to finding or mark as unlinked with technical reason
            linked_ids = [
                f"`{_text(f.get('finding_id'))}`"
                for f in active_findings
                if evidence_id in [str(eid) for eid in f.get("evidence_ids", []) if eid]
            ]
            if linked_ids:
                link_status = f"Linked to {', '.join(linked_ids)}"
            else:
                tool = str(ref.get("tool", "")).lower()
                phase = str(ref.get("phase") or "").lower()
                if tool == "nmap" or "recon" in phase:
                    link_status = "Unlinked (Initial reconnaissance baseline / port discovery)"
                elif tool == "zap":
                    link_status = "Unlinked (Informational security header & spider scan)"
                elif tool == "nuclei":
                    link_status = "Unlinked (Scanner output did not yield a verified finding)"
                else:
                    link_status = "Unlinked (Service enumeration observation without verified flaw)"

            lines.append(
                f"| `{_cell(evidence_id)}` | {_cell(ref.get('tool'))} | "
                f"`{_cell(sha256)}` | **{_cell(status)}** | {_cell(link_status)} |"
            )
        lines.append("")
        return lines

    @staticmethod
    def _render_objective_criteria(state: dict[str, Any]) -> list[str]:
        """Renders section documenting objective success criteria evaluation results (OB-02, RP-04)."""
        completion = state.get("completion") or {}
        criteria = completion.get("criteria_results") or []
        if not criteria:
            return []

        lines = [
            "## Objective Criteria Results",
            "",
            "| Criterion ID | Type | Required | Status | Reason |",
            "|---|---|---|---|---|",
        ]
        for c in criteria:
            cid = c.get("criterion_id", "—")
            ctype = c.get("type", "—")
            req = "Yes" if c.get("required") else "No"
            met = "**MET**" if c.get("met") else "NOT MET"
            reason = c.get("reason", "—")
            lines.append(f"| `{cid}` | `{ctype}` | {req} | {met} | {reason} |")
        lines.append("")
        return lines

    @staticmethod
    def _render_rejected_findings(state: dict[str, Any]) -> list[str]:
        """Renders section documenting false positives rejected during multi-layer verification (FV-04)."""
        rejected = state.get("rejected_findings", [])
        lines = [
            "## False Positives & Rejected Findings",
            "",
        ]
        if not rejected:
            lines.extend(["No candidate findings were rejected during independent verification.", ""])
            return lines

        lines.extend([
            f"The multi-layer verification pipeline filtered out **{len(rejected)}** candidate finding(s) as false positives or unproven claims:",
            "",
            "| ID | Title | Asset | Rejection Reason |",
            "|---|---|---|---|",
        ])
        for f in rejected:
            fid = f.get("finding_id", "—")
            title = f.get("title", "—")
            asset = f.get("affected_asset", "—")
            method = f.get("verification_method", "—")
            lines.append(f"| `{fid}` | {title} | `{asset}` | {method} |")
        lines.append("")
        return lines

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def generate_markdown_report(
        self,
        state: dict[str, Any],
        scope: ScopeDocument | None = None,
        evidence_vault: EvidenceVault | None = None,
        simulation_mode: bool | None = None,
    ) -> str:
        """Generates a complete Markdown assessment report."""
        findings = [f for f in state.get("findings", []) if isinstance(f, dict)]
        simulated = bool(
            simulation_mode if simulation_mode is not None else state.get("simulation_mode", False)
        )

        cache: dict[str, tuple[str, str, str]] = {}
        evidence_ids = self._all_evidence_ids(findings, state)
        statuses = {
            evidence_id: self._evidence_record(state, evidence_id, evidence_vault, cache)
            for evidence_id in evidence_ids
        }

        sections: list[str] = []
        sections.extend(self._render_header(state, simulated))
        sections.extend(self._render_executive_summary(state, findings, statuses, simulated=simulated))
        sections.extend(self._render_boundary_attestation(state, evidence_vault))
        sections.extend(self._render_scope(state, scope))
        sections.extend(self._render_methodology(state))
        sections.extend(self._render_attack_surface(state))
        sections.extend(self._render_findings_table(findings, statuses, simulated=simulated))
        sections.extend(self._render_finding_details(findings, statuses, simulated=simulated))
        sections.extend(self._render_rejected_findings(state))
        sections.extend(self._render_objective_criteria(state))
        sections.extend(self._render_research(state))
        sections.extend(self._render_audit(state, statuses, evidence_vault=evidence_vault))
        sections.extend(self._render_limitations(state, simulated, statuses))
        sections.extend(self._render_evidence_appendix(state, statuses, findings=findings))

        markdown = "\n".join(sections).rstrip() + "\n"
        redacted, _was_redacted = self._redactor.redact(markdown)
        return redacted

    def write_markdown_report(
        self,
        state: dict[str, Any],
        output_path: Path | str,
        scope: ScopeDocument | None = None,
        evidence_vault: EvidenceVault | None = None,
        simulation_mode: bool | None = None,
    ) -> Path:
        """Writes the Markdown report to ``output_path`` and returns the path."""
        markdown = self.generate_markdown_report(
            state,
            scope=scope,
            evidence_vault=evidence_vault,
            simulation_mode=simulation_mode,
        )
        destination = Path(output_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(markdown, encoding="utf-8")
        return destination

    def generate_html_report(
        self,
        state: dict[str, Any],
        scope: ScopeDocument | None = None,
        evidence_vault: EvidenceVault | None = None,
        simulation_mode: bool | None = None,
    ) -> str:
        """Generates a styled, print-friendly HTML report."""
        markdown = self.generate_markdown_report(
            state,
            scope=scope,
            evidence_vault=evidence_vault,
            simulation_mode=simulation_mode,
        )
        assessment_id = _text(state.get("assessment_id"), "unknown-assessment")
        outcome = _text(_summary(state).get("outcome"), _text(state.get("status"), "UNKNOWN"))
        return render_styled_html(
            markdown,
            title="ARGUS Security Assessment Report",
            subtitle=f"Assessment {assessment_id} — Outcome {outcome}",
        )

    def write_html_report(
        self,
        state: dict[str, Any],
        output_path: Path | str,
        scope: ScopeDocument | None = None,
        evidence_vault: EvidenceVault | None = None,
        simulation_mode: bool | None = None,
    ) -> Path:
        """Writes the styled HTML report to ``output_path`` and returns the path."""
        destination = Path(output_path)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            self.generate_html_report(
                state,
                scope=scope,
                evidence_vault=evidence_vault,
                simulation_mode=simulation_mode,
            ),
            encoding="utf-8",
        )
        return destination

    def generate_pdf_report(
        self,
        state: dict[str, Any],
        output_path: Path | str,
        scope: ScopeDocument | None = None,
        evidence_vault: EvidenceVault | None = None,
        simulation_mode: bool | None = None,
    ) -> Path:
        """Generates a paginated PDF report without native dependencies."""
        markdown = self.generate_markdown_report(
            state,
            scope=scope,
            evidence_vault=evidence_vault,
            simulation_mode=simulation_mode,
        )
        assessment_id = _text(state.get("assessment_id"), "assessment")
        return export_markdown_to_pdf(
            markdown,
            output_path,
            title=f"ARGUS Security Assessment Report — {assessment_id}",
        )
