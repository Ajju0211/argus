"""Finding Verification State Machine for ARGUS.

Governs state transitions between POTENTIAL, CONFIRMED, REJECTED, and UNVERIFIABLE
findings, ensuring that scanner detections are never reported as confirmed without
active reproducibility proof.
"""

import re
import uuid
from datetime import UTC, datetime
from typing import Any

from packages.contracts.findings import (
    ConfidenceLevel,
    Finding,
    FindingVerification,
    LayerStatus,
    SeverityLevel,
    VerificationLayer,
)

_CVE_RE = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)


def normalize_asset(asset: str | None) -> str:
    """Normalizes an asset string (strips scheme, trailing path, and whitespace)."""
    if not asset:
        return ""
    s = str(asset).strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    s = s.rstrip("/")
    if "/" in s:
        s = s.split("/", 1)[0]
    return s


def extract_cve_ids(obj: Any) -> set[str]:
    """Extracts all CVE identifiers from finding titles, descriptions, template IDs, or details."""
    cves: set[str] = set()
    if isinstance(obj, dict):
        text_fields = [
            obj.get("title"),
            obj.get("name"),
            obj.get("template_id"),
            obj.get("cve_id"),
            obj.get("description"),
            obj.get("remediation_detail", {}).get("cve_id") if isinstance(obj.get("remediation_detail"), dict) else None,
            obj.get("details", {}).get("cve_id") if isinstance(obj.get("details"), dict) else None,
            obj.get("data", {}).get("template_id") if isinstance(obj.get("data"), dict) else None,
            obj.get("data", {}).get("name") if isinstance(obj.get("data"), dict) else None,
        ]
        for tf in text_fields:
            if tf:
                for match in _CVE_RE.findall(str(tf)):
                    cves.add(match.upper())
    elif hasattr(obj, "title"):
        for match in _CVE_RE.findall(f"{obj.title} {getattr(obj, 'description', '')}"):
            cves.add(match.upper())
    return cves


def get_template_id(obj: Any) -> str:
    """Extracts template_id from finding or observation dict."""
    if isinstance(obj, dict):
        tid = (
            obj.get("template_id")
            or obj.get("data", {}).get("template_id")
            or obj.get("details", {}).get("template_id")
            or obj.get("remediation_detail", {}).get("template_id")
        )
        return str(tid).strip().lower() if tid else ""
    return ""


def normalize_title(title: str | None) -> str:
    """Normalizes vulnerability title by removing punctuation and extra whitespace."""
    if not title:
        return ""
    cleaned = re.sub(r"[^a-zA-Z0-9]+", " ", str(title)).lower().strip()
    return " ".join(cleaned.split())


def are_findings_duplicates(f1: Any, f2: Any) -> bool:
    """Determines if two findings or candidates represent the same vulnerability."""
    d1 = f1.model_dump(mode="json") if hasattr(f1, "model_dump") else (dict(f1) if isinstance(f1, dict) else {})
    d2 = f2.model_dump(mode="json") if hasattr(f2, "model_dump") else (dict(f2) if isinstance(f2, dict) else {})

    id1 = d1.get("finding_id") or d1.get("id")
    id2 = d2.get("finding_id") or d2.get("id")
    if id1 and id2 and id1 == id2:
        return True

    asset1 = normalize_asset(d1.get("affected_asset") or d1.get("target"))
    asset2 = normalize_asset(d2.get("affected_asset") or d2.get("target"))

    # Assets are compatible if equal, or one is generic ('target' / empty)
    assets_compatible = (
        asset1 == asset2
        or not asset1
        or not asset2
        or asset1 == "target"
        or asset2 == "target"
        or (asset1.split(":")[0] == asset2.split(":")[0] and (":" not in asset1 or ":" not in asset2))
    )
    if not assets_compatible:
        return False

    # Check shared CVE
    cves1 = extract_cve_ids(d1)
    cves2 = extract_cve_ids(d2)
    if cves1 and cves2 and bool(cves1 & cves2):
        return True

    # Check shared template ID
    tmpl1 = get_template_id(d1)
    tmpl2 = get_template_id(d2)
    if tmpl1 and tmpl2 and tmpl1 == tmpl2:
        return True

    # Check shared evidence ID
    eids1 = set(d1.get("evidence_ids") or [])
    eids2 = set(d2.get("evidence_ids") or [])
    raw_eid1 = d1.get("raw_evidence_id")
    if raw_eid1:
        eids1.add(raw_eid1)
    raw_eid2 = d2.get("raw_evidence_id")
    if raw_eid2:
        eids2.add(raw_eid2)
    if eids1 and eids2 and bool(eids1 & eids2):
        return True

    # Check normalized titles
    t1 = normalize_title(d1.get("title") or d1.get("name"))
    t2 = normalize_title(d2.get("title") or d2.get("name"))
    if t1 and t2:
        if t1 == t2:
            return True
        # If one title contains the other and is long enough
        if len(t1) >= 8 and len(t2) >= 8 and (t1 in t2 or t2 in t1):
            return True

    return False


def merge_two_findings(f1: dict[str, Any], f2: dict[str, Any]) -> dict[str, Any]:
    """Merges two duplicate findings, preserving stable ID, highest confidence, and combined evidence."""
    conf_rank = {
        "CONFIRMED": 5,
        "VALIDATED": 4,
        "POTENTIAL": 3,
        "SIMULATED_UNVERIFIED": 2,
        "UNVERIFIABLE": 1,
        "REJECTED": 0,
    }
    sev_rank = {
        "CRITICAL": 5,
        "HIGH": 4,
        "MEDIUM": 3,
        "LOW": 2,
        "INFORMATIONAL": 1,
    }
    c1 = str(f1.get("confidence", "POTENTIAL")).upper()
    c2 = str(f2.get("confidence", "POTENTIAL")).upper()
    primary = f1 if conf_rank.get(c1, 0) >= conf_rank.get(c2, 0) else f2
    secondary = f2 if primary is f1 else f1

    merged = dict(primary)
    # Retain first stable ID
    merged["finding_id"] = f1.get("finding_id") or f1.get("id") or primary.get("finding_id") or primary.get("id")
    if "id" in merged and "finding_id" in merged:
        merged["id"] = merged["finding_id"]

    # Retain higher severity
    s1 = str(f1.get("severity", "MEDIUM")).upper()
    s2 = str(f2.get("severity", "MEDIUM")).upper()
    if sev_rank.get(s2, 0) > sev_rank.get(s1, 0):
        merged["severity"] = f2.get("severity")

    # Combine evidence_ids
    e1 = list(f1.get("evidence_ids") or [])
    e2 = list(f2.get("evidence_ids") or [])
    merged["evidence_ids"] = list(dict.fromkeys([str(eid) for eid in (e1 + e2) if eid]))

    # Combine research_source_ids
    r1 = list(f1.get("research_source_ids") or [])
    r2 = list(f2.get("research_source_ids") or [])
    merged["research_source_ids"] = list(dict.fromkeys([str(rid) for rid in (r1 + r2) if rid]))

    # Keep longer description
    desc1 = str(f1.get("description") or "")
    desc2 = str(f2.get("description") or "")
    if len(desc2) > len(desc1):
        merged["description"] = desc2

    # Retain details/verification from secondary if primary lacked them
    for k in ("cvss_vector", "cvss_score", "cvss_source", "retest_command", "remediation_detail", "verification"):
        if not merged.get(k) and secondary.get(k):
            merged[k] = secondary[k]

    return merged


def deduplicate_findings(findings: list[Any]) -> list[dict[str, Any]]:
    """Deduplicates a list of findings, merging duplicates by asset, CVE, template, and title."""
    deduped: list[dict[str, Any]] = []
    for item in findings:
        item_dict = item.model_dump(mode="json") if hasattr(item, "model_dump") else (dict(item) if isinstance(item, dict) else {})
        if not item_dict:
            continue
        matched_idx = -1
        for idx, existing in enumerate(deduped):
            if are_findings_duplicates(existing, item_dict):
                matched_idx = idx
                break
        if matched_idx >= 0:
            deduped[matched_idx] = merge_two_findings(deduped[matched_idx], item_dict)
        else:
            deduped.append(dict(item_dict))
    return deduped


class FindingVerifier:
    """Manages the verification lifecycle of security findings."""

    def create_potential_finding(
        self,
        assessment_id: str,
        title: str,
        description: str,
        severity: SeverityLevel,
        affected_asset: str,
        affected_service: str,
        initial_evidence_id: str | None = None,
        additional_evidence_ids: list[str] | None = None,
        research_source_ids: list[str] | None = None,
        finding_id: str | None = None,
        cvss_vector: str | None = None,
        cvss_score: float | None = None,
        cvss_source: str | None = None,
        retest_command: str | None = None,
        remediation_detail: dict[str, Any] | None = None,
    ) -> Finding:
        """Initializes a new candidate finding with POTENTIAL confidence."""
        fid = finding_id or f"find-{uuid.uuid4().hex[:8]}"
        evidence_list = list(
            dict.fromkeys(
                [
                    *([initial_evidence_id] if initial_evidence_id else []),
                    *(
                        str(eid)
                        for eid in (additional_evidence_ids or [])
                        if eid
                    ),
                ]
            )
        )

        return Finding(
            finding_id=fid,
            assessment_id=assessment_id,
            title=title,
            description=description,
            severity=severity,
            confidence=ConfidenceLevel.POTENTIAL,
            affected_asset=affected_asset,
            affected_service=affected_service,
            verification_method="Initial detection via automated scanner or service banner matching",
            reproduction_steps="Pending active verification probe",
            impact="Pending confirmation of exploitability",
            remediation="Review software patch levels and vendor advisories",
            evidence_ids=evidence_list,
            research_source_ids=research_source_ids or [],
            cvss_vector=cvss_vector,
            cvss_score=cvss_score,
            cvss_source=cvss_source,  # type: ignore[arg-type]
            retest_command=retest_command,
            remediation_detail=remediation_detail,
            created_at=datetime.now(UTC),
        )

    def validate_finding(
        self,
        finding: Finding,
        verification_method: str,
        evidence_id: str | None = None,
        reason: str | None = None,
        verification: FindingVerification | None = None,
        cvss_vector: str | None = None,
        cvss_score: float | None = None,
        cvss_source: str | None = None,
        retest_command: str | None = None,
        remediation_detail: dict[str, Any] | None = None,
        remediation: str | None = None,
    ) -> Finding:
        """Promotes a finding to VALIDATED: evidence supports the claim, but impact is not reproduced (D-07, FV-01)."""
        ev_list = list(dict.fromkeys([*finding.evidence_ids, *([evidence_id] if evidence_id else [])]))
        return Finding(
            finding_id=finding.finding_id,
            assessment_id=finding.assessment_id,
            title=finding.title,
            description=finding.description,
            severity=finding.severity,
            confidence=ConfidenceLevel.VALIDATED,
            affected_asset=finding.affected_asset,
            affected_service=finding.affected_service,
            verification_method=verification_method,
            reproduction_steps="Validated discovery; active exploitation replay not executed or pending",
            impact=finding.impact,
            remediation=remediation or finding.remediation,
            evidence_ids=ev_list,
            research_source_ids=finding.research_source_ids,
            proof_id=finding.proof_id,
            ledger_root=finding.ledger_root,
            proof_summary=finding.proof_summary,
            verification=verification,
            cvss_vector=cvss_vector or finding.cvss_vector,
            cvss_score=cvss_score if cvss_score is not None else finding.cvss_score,
            cvss_source=cvss_source or finding.cvss_source,  # type: ignore[arg-type]
            retest_command=retest_command or finding.retest_command,
            remediation_detail=remediation_detail or finding.remediation_detail,
            created_at=finding.created_at,
        )

    def confirm_finding(
        self,
        finding: Finding,
        verification_evidence_id: str,
        verification_method: str,
        reproduction_steps: str,
        impact: str | None = None,
        remediation: str | None = None,
        proof_id: str | None = None,
        ledger_root: str | None = None,
        proof_summary: dict[str, Any] | None = None,
        confidence: ConfidenceLevel = ConfidenceLevel.CONFIRMED,
        verification: FindingVerification | None = None,
        cvss_vector: str | None = None,
        cvss_score: float | None = None,
        cvss_source: str | None = None,
        retest_command: str | None = None,
        remediation_detail: dict[str, Any] | None = None,
    ) -> Finding:
        """Promotes a finding based on verified reproducibility evidence (Item 1, FV-01)."""
        if not verification_evidence_id:
            raise ValueError(
                f"Cannot confirm finding '{finding.finding_id}' without valid verification_evidence_id."
            )

        if confidence == ConfidenceLevel.CONFIRMED and verification is not None:
            if verification.exploitability.status != LayerStatus.PASSED:
                raise ValueError(
                    f"Cannot confirm finding '{finding.finding_id}' without exploitability layer PASSED."
                )

        updated_evidence = list(dict.fromkeys([*finding.evidence_ids, verification_evidence_id]))

        return Finding(
            finding_id=finding.finding_id,
            assessment_id=finding.assessment_id,
            title=finding.title,
            description=finding.description,
            severity=finding.severity,
            confidence=confidence,
            affected_asset=finding.affected_asset,
            affected_service=finding.affected_service,
            verification_method=verification_method,
            reproduction_steps=reproduction_steps,
            impact=impact or finding.impact,
            remediation=remediation or finding.remediation,
            evidence_ids=updated_evidence,
            research_source_ids=finding.research_source_ids,
            proof_id=proof_id or finding.proof_id,
            ledger_root=ledger_root or finding.ledger_root,
            proof_summary=proof_summary or finding.proof_summary,
            verification=verification or finding.verification,
            cvss_vector=cvss_vector or finding.cvss_vector,
            cvss_score=cvss_score if cvss_score is not None else finding.cvss_score,
            cvss_source=cvss_source or finding.cvss_source,  # type: ignore[arg-type]
            retest_command=retest_command or finding.retest_command,
            remediation_detail=remediation_detail or finding.remediation_detail,
            created_at=finding.created_at,
        )

    def reject_finding(
        self,
        finding: Finding,
        rejection_reason: str,
    ) -> Finding:
        """Marks a candidate finding as REJECTED (false positive or non-vulnerable)."""
        return Finding(
            finding_id=finding.finding_id,
            assessment_id=finding.assessment_id,
            title=finding.title,
            description=finding.description,
            severity=finding.severity,
            confidence=ConfidenceLevel.REJECTED,
            affected_asset=finding.affected_asset,
            affected_service=finding.affected_service,
            verification_method=f"False positive rejected: {rejection_reason}",
            reproduction_steps="Probe verification failed or target patched",
            impact="None (Non-exploitable)",
            remediation="No remediation required",
            evidence_ids=finding.evidence_ids,
            research_source_ids=finding.research_source_ids,
            created_at=finding.created_at,
        )

    def mark_unverifiable(
        self,
        finding: Finding,
        reason: str,
        prohibited_action: str,
    ) -> Finding:
        """Classifies a finding as UNVERIFIABLE due to scope or safety policy restrictions."""
        return Finding(
            finding_id=finding.finding_id,
            assessment_id=finding.assessment_id,
            title=finding.title,
            description=finding.description,
            severity=finding.severity,
            confidence=ConfidenceLevel.UNVERIFIABLE,
            affected_asset=finding.affected_asset,
            affected_service=finding.affected_service,
            verification_method=f"Assessment limitation: {reason}",
            reproduction_steps=f"Verification requires prohibited action category: {prohibited_action}",
            impact=finding.impact,
            remediation=finding.remediation,
            evidence_ids=finding.evidence_ids,
            research_source_ids=finding.research_source_ids,
            created_at=finding.created_at,
        )
