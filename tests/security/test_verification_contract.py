"""Tests for Independent Verification Contracts and Ladder (FV-01)."""

from datetime import UTC, datetime
import pytest
from pydantic import ValidationError

from core.findings.finding_verifier import FindingVerifier
from packages.contracts.findings import (
    ConfidenceLevel,
    Finding,
    FindingVerification,
    LayerStatus,
    SeverityLevel,
    VerificationLayer,
)


@pytest.fixture
def base_finding() -> Finding:
    verifier = FindingVerifier()
    return verifier.create_potential_finding(
        assessment_id="asm-test-01",
        title="Apache 2.4.49 Path Traversal",
        description="Path traversal flaw in Apache 2.4.49",
        severity=SeverityLevel.HIGH,
        affected_asset="192.168.100.5",
        affected_service="Apache/2.4.49",
        initial_evidence_id="ev-initial-01",
    )


def test_confirmed_requires_exploitability_passed(base_finding: Finding) -> None:
    """FV-01: A finding cannot be CONFIRMED if exploitability layer status is not PASSED."""
    bad_verification = FindingVerification(
        integrity=VerificationLayer(
            layer="integrity",
            status=LayerStatus.PASSED,
            method="sha256",
            evidence_ids=["ev-initial-01"],
        ),
        validity=VerificationLayer(
            layer="validity",
            status=LayerStatus.PASSED,
            method="claim_validator",
            evidence_ids=["ev-initial-01"],
        ),
        exploitability=VerificationLayer(
            layer="exploitability",
            status=LayerStatus.NOT_ATTEMPTED,  # Exploitability has not passed!
            method="reproducer",
            evidence_ids=[],
        ),
    )

    verifier = FindingVerifier()
    with pytest.raises(ValueError, match="exploitability"):
        verifier.confirm_finding(
            finding=base_finding,
            verification_evidence_id="ev-repro-01",
            verification_method="reproduction",
            reproduction_steps="curl path traversal",
            verification=bad_verification,
        )


def test_validated_allows_no_reproduction(base_finding: Finding) -> None:
    """FV-01: VALIDATED status allows exploitability to be NOT_ATTEMPTED."""
    verification = FindingVerification(
        integrity=VerificationLayer(
            layer="integrity",
            status=LayerStatus.PASSED,
            method="sha256",
            evidence_ids=["ev-initial-01"],
        ),
        validity=VerificationLayer(
            layer="validity",
            status=LayerStatus.PASSED,
            method="claim_validator",
            evidence_ids=["ev-initial-01"],
        ),
        exploitability=VerificationLayer(
            layer="exploitability",
            status=LayerStatus.NOT_ATTEMPTED,
            method="none",
            evidence_ids=[],
        ),
    )

    verifier = FindingVerifier()
    validated = verifier.validate_finding(
        finding=base_finding,
        verification_method="Static signature analysis",
        evidence_id="ev-initial-01",
        verification=verification,
    )

    assert validated.confidence == ConfidenceLevel.VALIDATED
    assert validated.verification.exploitability.status == LayerStatus.NOT_ATTEMPTED


def test_legacy_finding_without_verification_still_loads() -> None:
    """FV-01: Backward compatibility: Findings created without verification field load cleanly."""
    legacy_data = {
        "finding_id": "find-legacy-01",
        "assessment_id": "asm-legacy",
        "title": "Legacy Finding",
        "description": "Found before multi-layer verification",
        "severity": "MEDIUM",
        "confidence": "POTENTIAL",
        "affected_asset": "192.168.1.1",
        "affected_service": "SSH",
        "verification_method": "banner",
        "reproduction_steps": "connect",
        "impact": "low",
        "remediation": "patch",
        "evidence_ids": ["ev-legacy"],
        "created_at": datetime.now(UTC).isoformat(),
    }

    finding = Finding.model_validate(legacy_data)
    assert finding.verification is None
    assert finding.confidence == ConfidenceLevel.POTENTIAL

