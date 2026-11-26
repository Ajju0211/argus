"""Unit Tests for Report Findings v2 with CVSS, Source, Verification & Retest (RP-04)."""

from datetime import UTC, datetime
from pathlib import Path
import pytest

from core.reporting.report_generator import ReportGenerator
from packages.contracts.findings import (
    ConfidenceLevel,
    Finding,
    FindingVerification,
    LayerStatus,
    SeverityLevel,
    VerificationLayer,
)


def test_report_findings_table_includes_cvss_source_and_verification():
    """Findings table includes CVSS, Source, Confidence, and Verification columns."""
    gen = ReportGenerator()
    finding = {
        "finding_id": "find-001",
        "title": "Apache Path Traversal",
        "description": "Path traversal flaw in Apache 2.4.49",
        "severity": "HIGH",
        "confidence": "CONFIRMED",
        "affected_asset": "192.168.100.5",
        "affected_service": "Apache/2.4.49",
        "verification_method": "Automated probe verification via nuclei",
        "reproduction_steps": 'curl -sS -i -X GET "http://192.168.100.5:8080/icons/.%2e/%2e%2e/etc/passwd"',
        "impact": "Arbitrary file disclosure",
        "remediation": "Upgrade Apache HTTP Server to version 2.4.51 or higher",
        "evidence_ids": ["ev-001"],
        "cvss_score": 7.5,
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvss_source": "TEMPLATE",
        "retest_command": 'curl -sS -i -X GET "http://192.168.100.5:8080/icons/.%2e/%2e%2e/etc/passwd"',
        "verification": {
            "integrity": {"layer": "integrity", "status": "PASSED", "method": "sha256"},
            "validity": {"layer": "validity", "status": "PASSED", "method": "path_traversal_validator"},
            "exploitability": {"layer": "exploitability", "status": "PASSED", "method": "reproducer"},
        },
    }

    state = {
        "assessment_id": "asm-rep-01",
        "target": {"value": "http://192.168.100.5:8080"},
        "status": "SUCCESS",
        "findings": [finding],
        "discovered_assets": ["192.168.100.5"],
        "discovered_services": [{"port": 8080, "service": "http"}],
        "evidence_refs": [{"evidence_id": "ev-001", "tool": "nuclei", "sha256": "abcdef1234567890"}],
        "observations": [],
        "action_history": [],
        "blocked_actions": [],
        "executed_actions": [],
        "completion": {
            "is_completed": True,
            "outcome": "SUCCESS",
            "criteria_results": [
                {
                    "criterion_id": "crit-01",
                    "type": "confirmed_finding",
                    "required": True,
                    "met": True,
                    "reason": "1 confirmed finding verified",
                }
            ],
        },
    }

    report = gen.generate_markdown_report(state=state, simulation_mode=False)

    # 1. Findings table checks
    assert "| # | Severity | CVSS | Source | Confidence | Verification | Title | Evidence SHA-256 |" in report
    assert "**HIGH**" in report
    assert "7.5" in report
    assert "TEMPLATE" in report
    assert "CONFIRMED" in report

    # 2. Detailed finding section checks
    assert "### 6.1 [HIGH] Apache Path Traversal" in report
    assert "- CVSS: **7.5** (Source: TEMPLATE)" in report
    assert "- CVSS Vector: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`" in report
    assert "- Three-Layer Verification Matrix:" in report
    assert "Integrity: **PASSED**" in report
    assert "Validity: **PASSED**" in report
    assert "Exploitability: **PASSED**" in report
    assert "- Retest verification command:" in report
    assert 'curl -sS -i -X GET "http://192.168.100.5:8080/icons/.%2e/%2e%2e/etc/passwd"' in report

    # 3. Objective criteria section checks
    assert "## Objective Criteria Results" in report
    assert "| `crit-01` | `confirmed_finding` | Yes | **MET** |" in report

