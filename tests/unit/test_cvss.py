"""Unit Tests for CVSS 3.1 Calculator (RP-01)."""

import pytest
from core.reporting.cvss import CVSSCalculator, score_to_severity
from packages.contracts.findings import SeverityLevel


def test_cvss_10_network_rce():
    """Unauthenticated Remote Code Execution with Scope Change produces 10.0 CRITICAL."""
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    result = CVSSCalculator.calculate_from_vector(vector)
    assert result.valid is True
    assert result.score == 10.0
    assert result.severity == SeverityLevel.CRITICAL


def test_cvss_0_no_impact():
    """Zero confidentiality, integrity, and availability impact produces 0.0 INFORMATIONAL."""
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"
    result = CVSSCalculator.calculate_from_vector(vector)
    assert result.valid is True
    assert result.score == 0.0
    assert result.severity == SeverityLevel.INFORMATIONAL


def test_known_vectors():
    """Standard CVSS 3.1 test vectors match published specification scores."""
    cases = [
        # Apache Path Traversal (CVE-2021-41773)
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, SeverityLevel.HIGH),
        # BlueKeep (CVE-2019-0708)
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, SeverityLevel.CRITICAL),
        # Reflected XSS
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, SeverityLevel.MEDIUM),
        # Local Privilege Escalation
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, SeverityLevel.HIGH),
        # Low severity information disclosure requiring high privileges and user interaction
        ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8, SeverityLevel.LOW),
    ]

    for vector, expected_score, expected_sev in cases:
        res = CVSSCalculator.calculate_from_vector(vector)
        assert res.valid is True, f"Vector {vector} was marked invalid"
        assert res.score == expected_score, f"Expected {expected_score} for {vector}, got {res.score}"
        assert res.severity == expected_sev, f"Expected {expected_sev} for {vector}, got {res.severity}"


def test_invalid_vector_rejected():
    """Malformed or invalid vectors are rejected fail-closed with valid=False."""
    bad_vectors = [
        "",
        "INVALID",
        "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # Invalid metric value 'X'
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # Missing metric A
    ]
    for bv in bad_vectors:
        res = CVSSCalculator.calculate_from_vector(bv)
        assert res.valid is False
        assert res.error is not None
        assert res.score == 0.0


def test_severity_buckets():
    """Score boundaries map correctly to SeverityLevel enums."""
    assert score_to_severity(0.0) == SeverityLevel.INFORMATIONAL
    assert score_to_severity(0.1) == SeverityLevel.LOW
    assert score_to_severity(3.9) == SeverityLevel.LOW
    assert score_to_severity(4.0) == SeverityLevel.MEDIUM
    assert score_to_severity(6.9) == SeverityLevel.MEDIUM
    assert score_to_severity(7.0) == SeverityLevel.HIGH
    assert score_to_severity(8.9) == SeverityLevel.HIGH
    assert score_to_severity(9.0) == SeverityLevel.CRITICAL
    assert score_to_severity(10.0) == SeverityLevel.CRITICAL

