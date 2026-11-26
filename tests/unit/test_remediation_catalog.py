"""Unit Tests for Remediation Catalog and Retest Guidance (RP-03, D-11)."""

import pytest
from core.reporting.remediation import resolve_remediation


def test_cwe_lookup_preferred():
    """Exact CWE match resolves vetted CATALOG remediation steps and references."""
    obs_data = {
        "name": "Apache Path Traversal",
        "cwe_id": "CWE-22",
        "target_url": "http://192.168.100.5:8080/icons/.%2e/%2e%2e/etc/passwd",
    }
    rem = resolve_remediation(observation_data=obs_data, tool_name="nuclei")
    assert rem.source == "CATALOG"
    assert rem.cwe_id == "CWE-22"
    assert "Sanitize Path Traversal" in rem.title
    assert any("canonical" in s.lower() or "whitelist" in s.lower() for s in rem.fix_steps)
    assert any("22.html" in r for r in rem.references)
    assert rem.effort in ("LOW", "MEDIUM", "HIGH")


def test_zap_solution_used():
    """ZAP tool-provided solution text is extracted when no catalog CWE overrides it."""
    obs_data = {
        "name": "Custom Proprietary Security Header",
        "solution": "Configure server to emit X-Custom-Protection header.\nEnsure value is set to strict.",
        "reference": "https://internal.wiki/security-headers",
    }
    rem = resolve_remediation(observation_data=obs_data, tool_name="zap")
    assert rem.source == "TOOL"
    assert len(rem.fix_steps) >= 1
    assert "X-Custom-Protection" in rem.fix_steps[0]
    assert "https://internal.wiki/security-headers" in rem.references


def test_generic_fallback_is_labelled():
    """Unknown vulnerability falls back to GENERIC source and names responsible owners."""
    obs_data = {
        "name": "Uncategorized Anomaly",
        "description": "Anomaly observed in response timing",
    }
    rem = resolve_remediation(observation_data=obs_data, tool_name="custom")
    assert rem.source == "GENERIC"
    assert "Generic" in rem.title
    # Must explicitly name responsible owners: vendor patch, configuration, or code change
    combined_steps = " ".join(rem.fix_steps).lower()
    assert "vendor" in combined_steps
    assert "configuration" in combined_steps
    assert "code" in combined_steps


def test_retest_command_present_for_http_claims():
    """Vulnerability observations with curl command or HTTP target include copy-paste retest command."""
    obs_data = {
        "name": "Exposed Environment File",
        "cwe_id": "CWE-200",
        "curl_command": 'curl -sS -i -X GET "http://target.lab:8080/.env"',
    }
    rem = resolve_remediation(observation_data=obs_data, tool_name="nuclei")
    assert rem.retest_command == 'curl -sS -i -X GET "http://target.lab:8080/.env"'

    # When curl_command is not in obs_data, but target_url is provided
    obs_data_2 = {
        "name": "Missing Security Headers",
        "cwe_id": "CWE-693",
        "matched_at": "http://target.lab:8080/",
    }
    rem2 = resolve_remediation(observation_data=obs_data_2, tool_name="zap")
    assert rem2.retest_command == 'curl -sS -i -X GET "http://target.lab:8080/"'

