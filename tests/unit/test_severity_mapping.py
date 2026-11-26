"""Unit Tests for CVSS Source Mapping and Provenance (RP-02, D-10)."""

import pytest
from core.reporting.severity import resolve_cvss


def test_nuclei_template_vector_used():
    """Nuclei template cvss-metrics produces valid score and TEMPLATE source."""
    obs_data = {
        "template_id": "cve-2021-41773",
        "name": "Apache 2.4.49/2.4.50 Path Traversal",
        "cvss_metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvss_score": 7.5,
        "cwe_id": "CWE-22",
    }
    vector, score, source = resolve_cvss(observation_data=obs_data, tool_name="nuclei")
    assert vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    assert score == 7.5
    assert source == "TEMPLATE"


def test_zap_cwe_mapping():
    """ZAP alert with CWE or plugin_id produces a DERIVED CVSS score and vector."""
    # ZAP finding with CWE-79 (Reflected XSS)
    obs_data = {
        "name": "Cross Site Scripting (Reflected)",
        "plugin_id": "40012",
        "cwe_id": "79",
        "solution": "Filter and encode all user input.",
    }
    vector, score, source = resolve_cvss(observation_data=obs_data, tool_name="zap")
    assert vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    assert score == 6.1
    assert source == "DERIVED"


def test_derived_vector_is_labelled():
    """Reviewed CWE-based lookup is explicitly labelled DERIVED, never TEMPLATE."""
    obs_data = {
        "name": "Generic Path Traversal",
        "cwe_id": "CWE-22",
    }
    vector, score, source = resolve_cvss(observation_data=obs_data, tool_name="custom")
    assert vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    assert score == 7.5
    assert source == "DERIVED"


def test_no_source_leaves_score_none():
    """Unknown vulnerability with no CVSS or CWE leaves score and vector None (fail-closed)."""
    obs_data = {
        "name": "Unknown Custom Issue",
        "description": "Some issue detected by proprietary script",
    }
    vector, score, source = resolve_cvss(observation_data=obs_data, tool_name="unknown")
    assert vector is None
    assert score is None
    assert source is None


def test_analyst_override_has_highest_precedence():
    """Analyst override takes precedence over template and derived values and is labelled ANALYST."""
    obs_data = {
        "template_id": "cve-2021-41773",
        "cvss_metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cvss_score": 7.5,
    }
    analyst_override = {
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    }
    vector, score, source = resolve_cvss(
        observation_data=obs_data,
        tool_name="nuclei",
        analyst_override=analyst_override,
    )
    assert vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
    assert score == 10.0
    assert source == "ANALYST"

