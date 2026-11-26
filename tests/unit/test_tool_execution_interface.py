"""Tests for Tool Execution Interface (TR-02)."""

import pytest
from unittest.mock import patch

from integrations.tools.nmap_adapter import NmapAdapter
from integrations.tools.nuclei_adapter import NucleiAdapter
from packages.contracts.tools import Availability, ToolInvocation, ToolResult


def test_get_availability_returns_typed_availability() -> None:
    """TR-02: get_availability returns Availability model with available, version, reason."""
    adapter = NmapAdapter()
    avail = adapter.get_availability()
    assert isinstance(avail, Availability)
    assert isinstance(avail.available, bool)
    assert isinstance(avail.reason, str)


def test_tool_result_tuple_unpacking_interoperability() -> None:
    """TR-02: ToolResult supports 3-tuple unpacking for backward compatibility with existing callers."""
    result = ToolResult(
        exit_code=0,
        stdout="<nmaprun></nmaprun>",
        stderr="",
        duration_seconds=1.23,
        evidence_metadata={"nmap_version": "7.94"},
    )

    # Tuple unpacking
    exit_code, stdout, stderr = result
    assert exit_code == 0
    assert stdout == "<nmaprun></nmaprun>"
    assert stderr == ""

    # Attribute access
    assert result.duration_seconds == 1.23
    assert result.evidence_metadata == {"nmap_version": "7.94"}


def test_adapter_execute_with_invocation_object() -> None:
    """TR-02: Default adapter execute() accepts ToolInvocation and returns ToolResult."""
    adapter = NmapAdapter(allowed_ports=[80])

    invocation = ToolInvocation(
        action_id="act-test-01",
        tool_name="nmap",
        action_category="network_recon",
        target_host="192.168.1.1",
        target_port=80,
        arguments={"target": "192.168.1.1", "ports": "80"},
        timeout_seconds=5,
        assessment_id="asm-test",
    )

    with patch("shutil.which", return_value=None):
        # Missing binary returns 127
        res = adapter.execute(invocation)
        assert isinstance(res, ToolResult)
        assert res.exit_code == 127
        assert "Binary 'nmap' is not installed" in res.stderr

