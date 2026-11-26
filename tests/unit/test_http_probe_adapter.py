"""Tests for HTTP Probe Security Adapter (TR-04)."""

import pytest
from unittest.mock import MagicMock, patch

from integrations.tools.http_probe_adapter import HttpProbeAdapter, HttpProbeArgs


def test_http_probe_rejects_non_http_scheme() -> None:
    """TR-04: http_probe rejects schemes that are not http:// or https://."""
    adapter = HttpProbeAdapter()

    assert adapter.validate_args({"target": "ftp://example.com"}) is False
    assert adapter.validate_args({"target": "file:///etc/passwd"}) is False
    assert adapter.validate_args({"target": "http://example.com"}) is True
    assert adapter.validate_args({"target": "https://example.com:8443"}) is True


def test_http_probe_rejects_dangerous_target() -> None:
    """TR-04: http_probe rejects shell injection tokens in target."""
    adapter = HttpProbeAdapter()

    assert adapter.validate_args({"target": "http://127.0.0.1; rm -rf /"}) is False
    assert adapter.validate_args({"target": "http://127.0.0.1`whoami`"}) is False


def test_http_probe_captures_headers_and_title() -> None:
    """TR-04: http_probe executes against an HTTP target and extracts headers, server, and title."""
    adapter = HttpProbeAdapter()

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {
        "Server": "Apache/2.4.41",
        "Content-Type": "text/html",
    }
    mock_resp.text = "<html><head><title>Test Lab Server</title></head><body>Welcome</body></html>"

    with patch("httpx.Client.get", return_value=mock_resp):
        res = adapter.execute({"target": "http://192.168.100.5:80"})
        assert res.exit_code == 0
        assert "Apache/2.4.41" in res.stdout
        assert "Test Lab Server" in res.stdout
        assert "security_gaps" in res.stdout

        # Parse observations
        obs = adapter.parse_output(res.stdout, evidence_id="ev-01")
        assert len(obs) >= 1
        service_obs = next((o for o in obs if o.observation_type == "service_version"), None)
        assert service_obs is not None
        assert service_obs.data["server"] == "Apache/2.4.41"
        assert service_obs.data["title"] == "Test Lab Server"
