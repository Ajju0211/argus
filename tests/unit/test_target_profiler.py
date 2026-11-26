"""Unit Tests for Target Profiler (EA-01, EA-05)."""

import json
import pytest
from unittest.mock import MagicMock
import httpx

from core.discovery.profiler import TargetKind, TargetProfiler


def test_target_profiler_web_app():
    """Identifies web application with page title and server headers."""
    mock_client = MagicMock(spec=httpx.Client)

    def mock_get(url, **kwargs):
        if url.endswith("/"):
            return httpx.Response(
                200,
                headers={"Server": "nginx/1.24.0", "Content-Type": "text/html"},
                text="<html><head><title>Corporate Dashboard</title></head><body><div id='root'></div></body></html>",
                request=httpx.Request("GET", url),
            )
        return httpx.Response(404, text="Not Found", request=httpx.Request("GET", url))

    mock_client.get.side_effect = mock_get

    profiler = TargetProfiler(client=mock_client)
    profile = profiler.profile_target("http://192.168.100.5:8080")

    assert profile.kind == TargetKind.WEB_APP
    assert profile.server == "nginx/1.24.0"
    assert profile.title == "Corporate Dashboard"
    assert "Single-Page Application (SPA)" in profile.tech_hints
    assert profile.auth_required is False
    assert len(profile.security_gaps) > 0


def test_target_profiler_auth_walled():
    """HTTP 401 response on base probe classifies target as AUTH_WALLED."""
    mock_client = MagicMock(spec=httpx.Client)
    mock_client.get.return_value = httpx.Response(
        401,
        headers={"WWW-Authenticate": "Basic realm='Restricted'"},
        text="Unauthorized",
        request=httpx.Request("GET", "http://192.168.100.5:8080/"),
    )

    profiler = TargetProfiler(client=mock_client)
    profile = profiler.profile_target("http://192.168.100.5:8080")

    assert profile.kind == TargetKind.AUTH_WALLED
    assert profile.auth_required is True


def test_target_profiler_unreachable():
    """Unreachable target yields UNKNOWN kind and confidence 0.0 with zero exceptions."""
    mock_client = MagicMock(spec=httpx.Client)
    mock_client.get.side_effect = httpx.ConnectError("Connection refused")

    profiler = TargetProfiler(client=mock_client)
    profile = profiler.profile_target("http://192.168.100.99:9999")

    assert profile.kind == TargetKind.UNKNOWN
    assert profile.confidence == 0.0

