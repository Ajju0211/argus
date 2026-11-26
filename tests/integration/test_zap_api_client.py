"""Integration tests for OWASP ZAP Sidecar and Real API Client (D-03, LE-04)."""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

from core.executor.tool_registry import get_default_registry
from integrations.tools.zap_adapter import ZapAdapter
from integrations.tools.zap_api_client import ZapApiClient, ZapApiError


def test_zap_adapter_uses_api_not_binary() -> None:
    """LE-04: ZapAdapter executes web scanning via API client without invoking zap-baseline.py."""
    mock_client = MagicMock(spec=ZapApiClient)
    mock_client.base_url = "http://argus-zap:8081"
    mock_client.check_health.return_value = (True, "ZAP 2.15.0 daemon is healthy")
    mock_client.spider.return_value = "scan-123"
    mock_client.wait_for_spider.return_value = True
    mock_client.wait_for_passive_scan.return_value = True
    mock_client.get_version.return_value = "2.15.0"
    mock_client.generate_report_json.return_value = {
        "@version": "2.15.0",
        "site": [
            {
                "@name": "http://192.168.100.5:8080",
                "alerts": [
                    {
                        "pluginid": "10038",
                        "name": "Content Security Policy (CSP) Header Not Set",
                        "riskcode": "1",
                        "riskdesc": "Low (Medium)",
                        "desc": "CSP header missing",
                        "solution": "Configure CSP",
                    }
                ],
            }
        ],
    }

    adapter = ZapAdapter(client=mock_client)
    retcode, stdout, stderr = adapter.execute({"target": "http://192.168.100.5:8080"})

    assert retcode == 0
    assert stderr == ""
    report = json.loads(stdout)
    assert report["@version"] == "2.15.0"
    mock_client.spider.assert_called_once_with(target_url="http://192.168.100.5:8080", max_children=50)
    mock_client.wait_for_spider.assert_called_once()
    mock_client.wait_for_passive_scan.assert_called_once()


def test_zap_health_gating() -> None:
    """LE-04: ZAP daemon down excludes tool and gates registry."""
    # When daemon is down
    down_client = ZapApiClient(base_url="http://127.0.0.1:59999", timeout=0.5)
    is_avail, reason = down_client.check_health()
    assert is_avail is False
    assert "unreachable" in reason.lower()

    adapter_down = ZapAdapter(client=down_client)
    is_avail, reason = adapter_down.check_availability()
    assert is_avail is False
    retcode, _stdout, stderr = adapter_down.execute({"target": "http://localhost:8080"})
    assert retcode == 127
    assert "unavailable" in stderr.lower()

    # Health gating in registry
    with patch.object(ZapAdapter, "check_availability", return_value=(False, "down")):
        registry = get_default_registry(check_zap_health=True)
        assert registry.get("zap") is None

    with patch.object(ZapAdapter, "check_availability", return_value=(True, "healthy")):
        registry = get_default_registry(check_zap_health=True)
        assert registry.get("zap") is not None


def test_zap_alerts_normalized() -> None:
    """LE-04: Real ZAP report structure with version is normalized into typed observations."""
    mock_client = MagicMock(spec=ZapApiClient)
    adapter = ZapAdapter(client=mock_client)

    raw_report = json.dumps(
        {
            "@version": "2.15.0",
            "site": [
                {
                    "@name": "http://mock-target-lab:8080",
                    "alerts": [
                        {
                            "pluginid": "10020",
                            "name": "Anti-CSRF Tokens Missing",
                            "riskcode": "2",
                            "riskdesc": "Medium (High)",
                            "desc": "Form without CSRF protection",
                            "solution": "Add CSRF token",
                            "cweid": "352",
                            "instances": [{"uri": "http://mock-target-lab:8080/login"}],
                        }
                    ],
                }
            ],
        }
    )

    observations = adapter.parse_output(raw_report, evidence_id="ev-zap-alert-01")
    assert len(observations) == 1
    obs = observations[0]
    assert obs.tool == "zap"
    assert obs.target == "http://mock-target-lab:8080"
    assert obs.severity_hint == "MEDIUM"
    assert obs.data["name"] == "Anti-CSRF Tokens Missing"
    assert obs.data["cwe_id"] == "352"
    assert obs.data["instance_count"] == 1


def test_no_docker_socket_mount() -> None:
    """LE-04: API and worker containers must NEVER mount /var/run/docker.sock."""
    repo_root = Path(__file__).resolve().parent.parent.parent
    compose_files = [
        repo_root / "compose.base.yaml",
        repo_root / "compose.dev.yaml",
        repo_root / "compose.prod.yaml",
    ]

    for cf in compose_files:
        if not cf.exists():
            continue
        content = cf.read_text(encoding="utf-8")
        assert "/var/run/docker.sock" not in content, f"Forbidden Docker socket mount found in {cf.name}"
        data = yaml.safe_load(content)
        services = data.get("services", {})
        for svc_name in ["argus-api", "argus-worker"]:
            svc = services.get(svc_name, {})
            volumes = svc.get("volumes", [])
            for vol in volumes:
                assert "docker.sock" not in str(vol), f"Forbidden Docker socket in {svc_name} of {cf.name}"

