"""Integration tests for stack health gate and /healthz endpoint (LE-06)."""

from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from apps.api.main import create_app


def test_healthz_endpoint_structure(tmp_path: Path) -> None:
    """LE-06: /healthz returns mode, bifrost, tools, and db status."""
    app = create_app(
        database_path=tmp_path / "app.db",
        artifacts_dir=tmp_path / "artifacts",
        simulation_default=False,
        validate_boot=False,
    )
    client = TestClient(app)

    resp = client.get("/healthz")
    assert resp.status_code == 200
    data = resp.json()

    assert "status" in data
    assert "service" in data
    assert data["service"] == "argus-api"
    assert "mode" in data
    assert "db" in data
    assert "bifrost" in data
    assert "tools" in data
    assert isinstance(data["tools"], dict)
    assert "nmap" in data["tools"]
    assert "nuclei" in data["tools"]
    assert "zap" in data["tools"]

