"""Tests for canonical execution mode (D-02, LE-01).

Validates:
- Live mode is default.
- Simulation requires ARGUS_DEV_MODE=true or test environment.
- Production environment strictly rejects simulation (HTTP 422).
- Legacy ARGUS_SIMULATION_MODE alias still works.
"""

from pathlib import Path
from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient

from apps.api.main import create_app
from core.config import Settings, get_settings, is_simulation_allowed

SCOPE_YAML = """
version: "1.0"
target: "http://192.168.100.5:8080"
targets:
  allowed_hosts: ["192.168.100.5"]
  denied_hosts: ["169.254.169.254", "127.0.0.1"]
ports:
  allowed_ports: [8080]
  denied_ports: [22, 25, 445]
actions:
  allowed_categories: ["network_recon", "web_crawl", "active_template_check"]
"""


def test_live_mode_is_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """LE-01: Live execution mode is default when unset."""
    monkeypatch.delenv("ARGUS_EXECUTION_MODE", raising=False)
    monkeypatch.delenv("ARGUS_SIMULATION_MODE", raising=False)
    get_settings.cache_clear()
    try:
        s = Settings()
        assert s.EXECUTION_MODE == "live"
        assert s.SIMULATION_MODE is False
    finally:
        get_settings.cache_clear()


def test_simulation_requires_dev_mode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """LE-01: Simulation mode cannot be enabled unless in pytest or DEV_MODE=true."""
    # When is_simulation_allowed returns False, API must reject simulation
    app = create_app(
        database_path=tmp_path / "argus.db",
        artifacts_dir=tmp_path / "artifacts",
        simulation_default=False,
    )
    client = TestClient(app)

    payload = {
        "target": "http://192.168.100.5:8080",
        "scope": SCOPE_YAML,
        "simulation": True,
    }

    with patch("core.config.is_simulation_allowed", return_value=False):
        resp = client.post("/api/v1/assessments", json=payload)
        assert resp.status_code in (400, 422)
        assert "Simulation mode is disabled" in resp.json()["detail"]


def test_production_rejects_simulation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """LE-01: Production environment strictly rejects simulation under all circumstances."""
    monkeypatch.setenv("ARGUS_ENV", "production")
    monkeypatch.setenv("ARGUS_DEV_MODE", "true")  # Even with dev_mode set, production wins
    get_settings.cache_clear()

    try:
        app = create_app(
            database_path=tmp_path / "argus.db",
            artifacts_dir=tmp_path / "artifacts",
            simulation_default=False,
        )
        client = TestClient(app)

        payload = {
            "target": "http://192.168.100.5:8080",
            "scope": SCOPE_YAML,
            "simulation": True,
        }

        resp = client.post("/api/v1/assessments", json=payload)
        assert resp.status_code == 422
        assert "production" in resp.json()["detail"].lower()
    finally:
        monkeypatch.delenv("ARGUS_ENV", raising=False)
        monkeypatch.delenv("ARGUS_DEV_MODE", raising=False)
        get_settings.cache_clear()


def test_legacy_simulation_env_alias_still_works(monkeypatch: pytest.MonkeyPatch) -> None:
    """LE-01: Legacy ARGUS_SIMULATION_MODE=true sets EXECUTION_MODE=simulation."""
    monkeypatch.delenv("ARGUS_EXECUTION_MODE", raising=False)
    monkeypatch.setenv("ARGUS_SIMULATION_MODE", "true")
    get_settings.cache_clear()

    try:
        s = Settings()
        assert s.EXECUTION_MODE == "simulation"
        assert s.SIMULATION_MODE is True
    finally:
        get_settings.cache_clear()

