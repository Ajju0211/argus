import re
import pytest
from fastapi.testclient import TestClient
from apps.api.main import create_app

def test_capabilities_ui_contract(tmp_path):
    db_path = str(tmp_path / "test.db")
    artifacts_dir = str(tmp_path / "artifacts")
    app = create_app(database_path=db_path, artifacts_dir=artifacts_dir)
    client = TestClient(app)

    response = client.get("/api/v1/capabilities")
    assert response.status_code == 200
    data = response.json()

    # Required top-level keys
    assert "execution_mode" in data
    assert "bifrost_reachable" in data
    assert "zap_reachable" in data
    assert "template_count" in data
    assert "template_hash" in data
    assert "tools" in data
    assert isinstance(data["tools"], list)
    assert len(data["tools"]) > 0

    # Ensure no secrets or internal host paths leaked in reason or anywhere in tools
    for tool in data["tools"]:
        assert "name" in tool
        assert "tool" in tool
        assert "available" in tool
        assert "risk" in tool
        assert "category" in tool
        
        reason = tool.get("reason")
        if reason:
            # Check that absolute machine directories like /Users/... /private/... are sanitized
            assert not re.search(r"/(?:Users|private|home)/", reason), f"Reason leaked internal path: {reason}"

    # Execution mode must be either 'live' or 'simulation'
    assert data["execution_mode"] in ("live", "simulation")

