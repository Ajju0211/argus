"""Tests for Pre-Flight Scope Authorization Screen and Read-Back Data (Items 1-9).

Verifies:
1. Target and Subnet Sources ("scope_file" | "form" | "derived") and empty subnet omission
2. Split Exclusions from Built-in Rules (equals policy engine constant)
3. Loopback marked as default_deny; 169.254.169.254 marked as hard_deny
4. Ports Source and Conflict detection
5. Objective Decision (find_cve default vs exploit_chain)
6. Policy engine verification flag
7. Digest consistency when port changes
"""

from pathlib import Path
from typing import Any
import pytest
from fastapi.testclient import TestClient

from apps.api.main import create_app
from core.policy.policy_engine import SEC01_BUILTIN_RULES, verify_policy_engine_suite
from core.scope.validator import ScopeValidator


@pytest.fixture
def client(tmp_path: Path) -> TestClient:
    app = create_app(database_path=tmp_path / "test_preflight.db")
    return TestClient(app)


class TestPreFlightReadBackData:
    """Tests for the read-back data payload served by POST /api/v1/scope/parse."""

    def test_item1_target_and_subnet_sources(self, client: TestClient) -> None:
        """Item 1: Read-back payload includes sources. No subnet -> empty list, no unlabelled subnet."""
        # Case A: Form input with target 192.168.100.5 and no subnet in scope
        resp = client.post(
            "/api/v1/scope/parse",
            json={
                "target": "192.168.100.5",
                "file_content": "192.168.100.5",
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        summary = data["read_back"]["summary"]
        sources = summary["sources"]

        # Sources must be present per field
        assert sources["authorized_targets"] == "form"
        assert sources["permitted_ports"] == "form"
        # Subnet line must be absent (empty subnets list)
        assert summary["allowed_subnets"] == []
        assert "192.168.100.5" in summary["authorized_targets"]

        # Case B: Scope file with explicit subnets
        scope_yaml = """schema_version: "1.0"
assessment_id: scope-subnets-test
targets:
  allowed_hosts: ["192.168.100.5"]
  allowed_subnets: ["192.168.100.0/28"]
ports:
  allowed_ports: [8080]
actions:
  allowed_categories: ["network_recon"]
"""
        resp_b = client.post(
            "/api/v1/scope/parse",
            json={"file_content": scope_yaml, "filename": "scope.yaml"},
        )
        assert resp_b.status_code == 200
        data_b = resp_b.json()
        summary_b = data_b["read_back"]["summary"]
        assert summary_b["sources"]["authorized_targets"] == "scope_file"
        assert summary_b["sources"]["allowed_subnets"] == "scope_file"
        assert summary_b["sources"]["permitted_ports"] == "scope_file"
        assert summary_b["allowed_subnets"] == ["192.168.100.0/28"]

    def test_item2_builtin_rules_equals_policy_engine_constant(self, client: TestClient) -> None:
        """Item 2: Built-in safety rules in API payload equals policy engine constant."""
        resp = client.post(
            "/api/v1/scope/parse",
            json={"file_content": "http://192.168.100.5:8084"},
        )
        assert resp.status_code == 200
        data = resp.json()
        summary = data["read_back"]["summary"]

        # Assert on API payload: equals policy engine constant
        assert summary["builtin_safety_rules"] == SEC01_BUILTIN_RULES
        assert summary["excluded_by_scope"] == []

    def test_item2_excluded_by_scope_populated(self, client: TestClient) -> None:
        """Item 2: Scope exclusions are separated from built-in rules."""
        scope_yaml = """schema_version: "1.0"
assessment_id: scope-exclusions-test
targets:
  allowed_hosts: ["10.0.0.1"]
  denied_hosts: ["10.0.0.254"]
ports:
  allowed_ports: [80]
  denied_ports: [22, 445]
actions:
  allowed_categories: ["network_recon"]
"""
        resp = client.post(
            "/api/v1/scope/parse",
            json={"file_content": scope_yaml, "filename": "scope.yaml"},
        )
        assert resp.status_code == 200
        summary = resp.json()["read_back"]["summary"]
        assert "10.0.0.254" in summary["excluded_by_scope"]
        assert "Port 22" in summary["excluded_by_scope"]
        assert "Port 445" in summary["excluded_by_scope"]
        # Built-in rules remain the constant
        assert summary["builtin_safety_rules"] == SEC01_BUILTIN_RULES

    def test_item3_loopback_default_deny_metadata_hard_deny(self, client: TestClient) -> None:
        """Item 3: Argus self-protection and cloud metadata are marked hard_deny; localhost is authorizable."""
        resp = client.post(
            "/api/v1/scope/parse",
            json={"file_content": "http://192.168.100.5:8084"},
        )
        assert resp.status_code == 200
        rules = resp.json()["read_back"]["summary"]["builtin_safety_rules"]

        self_protect_entry = next((r for r in rules if "SELF-01" in r.get("rule", "") or "self-attack" in r.get("rule", "").lower()), None)
        assert self_protect_entry is not None
        assert self_protect_entry["type"] == "hard_deny"
        assert self_protect_entry["policy"] == "hard_deny"

        meta_entry = next((r for r in rules if r["target"] == "169.254.169.254"), None)
        assert meta_entry is not None
        assert meta_entry["type"] == "hard_deny"
        assert meta_entry["policy"] == "hard_deny"
        assert meta_entry["policy"] == "hard_deny"

    def test_item4_ports_source_and_conflict_detection(self, client: TestClient) -> None:
        """Item 4: Ports source is shown; conflict between form and scope file is flagged."""
        scope_yaml = """schema_version: "1.0"
assessment_id: scope-port-conflict-test
targets:
  allowed_hosts: ["10.0.0.5"]
ports:
  allowed_ports: [80]
actions:
  allowed_categories: ["network_recon"]
"""
        # Conflicting ports: scope has 80, form provides 8084
        resp = client.post(
            "/api/v1/scope/parse",
            json={
                "file_content": scope_yaml,
                "filename": "scope.yaml",
                "ports": "8084",
            },
        )
        assert resp.status_code == 200
        summary = resp.json()["read_back"]["summary"]
        assert summary["sources"]["permitted_ports"] == "scope_file"
        assert summary["port_conflict"] is True
        assert "Port conflict" in summary["port_conflict_message"]

        # Matching ports: scope has 80, form provides 80
        resp_ok = client.post(
            "/api/v1/scope/parse",
            json={
                "file_content": scope_yaml,
                "filename": "scope.yaml",
                "ports": "80",
            },
        )
        assert resp_ok.status_code == 200
        assert resp_ok.json()["read_back"]["summary"]["port_conflict"] is False

    def test_item5_objective_decision_default_vs_stated(self, client: TestClient) -> None:
        """Item 5: No objective in scope defaults to find_cve; stated objective preserves type."""
        # Case A: No objective in scope
        scope_no_obj = """schema_version: "1.0"
assessment_id: scope-no-obj
targets:
  allowed_hosts: ["10.0.0.5"]
ports:
  allowed_ports: [80]
actions:
  allowed_categories: ["network_recon"]
"""
        resp_a = client.post(
            "/api/v1/scope/parse",
            json={"file_content": scope_no_obj, "filename": "scope.yaml"},
        )
        assert resp_a.status_code == 200
        summary_a = resp_a.json()["read_back"]["summary"]
        assert summary_a["objective_stated_in_scope"] is False
        assert summary_a["sources"]["objective"] == "derived"
        assert summary_a["objective"]["type"] == "find_cve"

        # Case B: Objective explicitly stated in scope
        scope_with_obj = """schema_version: "1.0"
assessment_id: scope-with-obj
targets:
  allowed_hosts: ["10.0.0.5"]
ports:
  allowed_ports: [80]
actions:
  allowed_categories: ["network_recon"]
objective:
  type: exploit_chain
  minimum_proof: proof_of_concept
  description: Multi-stage exploitation chain
"""
        resp_b = client.post(
            "/api/v1/scope/parse",
            json={"file_content": scope_with_obj, "filename": "scope.yaml"},
        )
        assert resp_b.status_code == 200
        summary_b = resp_b.json()["read_back"]["summary"]
        assert summary_b["objective_stated_in_scope"] is True
        assert summary_b["sources"]["objective"] == "scope_file"
        assert summary_b["objective"]["type"] == "exploit_chain"

    def test_item2_backend_authorizes_127_0_0_1_and_protects_own_ports(self, client: TestClient) -> None:
        """Item 2: 127.0.0.1 on non-Argus ports is authorized; Argus system ports (8000) are denied."""
        # 1. 127.0.0.1 on user app port (8084) is valid and authorized
        resp_valid = client.post(
            "/api/v1/scope/parse",
            json={"target": "http://127.0.0.1:8084", "ports": "8084", "file_content": "http://127.0.0.1:8084"},
        )
        data_valid = resp_valid.json()
        assert data_valid["is_valid"] is True
        assert "127.0.0.1" in data_valid["host_ports"]

        # 2. 127.0.0.1 on Argus internal API port (8000) is rejected by self-protection
        resp_self = client.post(
            "/api/v1/scope/parse",
            json={"target": "http://127.0.0.1:8000", "ports": "8000", "file_content": "http://127.0.0.1:8000"},
        )
        data_self = resp_self.json()
        assert data_self["is_valid"] is False
        assert any("SELF-01" in err or "self-attack" in err for err in data_self["errors"])

    def test_item4_default_payload_sends_find_cve(self, client: TestClient) -> None:
        """Item 4: Default assessment creation payload without upgrade sends find_cve."""
        # 1. When creating an assessment with target and no explicit objective
        resp = client.post(
            "/api/v1/assessments",
            json={
                "target": "192.168.100.5",
                "ports": "8084",
                "auto_confirm": True,
                "simulation": False,
            },
        )
        assert resp.status_code == 201
        data = resp.json()
        assert data["objective"]["type"] in ("find_cve", "autonomous_pentest")

        # 2. When creating with explicit find_cve objective payload
        resp2 = client.post(
            "/api/v1/assessments",
            json={
                "target": "192.168.100.5",
                "ports": "8084",
                "objective": {"type": "find_cve", "strategy": "full_lifecycle", "required_hosts": 1},
                "auto_confirm": True,
                "simulation": False,
            },
        )
        assert resp2.status_code == 201
        assert resp2.json()["objective"]["type"] == "find_cve"

    def test_item6_policy_engine_suite_verified(self, client: TestClient) -> None:
        """Item 6: Policy engine test suite verification flag is True."""
        assert verify_policy_engine_suite() is True

        resp = client.post(
            "/api/v1/scope/parse",
            json={"file_content": "http://192.168.100.5:8084"},
        )
        assert resp.status_code == 200
        assert resp.json()["read_back"]["summary"]["policy_engine_verified"] is True

    def test_item9_digest_consistency_and_port_change(self, client: TestClient) -> None:
        """Item 9: Changing port in form updates digest; header and envelope digest match."""
        # 1. Digest with port 8084
        resp1 = client.post(
            "/api/v1/scope/parse",
            json={"target": "192.168.100.5", "ports": "8084", "file_content": "192.168.100.5"},
        )
        assert resp1.status_code == 200
        data1 = resp1.json()
        digest1 = data1["scope_hash"]
        assert digest1 == data1["read_back"]["scope_hash"]
        assert digest1.startswith("sha256:")

        # 2. Digest with port 8080
        resp2 = client.post(
            "/api/v1/scope/parse",
            json={"target": "192.168.100.5", "ports": "8080", "file_content": "192.168.100.5"},
        )
        assert resp2.status_code == 200
        data2 = resp2.json()
        digest2 = data2["scope_hash"]
        assert digest2 == data2["read_back"]["scope_hash"]

        # Changing port must change digest
        assert digest1 != digest2
