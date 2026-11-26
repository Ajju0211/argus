"""Test suite for multi-network, multi-subnet, and multi-port scanning (Spec 12, LE-08, DP-05)."""

import tempfile
import yaml
import pytest
from core.evidence.evidence_vault import EvidenceVault
from core.policy.policy_engine import PolicyEngine
from core.scope.natural_language import resolve_natural_language
from core.scope.validator import ScopeValidator
from engine.graph import AssessmentOrchestrator
from engine.state import AssessmentState, ExecutionBudget, CancellationState, RecoveryState, CompletionEvaluation
from packages.contracts.actions import ActionProposal
from packages.contracts.scope import normalize_scope


class TestMultiNetworkScopeIntake:
    """Verifies that operators can declare multiple networks with different ports."""

    def test_natural_language_resolves_multiple_subnets_and_hosts(self):
        text = (
            "Please assess network 192.168.1.0/24 on port 80 and network 10.0.0.0/24 on port 8080, "
            "and also audit target http://172.16.50.5:8443. Keep everything else out of scope."
        )
        res = resolve_natural_language(text)
        assert res.is_natural_language is True
        assert res.scope is not None

        scope_dict = res.scope
        targets = scope_dict["targets"]
        ports = scope_dict["ports"]

        # Subnets
        assert "192.168.1.0/24" in targets["allowed_subnets"]
        assert "10.0.0.0/24" in targets["allowed_subnets"]
        # Hosts
        assert "172.16.50.5" in targets["allowed_hosts"]
        # Ports
        assert 80 in ports["allowed_ports"]
        assert 8080 in ports["allowed_ports"]
        assert 8443 in ports["allowed_ports"]

    def test_derive_autonomous_scope_multiple_targets_and_subnets(self):
        target_input = "192.168.1.0/24, 10.0.0.0/24, 172.16.1.10:8000"
        doc = ScopeValidator.derive_autonomous_scope(target_input, ports="80, 8080, 8000")

        assert "192.168.1.0/24" in doc.targets.allowed_subnets
        assert "10.0.0.0/24" in doc.targets.allowed_subnets
        assert "172.16.1.10" in doc.targets.allowed_hosts
        assert 8000 in doc.ports.allowed_ports
        assert 80 in doc.ports.allowed_ports
        assert 8080 in doc.ports.allowed_ports

    def test_scope_read_back_host_table_includes_subnets(self):
        scope_data = {
            "schema_version": "1.0",
            "assessment_id": "asm-multi-net",
            "name": "Multi-Network Engagement",
            "targets": {
                "allowed_hosts": ["app.internal"],
                "allowed_subnets": ["192.168.10.0/24", "10.10.0.0/24"],
                "denied_hosts": [],
            },
            "ports": {
                "allowed_ports": [80, 443, 8080],
                "denied_ports": [22],
            },
            "actions": {
                "allowed_categories": ["network_recon", "web_crawl"],
            },
        }
        raw_yaml = yaml.safe_dump(scope_data)
        result = ScopeValidator.parse_input(raw_yaml)
        assert result.is_valid is True
        assert result.read_back is not None

        table_hosts = [row["host"] for row in result.read_back.summary.host_table]
        assert "app.internal" in table_hosts
        assert "192.168.10.0/24" in table_hosts
        assert "10.10.0.0/24" in table_hosts


class TestMultiNetworkPolicyEngine:
    """Verifies that PolicyEngine authorizes actions across multiple networks and discrete hosts."""

    def test_policy_authorizes_hosts_inside_any_allowed_subnet(self):
        scope = normalize_scope({
            "schema_version": "1.0",
            "assessment_id": "asm-multi-net-pe",
            "name": "Multi-Net Policy",
            "targets": {
                "allowed_hosts": ["web-entry.internal"],
                "allowed_subnets": ["192.168.50.0/24", "10.200.0.0/24"],
            },
            "ports": {
                "allowed_ports": [80, 8080, 9000],
                "denied_ports": [22],
            },
            "actions": {
                "allowed_categories": ["network_recon", "web_crawl", "service_fingerprint"],
            },
        })
        pe = PolicyEngine(scope)

        # 1. Discrete entry host
        p1 = ActionProposal(
            action_id="act-1",
            target_host="web-entry.internal",
            target_port=80,
            tool_name="http_probe",
            action_category="web_crawl",
            arguments={"target": "http://web-entry.internal:80"},
            rationale="Test crawl",
            expected_evidence="HTTP status",
        )
        assert pe.evaluate(p1).approved is True

        # 2. Host inside first subnet
        p2 = ActionProposal(
            action_id="act-2",
            target_host="192.168.50.15",
            target_port=8080,
            tool_name="nmap",
            action_category="network_recon",
            arguments={"target": "192.168.50.15", "ports": "8080"},
            rationale="Test recon",
            expected_evidence="Port open",
        )
        assert pe.evaluate(p2).approved is True

        # 3. Host inside second subnet
        p3 = ActionProposal(
            action_id="act-3",
            target_host="10.200.0.99",
            target_port=9000,
            tool_name="http_probe",
            action_category="service_fingerprint",
            arguments={"target": "http://10.200.0.99:9000"},
            rationale="Test probe",
            expected_evidence="HTTP banner",
        )
        assert pe.evaluate(p3).approved is True

        # 4. Host outside all subnets and allowed_hosts
        p4 = ActionProposal(
            action_id="act-4",
            target_host="172.31.0.5",
            target_port=80,
            tool_name="nmap",
            action_category="network_recon",
            arguments={"target": "172.31.0.5", "ports": "80"},
            rationale="Test recon unauthorized",
            expected_evidence="Port open",
        )
        assert pe.evaluate(p4).approved is False


class TestMultiNetworkReconExecution:
    """Verifies that recon_node discovers targets across multiple networks and ports."""

    def test_recon_scans_all_authorized_networks_and_hosts(self):
        scope = normalize_scope({
            "schema_version": "1.0",
            "assessment_id": "asm-multi-recon",
            "name": "Multi-Recon Test",
            "targets": {
                "allowed_hosts": ["primary.internal"],
                "allowed_subnets": ["192.168.1.0/24", "10.0.0.0/24"],
            },
            "ports": {
                "allowed_ports": [80, 8080, 9000],
            },
            "actions": {
                "allowed_categories": ["network_recon", "service_fingerprint"],
            },
        })

        executed_targets: list[str] = []

        def mock_tool_executor(proposal: ActionProposal) -> tuple[int, str, str]:
            target = proposal.target_host
            executed_targets.append(target)
            if target == "192.168.1.0/24":
                output = (
                    "Nmap scan report for 192.168.1.10\n"
                    "Host is up.\n"
                    "PORT     STATE SERVICE VERSION\n"
                    "80/tcp   open  http    Apache/2.4.50\n"
                )
                return 0, output, ""
            elif target == "10.0.0.0/24":
                output = (
                    "Nmap scan report for 10.0.0.22\n"
                    "Host is up.\n"
                    "PORT     STATE SERVICE VERSION\n"
                    "8080/tcp open  http-proxy nginx/1.20\n"
                )
                return 0, output, ""
            elif target == "primary.internal":
                output = (
                    "Nmap scan report for primary.internal (192.168.1.5)\n"
                    "Host is up.\n"
                    "PORT     STATE SERVICE VERSION\n"
                    "9000/tcp open  cslistener\n"
                )
                return 0, output, ""
            return 0, "HTTP/1.1 200 OK\r\nServer: MockServer\r\n\r\nOK", ""

        with tempfile.TemporaryDirectory() as tmpdir:
            vault = EvidenceVault(base_dir=tmpdir)
            orchestrator = AssessmentOrchestrator(
                scope=scope,
                evidence_vault=vault,
                tool_executor=mock_tool_executor,
                simulation_mode=False,
            )

            state: AssessmentState = {
                "assessment_id": "asm-multi-recon",
                "target": {"type": "web", "value": "http://primary.internal:9000"},
                "assessment_objective": {"type": "find_cve"},
                "scope_id": "scope-multi",
                "scope_version": "1.0",
                "scope_snapshot_hash": "sha256:abc",
                "status": "RUNNING",
                "tool_registry_version": "1.0",
                "available_tools": [
                    {"tool_name": "nmap", "categories": ["network_recon"]},
                    {"tool_name": "http_probe", "categories": ["service_fingerprint"]},
                ],
                "capabilities": [],
                "environment_type": "isolated_lab",
                "environment_discovered_targets": [],
                "connectivity_routes": {},
                "active_network_attachments": [],
                "discovered_assets": [],
                "unauthorized_discovered_assets": [],
                "discovered_services": [],
                "observations": [],
                "research_refs": [],
                "latest_research": None,
                "research_history": [],
                "footholds": [],
                "current_strategy": "INITIAL_RECON",
                "current_action": None,
                "resolved_ip": None,
                "action_history": [],
                "executed_actions": [],
                "chain_progress": [],
                "chain_summary": {},
                "blocked_actions": [],
                "evidence_refs": [],
                "findings": [],
                "rejected_findings": [],
                "execution_mode": "live",
                "simulation_mode": False,
                "report_markdown": "",
                "report_path": None,
                "telemetry": [],
                "langfuse_trace_id": None,
                "langfuse_session_id": None,
                "budget": ExecutionBudget().model_dump(),
                "cancellation": CancellationState().model_dump(),
                "recovery": RecoveryState().model_dump(),
                "completion": CompletionEvaluation().model_dump(),
                "failure_diagnosis": None,
                "replan_count": 0,
                "started_at": "2026-11-14T00:00:00Z",
                "deadline_at": None,
                "stop_reason": None,
                "context_summary": None,
            }

            result = orchestrator.recon_node(state)

            # All 3 network targets (primary.internal, 192.168.1.0/24, 10.0.0.0/24) were reconnoitered
            assert "primary.internal" in executed_targets
            assert "192.168.1.0/24" in executed_targets
            assert "10.0.0.0/24" in executed_targets

            # Discovered assets populated across the networks
            assets = result["discovered_assets"]
            assert "primary.internal" in assets or "192.168.1.5" in assets
            assert "192.168.1.10" in assets
            assert "10.0.0.22" in assets

            # Discovered services across multiple networks with their different ports
            services = result["discovered_services"]
            service_ports = {s["port"] for s in services}
            assert 80 in service_ports
            assert 8080 in service_ports
            assert 9000 in service_ports

            # Cryptographic evidence generated for each target
            evidence_refs = result["evidence_refs"]
            assert len(evidence_refs) >= 3
            for ref in evidence_refs:
                assert ref["evidence_id"] is not None
                assert ref["sha256"] is not None
                # Verify evidence exists in vault
                content = vault.get_artifact(state["assessment_id"], ref["evidence_id"])
                assert content is not None
