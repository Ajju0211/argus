"""Unit tests for ARGUS Environment Discovery and Universal Connectivity Subsystem (LE-08).

Validates:
1. DockerAPIClient least-privilege path whitelist enforcement (blocking container creation/exec).
2. Authorized-first Docker container discovery.
3. Universal connectivity routing and dual-tool attachment across worker and ZAP sidecars.
4. HostLabAdapter and IsolatedLabAdapter fallback behaviors.
5. LangGraph node integration (environment_discovery -> connectivity_setup -> recon).
6. Early termination in ReAct loop upon objective fulfillment.
"""

from unittest.mock import MagicMock, patch
import pytest

from core.environment import (
    ConnectivityRoute,
    DiscoveredTarget,
    DockerAPIClient,
    DockerLabAdapter,
    EnvironmentType,
    HostLabAdapter,
    IsolatedLabAdapter,
)
from engine.graph import AssessmentOrchestrator, create_initial_state
from engine.nodes.connectivity import run_connectivity_setup_node
from engine.nodes.env_discovery import run_environment_discovery_node
from packages.contracts.actions import AssessmentDecision, DecisionType
from packages.contracts.scope import ScopeDocument, normalize_scope


@pytest.fixture
def mock_scope() -> ScopeDocument:
    """Fixture providing an authorized test scope document."""
    data = {
        "schema_version": "1.0",
        "assessment_id": "asm-env-test-001",
        "targets": {
            "allowed_hosts": ["ctf-web", "lab-target", "host.docker.internal"],
            "allowed_subnets": ["172.22.0.0/16"],
        },
        "ports": {"allowed_ports": [80, 443, 8080]},
        "actions": {
            "allowed_categories": ["network_recon", "service_fingerprint", "active_template_check"]
        },
    }
    return normalize_scope(data)


class TestDockerAPIClientSecurity:
    """Tests that DockerAPIClient strictly enforces the least-privilege API whitelist."""

    def test_permitted_get_paths(self) -> None:
        client = DockerAPIClient("http://mock-proxy:2375")
        # Should not raise PermissionError for whitelisted GET paths
        client._validate_path("GET", "/_ping")
        client._validate_path("GET", "/v1.43/networks")
        client._validate_path("GET", "/networks/net-1234")
        client._validate_path("GET", "/containers/ctf-web/json")
        client._validate_path("GET", "/v1.43/containers/ctf-web-01/json")

    def test_permitted_post_paths(self) -> None:
        client = DockerAPIClient("http://mock-proxy:2375")
        # Should not raise PermissionError for whitelisted network connect/disconnect
        client._validate_path("POST", "/networks/net-1234/connect")
        client._validate_path("POST", "/v1.43/networks/net-1234/disconnect")

    def test_forbidden_container_creation_blocked(self) -> None:
        client = DockerAPIClient("http://mock-proxy:2375")
        with pytest.raises(PermissionError, match="violates ARGUS least-privilege"):
            client._validate_path("POST", "/containers/create")

    def test_forbidden_exec_blocked(self) -> None:
        client = DockerAPIClient("http://mock-proxy:2375")
        with pytest.raises(PermissionError, match="violates ARGUS least-privilege"):
            client._validate_path("POST", "/containers/ctf-web/exec")

    def test_forbidden_delete_blocked(self) -> None:
        client = DockerAPIClient("http://mock-proxy:2375")
        with pytest.raises(PermissionError, match="violates ARGUS least-privilege"):
            client._validate_path("DELETE", "/networks/net-1234")


class TestDockerLabAdapter:
    """Tests authorized-first Docker container discovery and network attachment."""

    def test_authorized_first_discovery_only_queries_scoped_hosts(self, mock_scope: ScopeDocument) -> None:
        mock_client = MagicMock(spec=DockerAPIClient)
        mock_client.is_available.return_value = True

        # Simulate inspect_container returning data only for 'ctf-web'
        def mock_inspect(name: str):
            if name == "ctf-web":
                return {
                    "Id": "abc123456789",
                    "Name": "/ctf-web",
                    "NetworkSettings": {
                        "Networks": {
                            "ctf_network": {
                                "NetworkID": "net_ctf_id",
                                "IPAddress": "172.22.0.5",
                            }
                        },
                        "Ports": {"8080/tcp": None},
                    },
                }
            return None

        mock_client.inspect_container.side_effect = mock_inspect

        adapter = DockerLabAdapter(client=mock_client)
        targets = adapter.discover_authorized_targets(mock_scope, {"host": "ctf-web", "port": 8080})

        assert len(targets) == 1
        assert targets[0].target_id == "ctf-web"
        assert targets[0].accessible_ips == ["172.22.0.5"]
        assert targets[0].accessible_ports == [8080]
        assert "net_ctf_id" in targets[0].network_identifiers

        # Assert client was only called for scoped hosts, never listed all containers
        mock_client.list_networks.assert_not_called()

    def test_establish_connectivity_attaches_worker_and_zap(self) -> None:
        mock_client = MagicMock(spec=DockerAPIClient)
        mock_client.connect_container.return_value = True

        adapter = DockerLabAdapter(client=mock_client)
        discovered = [
            DiscoveredTarget(
                target_id="ctf-web",
                environment_type=EnvironmentType.DOCKER.value,
                primary_host="ctf-web",
                accessible_ips=["172.22.0.5"],
                accessible_ports=[8080],
                network_identifiers=["net_ctf_id"],
            )
        ]

        routes = adapter.establish_connectivity(discovered, sidecars=["argus-worker", "argus-zap"])
        assert len(routes) == 1
        assert routes[0].status == "ESTABLISHED"
        assert routes[0].effective_host == "ctf-web"
        assert routes[0].network_id == "net_ctf_id"
        assert "argus-worker" in routes[0].sidecars_attached
        assert "argus-zap" in routes[0].sidecars_attached

        # Verify dual connection calls
        mock_client.connect_container.assert_any_call("net_ctf_id", "argus-worker")
        mock_client.connect_container.assert_any_call("net_ctf_id", "argus-zap")


class TestHostAndIsolatedLabAdapters:
    """Tests HostLabAdapter and IsolatedLabAdapter fallbacks."""

    def test_host_adapter_maps_host_gateway(self, mock_scope: ScopeDocument) -> None:
        adapter = HostLabAdapter()
        targets = adapter.discover_authorized_targets(mock_scope, {"host": "host.docker.internal", "port": 8080})
        assert len(targets) == 1
        assert targets[0].environment_type == EnvironmentType.HOST.value
        assert targets[0].primary_host == "host.docker.internal"

        routes = adapter.establish_connectivity(targets)
        assert len(routes) == 1
        assert routes[0].effective_host == "host.docker.internal"
        assert routes[0].status == "ESTABLISHED"

    def test_isolated_lab_adapter_direct_route(self, mock_scope: ScopeDocument) -> None:
        adapter = IsolatedLabAdapter()
        targets = adapter.discover_authorized_targets(mock_scope, {"host": "lab-target", "port": 80})
        assert len(targets) == 1
        assert targets[0].environment_type == EnvironmentType.ISOLATED_LAB.value

        routes = adapter.establish_connectivity(targets)
        assert len(routes) == 1
        assert routes[0].effective_host == "lab-target"
        assert routes[0].status == "ESTABLISHED"


class TestLangGraphNodesAndWorkflow:
    """Tests the LangGraph environment_discovery and connectivity_setup nodes."""

    @patch("engine.nodes.env_discovery.DockerLabAdapter")
    def test_environment_discovery_node(self, mock_docker_cls: MagicMock, mock_scope: ScopeDocument) -> None:
        mock_docker_inst = MagicMock()
        mock_docker_inst.detect.return_value = True
        mock_docker_inst.discover_authorized_targets.return_value = [
            DiscoveredTarget(
                target_id="ctf-web",
                environment_type=EnvironmentType.DOCKER.value,
                primary_host="ctf-web",
                accessible_ips=["172.22.0.5"],
                accessible_ports=[8080],
                network_identifiers=["net_ctf_id"],
            )
        ]
        mock_docker_cls.return_value = mock_docker_inst

        orchestrator = MagicMock()
        orchestrator.scope = mock_scope

        initial_state = create_initial_state(
            assessment_id="asm-test-01",
            target={"type": "web", "value": "http://ctf-web:8080"},
            objective={"find_cve": True},
            scope=mock_scope,
            scope_yaml_raw="",
        )

        update = run_environment_discovery_node(initial_state, orchestrator)
        assert update["environment_type"] == EnvironmentType.DOCKER.value
        assert len(update["environment_discovered_targets"]) == 1
        assert update["environment_discovered_targets"][0]["target_id"] == "ctf-web"

    @patch("engine.nodes.connectivity.DockerLabAdapter")
    @patch("engine.nodes.connectivity._verify_worker_reachability", return_value=True)
    @patch("engine.nodes.connectivity._verify_zap_reachability", return_value=True)
    def test_connectivity_setup_node(
        self,
        mock_zap_verify: MagicMock,
        mock_worker_verify: MagicMock,
        mock_docker_cls: MagicMock,
        mock_scope: ScopeDocument,
    ) -> None:
        mock_docker_inst = MagicMock()
        mock_docker_inst.establish_connectivity.return_value = [
            ConnectivityRoute(
                target_id="ctf-web",
                effective_host="ctf-web",
                effective_port=8080,
                environment_type=EnvironmentType.DOCKER.value,
                network_id="net_ctf_id",
                sidecars_attached=["argus-worker", "argus-zap"],
                status="ESTABLISHED",
            )
        ]
        mock_docker_cls.return_value = mock_docker_inst

        orchestrator = MagicMock()
        orchestrator.scope = mock_scope

        state = create_initial_state(
            assessment_id="asm-test-02",
            target={"type": "web", "value": "http://ctf-web:8080"},
            objective={"find_cve": True},
            scope=mock_scope,
            scope_yaml_raw="",
        )
        state["environment_type"] = EnvironmentType.DOCKER.value
        state["environment_discovered_targets"] = [
            {
                "target_id": "ctf-web",
                "environment_type": EnvironmentType.DOCKER.value,
                "primary_host": "ctf-web",
                "accessible_ips": ["172.22.0.5"],
                "accessible_ports": [8080],
                "network_identifiers": ["net_ctf_id"],
                "metadata": {},
            }
        ]

        update = run_connectivity_setup_node(state, orchestrator)
        assert "connectivity_routes" in update
        assert "ctf-web" in update["connectivity_routes"]
        assert update["connectivity_routes"]["ctf-web"]["status"] == "ESTABLISHED"
        assert "net_ctf_id" in update["active_network_attachments"]

    def test_early_termination_on_objective_completion(self, mock_scope: ScopeDocument) -> None:
        """Confirms that LangGraph terminates early as soon as objective criteria are verified."""
        orchestrator = AssessmentOrchestrator(
            scope=mock_scope,
            model_gateway=lambda p: AssessmentDecision(
                decision_type=DecisionType.OBJECTIVE_ACHIEVED,
                completion_summary="Objective fully achieved in isolated lab.",
            ),
        )

        state = create_initial_state(
            assessment_id="asm-test-03",
            target={"type": "web", "value": "http://ctf-web:8080"},
            objective={"find_cve": True},
            scope=mock_scope,
            scope_yaml_raw="",
        )
        state["completion"]["is_completed"] = True
        state["completion"]["outcome"] = "SUCCESS"

        next_node = orchestrator._should_continue_from_completion(state)
        assert next_node == "report"
