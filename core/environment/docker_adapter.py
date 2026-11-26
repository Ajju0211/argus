"""Docker Lab Environment Adapter for ARGUS (LE-08, SEC-01).

Implements authorized-first container discovery and dynamic multi-network
attachment across argus-worker and argus-zap without touching unrelated containers.
"""

from __future__ import annotations

import logging
from typing import Any

from core.environment.base import EnvironmentAdapter
from core.environment.docker_client import DockerAPIClient
from core.environment.models import ConnectivityRoute, DiscoveredTarget, EnvironmentType
from packages.contracts.scope import ScopeDocument

logger = logging.getLogger(__name__)


class DockerLabAdapter:
    """Discovers and connects to authorized Docker lab containers and networks."""

    def __init__(self, client: DockerAPIClient | None = None) -> None:
        self.client = client or DockerAPIClient()

    @property
    def environment_type(self) -> str:
        return EnvironmentType.DOCKER.value

    def detect(self) -> bool:
        """True if the Docker Engine API (or proxy) is available and responsive."""
        return self.client.is_available()

    def discover_authorized_targets(
        self, scope: ScopeDocument, target_spec: dict[str, Any]
    ) -> list[DiscoveredTarget]:
        """Discovers authorized containers strictly by querying scope.targets.allowed_hosts first.

        Unrelated containers on the Docker daemon are NEVER listed or inspected.
        """
        discovered: list[DiscoveredTarget] = []
        allowed_hosts = set(scope.targets.allowed_hosts)

        # Include all allowed_hosts as candidates, plus spec_host if permitted
        spec_host = str(target_spec.get("host", "")).strip()
        candidate_names = list(allowed_hosts)
        if spec_host and spec_host in allowed_hosts and spec_host not in candidate_names:
            candidate_names.insert(0, spec_host)

        for candidate_name in candidate_names:
            if not candidate_name:
                continue

            container_data = self.client.inspect_container(candidate_name)
            if not container_data:
                continue

            # Target confirmed as an authorized Docker container
            networks = container_data.get("NetworkSettings", {}).get("Networks", {})
            accessible_ips: list[str] = []
            network_ids: list[str] = []

            for net_name, net_info in networks.items():
                ip = net_info.get("IPAddress")
                if ip:
                    accessible_ips.append(ip)
                net_id = net_info.get("NetworkID") or net_name
                if net_id:
                    network_ids.append(net_id)

            ports_dict = container_data.get("NetworkSettings", {}).get("Ports") or {}
            listening_ports: list[int] = []
            for p_spec in ports_dict:
                if "/" in p_spec:
                    raw_p = p_spec.split("/")[0]
                    if raw_p.isdigit():
                        listening_ports.append(int(raw_p))

            discovered.append(
                DiscoveredTarget(
                    target_id=candidate_name,
                    environment_type=self.environment_type,
                    primary_host=candidate_name,
                    accessible_ips=accessible_ips,
                    accessible_ports=listening_ports,
                    network_identifiers=network_ids,
                    metadata={
                        "container_id": container_data.get("Id", "")[:12],
                        "container_name": container_data.get("Name", "").lstrip("/"),
                    },
                )
            )

        return discovered

    def establish_connectivity(
        self, targets: list[DiscoveredTarget], sidecars: list[str] | None = None
    ) -> list[ConnectivityRoute]:
        """Attaches argus-worker and active sidecars (e.g. argus-zap) to target Docker networks."""
        routes: list[ConnectivityRoute] = []
        target_sidecars = list(sidecars or ["argus-worker", "argus-zap"])

        for target in targets:
            if target.environment_type != self.environment_type:
                continue

            attached_sidecars: list[str] = []
            network_id_used: str | None = None

            for net_id in target.network_identifiers:
                all_connected = True
                for container_name in target_sidecars:
                    ok = self.client.connect_container(net_id, container_name)
                    if ok:
                        if container_name not in attached_sidecars:
                            attached_sidecars.append(container_name)
                    else:
                        all_connected = False

                if attached_sidecars:
                    network_id_used = net_id
                    break

            status = "ESTABLISHED" if attached_sidecars else "FAILED"
            routes.append(
                ConnectivityRoute(
                    target_id=target.target_id,
                    effective_host=target.primary_host,
                    effective_port=target.accessible_ports[0] if target.accessible_ports else 80,
                    environment_type=self.environment_type,
                    network_id=network_id_used,
                    sidecars_attached=attached_sidecars,
                    status=status,
                    error_message=None if status == "ESTABLISHED" else "Failed to attach containers to target network",
                )
            )

        return routes

    def teardown_connectivity(
        self, routes: list[ConnectivityRoute], sidecars: list[str] | None = None
    ) -> None:
        """Disconnects ephemeral network attachments upon assessment termination."""
        target_sidecars = list(sidecars or ["argus-worker", "argus-zap"])
        for route in routes:
            if route.environment_type != self.environment_type or not route.network_id:
                continue
            for container_name in target_sidecars:
                try:
                    self.client.disconnect_container(route.network_id, container_name)
                except Exception as exc:
                    logger.debug("Teardown disconnect for '%s' failed: %s", container_name, exc)

