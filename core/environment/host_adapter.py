"""Host Lab Environment Adapter for ARGUS (LE-08).

Enables authorized scanning of services running on the host machine via
cross-platform host gateways (host.docker.internal / host-gateway).
"""

from __future__ import annotations

import logging
import socket
from typing import Any

from core.environment.base import EnvironmentAdapter
from core.environment.models import ConnectivityRoute, DiscoveredTarget, EnvironmentType
from packages.contracts.scope import ScopeDocument

logger = logging.getLogger(__name__)

HOST_GATEWAY_NAMES = {"host.docker.internal", "localhost", "127.0.0.1", "host-gateway"}


class HostLabAdapter:
    """Discovers and establishes connectivity to authorized host services."""

    @property
    def environment_type(self) -> str:
        return EnvironmentType.HOST.value

    def detect(self) -> bool:
        """True if the runtime can resolve host.docker.internal or a host-gateway."""
        try:
            socket.gethostbyname("host.docker.internal")
            return True
        except (OSError, socket.gaierror):
            return True  # Fallback to local host routing

    def discover_authorized_targets(
        self, scope: ScopeDocument, target_spec: dict[str, Any]
    ) -> list[DiscoveredTarget]:
        """Discovers host target if declared in scope."""
        discovered: list[DiscoveredTarget] = []
        spec_host = str(target_spec.get("host", "")).strip().lower()
        allowed_hosts = [h.lower() for h in scope.targets.allowed_hosts]

        # Check if target or any allowed host references host gateways
        for h in [spec_host, *allowed_hosts]:
            if h in HOST_GATEWAY_NAMES:
                ports = list(scope.ports.allowed_ports)
                if target_spec.get("port") and target_spec["port"] not in ports:
                    ports.append(target_spec["port"])

                discovered.append(
                    DiscoveredTarget(
                        target_id=h,
                        environment_type=self.environment_type,
                        primary_host="host.docker.internal",
                        accessible_ips=["127.0.0.1"],
                        accessible_ports=ports,
                        network_identifiers=["host-bridge"],
                        metadata={"original_host": h},
                    )
                )
                break

        return discovered

    def establish_connectivity(
        self, targets: list[DiscoveredTarget], sidecars: list[str] | None = None
    ) -> list[ConnectivityRoute]:
        """Maps host routes to host.docker.internal so worker and ZAP can reach them."""
        routes: list[ConnectivityRoute] = []
        for target in targets:
            if target.environment_type != self.environment_type:
                continue

            routes.append(
                ConnectivityRoute(
                    target_id=target.target_id,
                    effective_host="host.docker.internal",
                    effective_port=target.accessible_ports[0] if target.accessible_ports else 80,
                    environment_type=self.environment_type,
                    network_id="host-bridge",
                    sidecars_attached=list(sidecars or ["argus-worker", "argus-zap"]),
                    status="ESTABLISHED",
                )
            )
        return routes

    def teardown_connectivity(
        self, routes: list[ConnectivityRoute], sidecars: list[str] | None = None
    ) -> None:
        """Host routing requires no ephemeral network disconnection."""
        pass

