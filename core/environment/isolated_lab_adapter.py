"""Isolated Lab Direct Environment Adapter for ARGUS (LE-08).

Handles explicitly authorized private IP, VM, and lab subnet targets without
assuming broad network or public internet exposure.
"""

from __future__ import annotations

import logging
from typing import Any

from core.environment.base import EnvironmentAdapter
from core.environment.models import ConnectivityRoute, DiscoveredTarget, EnvironmentType
from packages.contracts.scope import ScopeDocument

logger = logging.getLogger(__name__)


class IsolatedLabAdapter:
    """Discovers and establishes connectivity to authorized isolated lab IP / VM targets."""

    @property
    def environment_type(self) -> str:
        return EnvironmentType.ISOLATED_LAB.value

    def detect(self) -> bool:
        """Always active as default fallback for explicitly scoped lab targets."""
        return True

    def discover_authorized_targets(
        self, scope: ScopeDocument, target_spec: dict[str, Any]
    ) -> list[DiscoveredTarget]:
        """Discovers authorized lab targets matching scope.targets.allowed_hosts."""
        discovered: list[DiscoveredTarget] = []
        spec_host = str(target_spec.get("host", "")).strip()
        allowed_hosts = list(scope.targets.allowed_hosts)

        target_candidates: list[str] = []
        if spec_host and spec_host not in target_candidates:
            target_candidates.append(spec_host)
        for h in allowed_hosts:
            if h and h not in target_candidates:
                target_candidates.append(h)
        for s in scope.targets.allowed_subnets:
            if s and s not in target_candidates:
                target_candidates.append(s)

        for cand in target_candidates:
            if not cand:
                continue

            ports = list(scope.ports.allowed_ports)
            if target_spec.get("port") and target_spec["port"] not in ports:
                ports.append(target_spec["port"])

            discovered.append(
                DiscoveredTarget(
                    target_id=cand,
                    environment_type=self.environment_type,
                    primary_host=cand,
                    accessible_ips=[cand],
                    accessible_ports=ports,
                    network_identifiers=["direct-lab-route"],
                    metadata={"target": cand},
                )
            )

        return discovered

    def establish_connectivity(
        self, targets: list[DiscoveredTarget], sidecars: list[str] | None = None
    ) -> list[ConnectivityRoute]:
        """Maps direct lab routes for worker and sidecars."""
        routes: list[ConnectivityRoute] = []
        for target in targets:
            if target.environment_type != self.environment_type:
                continue

            routes.append(
                ConnectivityRoute(
                    target_id=target.target_id,
                    effective_host=target.primary_host,
                    effective_port=target.accessible_ports[0] if target.accessible_ports else 80,
                    environment_type=self.environment_type,
                    network_id="direct-lab-route",
                    sidecars_attached=list(sidecars or ["argus-worker", "argus-zap"]),
                    status="ESTABLISHED",
                )
            )
        return routes

    def teardown_connectivity(
        self, routes: list[ConnectivityRoute], sidecars: list[str] | None = None
    ) -> None:
        """Direct routes require no network disconnection."""
        pass

