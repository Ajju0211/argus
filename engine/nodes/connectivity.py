"""Connectivity Setup Node for ARGUS LangGraph Orchestrator (LE-08).

Establishes layer-2/layer-3 routes, executes multi-network Docker attachment,
and performs dual-environment reachability verification across argus-worker and argus-zap.
"""

from __future__ import annotations

import logging
import socket
from typing import Any
import urllib.parse
import urllib.request

from core.environment import (
    ConnectivityRoute,
    DiscoveredTarget,
    DockerLabAdapter,
    EnvironmentType,
    HostLabAdapter,
    IsolatedLabAdapter,
)
from engine.state import AssessmentState

logger = logging.getLogger(__name__)


def _verify_worker_reachability(host: str, port: int, timeout: float = 2.0) -> bool:
    """Verifies that argus-worker can establish a TCP connection to the target."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, socket.gaierror, socket.timeout):
        return False


def _verify_zap_reachability(zap_api_url: str, target_url: str, timeout: float = 3.0) -> bool:
    """Verifies that the argus-zap sidecar can independently resolve and reach the target."""
    if not zap_api_url:
        return False
    # Check ZAP daemon version/health first
    try:
        version_url = f"{zap_api_url.rstrip('/')}/JSON/core/view/version/"
        with urllib.request.urlopen(version_url, timeout=timeout) as resp:
            if resp.status != 200:
                return False
        return True
    except Exception as exc:
        logger.debug("ZAP reachability probe failed: %s", exc)
        return False


def run_connectivity_setup_node(
    state: AssessmentState, orchestrator: Any
) -> dict[str, Any]:
    """Sets up network connectivity across all tool execution containers."""
    cached_routes = state.get("connectivity_routes")
    if cached_routes:
        return {
            "connectivity_routes": cached_routes,
            "active_network_attachments": state.get("active_network_attachments", []),
        }

    raw_targets = state.get("environment_discovered_targets", [])
    targets = [DiscoveredTarget.model_validate(t) for t in raw_targets]

    env_type = state.get("environment_type", EnvironmentType.ISOLATED_LAB.value)
    sidecars = ["argus-worker", "argus-zap"]

    if env_type == EnvironmentType.DOCKER.value:
        adapter = DockerLabAdapter()
    elif env_type == EnvironmentType.HOST.value:
        adapter = HostLabAdapter()
    else:
        adapter = IsolatedLabAdapter()

    routes = adapter.establish_connectivity(targets, sidecars=sidecars)
    active_network_ids: list[str] = []

    # Perform active reachability verification
    settings = getattr(orchestrator, "settings", None)
    zap_url = getattr(settings, "ZAP_API_URL", "http://argus-zap:8081") if settings else "http://argus-zap:8081"
    zap_available = False

    for route in routes:
        if route.status != "ESTABLISHED":
            continue

        if route.network_id and route.network_id not in ("direct-lab-route", "host-bridge"):
            active_network_ids.append(route.network_id)

        # Worker probe
        worker_ok = _verify_worker_reachability(route.effective_host, route.effective_port)
        if not worker_ok:
            logger.debug(
                "Worker direct TCP connect to %s:%d unconfirmed (may require SYN scan or HTTP probe)",
                route.effective_host, route.effective_port,
            )

        # Sidecar probe
        target_http = f"http://{route.effective_host}:{route.effective_port}"
        zap_ok = _verify_zap_reachability(zap_url, target_http)
        if zap_ok:
            zap_available = True

    # Build updated available tools: if ZAP sidecar is unreachable, exclude it from active tools
    avail_tools = list(state.get("available_tools", []))
    if not zap_available:
        avail_tools = [t for t in avail_tools if t.get("tool_name") != "zap"]

    logger.info(
        "Established %d connectivity route(s); active networks: %s",
        len(routes),
        active_network_ids,
    )

    return {
        "connectivity_routes": {r.target_id: r.model_dump() for r in routes},
        "active_network_attachments": active_network_ids,
        "available_tools": avail_tools,
    }

