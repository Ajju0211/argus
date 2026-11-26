"""Environment Discovery Node for ARGUS LangGraph Orchestrator (LE-08).

Identifies the active execution environment and discovers authorized target endpoints
strictly within the boundaries of the judge scope document before reconnaissance begins.
"""

from __future__ import annotations

import logging
from typing import Any

from core.environment import (
    DiscoveredTarget,
    DockerLabAdapter,
    EnvironmentType,
    HostLabAdapter,
    IsolatedLabAdapter,
)
from engine.state import AssessmentState
from engine.targets import parse_target_spec

logger = logging.getLogger(__name__)


def run_environment_discovery_node(
    state: AssessmentState, orchestrator: Any
) -> dict[str, Any]:
    """Runs environment discovery strictly bounded by scope (LE-08)."""
    # If resuming a previous run where environment discovery is already cached, skip
    cached_env = state.get("environment_type")
    cached_targets = state.get("environment_discovered_targets")
    if cached_env and cached_targets:
        return {
            "environment_type": cached_env,
            "environment_discovered_targets": cached_targets,
        }

    scope = getattr(orchestrator, "scope", None)
    if not scope:
        return {
            "environment_type": EnvironmentType.ISOLATED_LAB.value,
            "environment_discovered_targets": [],
        }

    raw_target = state.get("target", {})
    target_spec = parse_target_spec(raw_target)

    # 1. Check Docker environment
    docker_adapter = DockerLabAdapter()
    if docker_adapter.detect():
        docker_targets = docker_adapter.discover_authorized_targets(scope, target_spec)
        if docker_targets:
            logger.info(
                "Discovered %d authorized Docker target(s): %s",
                len(docker_targets),
                [t.target_id for t in docker_targets],
            )
            return {
                "environment_type": EnvironmentType.DOCKER.value,
                "environment_discovered_targets": [t.model_dump() for t in docker_targets],
            }

    # 2. Check Host environment
    host_adapter = HostLabAdapter()
    host_targets = host_adapter.discover_authorized_targets(scope, target_spec)
    if host_targets:
        logger.info(
            "Discovered %d authorized Host target(s): %s",
            len(host_targets),
            [t.target_id for t in host_targets],
        )
        return {
            "environment_type": EnvironmentType.HOST.value,
            "environment_discovered_targets": [t.model_dump() for t in host_targets],
        }

    # 3. Fallback to direct isolated lab adapter
    direct_adapter = IsolatedLabAdapter()
    direct_targets = direct_adapter.discover_authorized_targets(scope, target_spec)
    logger.info(
        "Mapped %d authorized direct lab target(s): %s",
        len(direct_targets),
        [t.target_id for t in direct_targets],
    )
    return {
        "environment_type": EnvironmentType.ISOLATED_LAB.value,
        "environment_discovered_targets": [t.model_dump() for t in direct_targets],
    }

