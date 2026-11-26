"""Base interfaces for environment adapters."""

from typing import Any, Protocol, runtime_checkable

from core.environment.models import ConnectivityRoute, DiscoveredTarget
from packages.contracts.scope import ScopeDocument


@runtime_checkable
class EnvironmentAdapter(Protocol):
    """Protocol for isolated lab environment discovery and network connectivity."""

    @property
    def environment_type(self) -> str:
        """The environment identifier (e.g., 'docker', 'host', 'isolated_lab')."""
        ...

    def detect(self) -> bool:
        """Determines if this environment adapter is supported/available in the current runtime."""
        ...

    def discover_authorized_targets(
        self, scope: ScopeDocument, target_spec: dict[str, Any]
    ) -> list[DiscoveredTarget]:
        """Discovers authorized topology strictly filtered by the judge scope document."""
        ...

    def establish_connectivity(
        self, targets: list[DiscoveredTarget], sidecars: list[str]
    ) -> list[ConnectivityRoute]:
        """Establishes network connectivity across the worker and any active sidecars."""
        ...

    def teardown_connectivity(
        self, routes: list[ConnectivityRoute], sidecars: list[str]
    ) -> None:
        """Disconnects ephemeral networks and cleans up state on assessment termination."""
        ...

