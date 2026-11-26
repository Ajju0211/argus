"""Domain models for ARGUS Environment Discovery and Universal Connectivity."""

from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


class EnvironmentType(str, Enum):
    """Supported isolated lab target environments."""

    DOCKER = "docker"
    HOST = "host"
    ISOLATED_LAB = "isolated_lab"


class DiscoveredTarget(BaseModel):
    """Represents a discovered lab target endpoint and its underlying topology."""

    target_id: str
    environment_type: str
    primary_host: str
    accessible_ips: list[str] = Field(default_factory=list)
    accessible_ports: list[int] = Field(default_factory=list)
    network_identifiers: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ConnectivityRoute(BaseModel):
    """Represents an active, verified network route to an authorized target."""

    target_id: str
    effective_host: str
    effective_port: int
    environment_type: str
    network_id: str | None = None
    sidecars_attached: list[str] = Field(default_factory=list)
    status: str = "ESTABLISHED"  # ESTABLISHED | FAILED
    error_message: str | None = None

