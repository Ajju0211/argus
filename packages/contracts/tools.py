"""Tool Capability and Manifest Contracts for ARGUS (D-01, D-06, TR-01).

Defines immutable Pydantic contracts for tool capabilities, permissions,
limitations, execution manifests, and invocation results.
"""

from typing import Any, Literal
from pydantic import BaseModel, ConfigDict, Field


class ToolPermission(BaseModel):
    """Explicit security permissions required by a tool adapter."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    network_egress: bool = True
    filesystem_read: list[str] = Field(default_factory=list)
    filesystem_write: list[str] = Field(default_factory=list)
    service_access: list[str] = Field(default_factory=list)  # e.g. ["zap", "bifrost"]
    handles_secrets: bool = False


class ToolCapability(BaseModel):
    """Discrete security capability offered by a tool adapter."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str  # e.g. "service_fingerprint", "cve_verification", "web_crawl"
    description: str
    observation_types: list[str]  # e.g. ["service_version", "vuln_candidate"]
    action_categories: list[str]  # e.g. ["network_recon", "active_template_check"]
    requires_active_verification: bool = False


class ToolManifest(BaseModel):
    """Complete specification of a tool's capabilities, contracts, and limitations."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str
    version: str
    description: str
    capabilities: list[ToolCapability]
    inputs_schema: dict[str, Any] = Field(default_factory=dict)
    permissions: ToolPermission
    limitations: list[str] = Field(default_factory=list)
    risk_level: Literal["LOW", "MEDIUM", "HIGH"]
    cost: Literal["LOW", "MEDIUM", "HIGH"] = "LOW"
    requires_confirmation: bool = False
    docs_url: str | None = None
    availability_check: str = "native"  # "binary:nmap" | "service:zap" | "native"


class Availability(BaseModel):
    """Readiness status of an adapter in the current runtime environment."""

    model_config = ConfigDict(frozen=True)

    available: bool
    version: str | None = None
    reason: str


class ToolInvocation(BaseModel):
    """Structured invocation context passed to an adapter's execute method."""

    model_config = ConfigDict(frozen=True)

    action_id: str
    tool_name: str
    arguments: dict[str, Any]
    target_host: str
    target_port: int | None = None
    timeout_seconds: int = 30
    assessment_id: str


class ToolResult(BaseModel):
    """Standard execution result returned by a tool adapter."""

    model_config = ConfigDict(frozen=True)

    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_seconds: float = 0.0
    evidence_metadata: dict[str, Any] = Field(default_factory=dict)

    def __iter__(self) -> Any:
        return iter((self.exit_code, self.stdout, self.stderr))

    def __getitem__(self, idx: int) -> Any:
        return (self.exit_code, self.stdout, self.stderr)[idx]
