"""Base Tool Adapter, Observation, and Manifest Contracts for ARGUS (TR-01, TR-02).

Defines the normalized data interfaces and abstract base class for all
sandboxed external security tools (Nmap, Nuclei, ZAP, HTTP Probe, FFUF).
"""

from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from packages.contracts.tools import (
    Availability,
    ToolCapability,
    ToolInvocation,
    ToolManifest,
    ToolPermission,
    ToolResult,
)


class NormalizedObservation(BaseModel):
    """Normalized structured observation extracted from unstructured tool output."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tool: str = Field(
        ..., description="Tool name that produced this observation (e.g. nmap, nuclei, zap)"
    )
    target: str = Field(
        ..., description="Target host, IP, or URL (e.g. 192.168.100.5, http://lab:8080)"
    )
    observation_type: str = Field(
        ...,
        description="Type of observation: host_discovered | open_port | service_version | vuln_candidate",
    )
    data: dict[str, Any] = Field(
        default_factory=dict,
        description="Structured attributes (port, service, banner, cve, url, etc.)",
    )
    severity_hint: str | None = Field(
        default=None,
        description="Preliminary severity level: INFO | LOW | MEDIUM | HIGH | CRITICAL",
    )
    raw_evidence_id: str = Field(
        ..., description="Reference pointer to raw SHA-256 evidence artifact in vault"
    )


class BaseToolArgs(BaseModel):
    """Base class for all strictly typed tool argument schemas (X-04)."""

    model_config = ConfigDict(frozen=True, extra="forbid")


def prefer_http_url(target: str | None, target_url: str | None) -> str | None:
    """Returns the best URL-ish target, preferring ``target_url`` over a bare host.

    The planner sometimes sends both a hostname (``target``) and a full URL
    (``target_url``). Adapters must use the URL for HTTP tools; otherwise a bare
    hostname silently masks a valid URL and validation rejects a runnable action.
    """
    raw_target = (target or "").strip()
    raw_url = (target_url or "").strip()
    if raw_url and not raw_target.startswith(("http://", "https://")):
        return raw_url
    return raw_target or raw_url or None


class ToolAdapter(ABC):
    """Abstract interface that all security tool adapters must implement (TR-01, TR-02)."""

    @property
    def args_schema(self) -> type[BaseModel] | None:
        """Pydantic model schema for strictly validating tool arguments (X-04)."""
        return None

    @property
    @abstractmethod
    def tool_name(self) -> str:
        """Registered identifier for the tool (e.g. 'nmap', 'nuclei')."""

    @property
    @abstractmethod
    def capabilities(self) -> list[str]:
        """List of capabilities provided by this tool (e.g. 'network_recon', 'cve_verification')."""

    @property
    @abstractmethod
    def categories(self) -> list[str]:
        """Scope categories matching this tool (e.g. 'network_recon', 'active_template_check')."""

    @property
    @abstractmethod
    def risk_level(self) -> str:
        """Execution risk classification: LOW | MEDIUM | HIGH."""

    @property
    def manifest(self) -> ToolManifest:
        """Immutable capability manifest for this adapter (TR-01)."""
        caps = [
            ToolCapability(
                id=c,
                description=f"Capability {c} provided by {self.tool_name}",
                observation_types=["vuln_candidate" if "vuln" in c else "service_version"],
                action_categories=list(self.categories),
                requires_active_verification="active" in "".join(self.categories),
            )
            for c in self.capabilities
        ]
        risk = self.risk_level.upper()
        if risk not in ("LOW", "MEDIUM", "HIGH"):
            risk = "MEDIUM"
        return ToolManifest(
            name=self.tool_name,
            version="1.0.0",
            description=f"{self.tool_name} security adapter",
            capabilities=caps,
            inputs_schema=self.args_schema.model_json_schema() if self.args_schema else {},
            permissions=ToolPermission(
                network_egress=True,
                filesystem_read=[],
                filesystem_write=[],
                service_access=[self.tool_name] if self.tool_name == "zap" else [],
                handles_secrets=False,
            ),
            limitations=[],
            risk_level=risk,  # type: ignore[arg-type]
            cost="LOW",
            requires_confirmation=False,
            docs_url=None,
            availability_check=f"binary:{self.tool_name}" if self.tool_name in ("nmap", "nuclei") else "native",
        )

    @abstractmethod
    def validate_args(self, args: dict[str, Any]) -> bool:
        """Validates tool parameters against command injection and disallowed inputs."""

    @abstractmethod
    def build_command(self, args: dict[str, Any]) -> list[str]:
        """Generates safe argv string array for subprocess execution.

        Must raise ValueError if validate_args returns False.
        """

    @abstractmethod
    def parse_output(self, raw_output: str, evidence_id: str) -> list[NormalizedObservation]:
        """Parses stdout/stderr into typed normalized observations."""

    def check_availability(self) -> tuple[bool, str]:
        """Checks if the tool binary and required environment are ready (LE-03, LE-05)."""
        return True, f"Tool '{self.tool_name}' is available"

    def get_availability(self) -> Availability:
        """Returns structured Availability object (TR-02)."""
        is_avail, reason = self.check_availability()
        version: str | None = None
        if hasattr(self, "get_nuclei_version"):
            version = self.get_nuclei_version()
        elif hasattr(self, "client") and hasattr(self.client, "get_version"):
            version = self.client.get_version()
        elif hasattr(self, "get_version"):
            version = self.get_version()
        return Availability(available=is_avail, version=version, reason=reason)

    def get_execution_metadata(self, args: dict[str, Any]) -> dict[str, Any]:
        """Returns provenance metadata (e.g. template hash, version) for evidence vault artifacts."""
        return {}

    def execute(self, invocation_or_args: dict[str, Any] | ToolInvocation) -> ToolResult:
        """Default execution path: builds argv command and runs via process_runner (TR-02)."""
        import asyncio
        import concurrent.futures
        import shutil
        import time
        from core.executor.process_runner import run_tool_process

        if isinstance(invocation_or_args, ToolInvocation):
            args = invocation_or_args.arguments
            timeout = invocation_or_args.timeout_seconds
        else:
            args = invocation_or_args
            timeout = int(args.get("timeout_seconds", 30))

        if not self.validate_args(args):
            return ToolResult(
                exit_code=1,
                stdout="",
                stderr=f"Invalid arguments for {self.tool_name}: {args}",
            )

        if self.manifest.availability_check.startswith("binary:"):
            bin_name = self.manifest.availability_check.split(":", 1)[1]
            if not shutil.which(bin_name):
                return ToolResult(
                    exit_code=127,
                    stdout="",
                    stderr=f"Binary '{bin_name}' is not installed on system PATH.",
                )

        cmd = self.build_command(args)
        t0 = time.monotonic()
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        try:
            if loop and loop.is_running():
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    retcode, stdout, stderr = pool.submit(
                        lambda: asyncio.run(run_tool_process(cmd, timeout_seconds=timeout))
                    ).result()
            else:
                retcode, stdout, stderr = asyncio.run(run_tool_process(cmd, timeout_seconds=timeout))
        except TimeoutError as err:
            retcode, stdout, stderr = 124, "", str(err)
        except (RuntimeError, OSError) as err:
            retcode, stdout, stderr = 1, "", f"Execution error running '{cmd[0]}': {err}"

        duration = time.monotonic() - t0
        meta = self.get_execution_metadata(args)

        return ToolResult(
            exit_code=retcode,
            stdout=stdout,
            stderr=stderr,
            duration_seconds=duration,
            evidence_metadata=meta,
        )

    def get_descriptor(self) -> dict[str, Any]:
        """Exports tool metadata and manifest for dynamic LangGraph orchestrator discovery (TR-01)."""
        desc = self.manifest.model_dump(mode="json")
        desc["tool_name"] = self.tool_name
        desc["categories"] = self.categories
        desc["capabilities"] = self.capabilities
        desc["risk_level"] = self.risk_level
        if self.args_schema:
            desc["args_schema"] = self.args_schema.model_json_schema()
        return desc
