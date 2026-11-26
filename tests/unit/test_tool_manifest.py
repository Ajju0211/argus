"""Tests for Tool Capability Manifest Contracts and Validation (TR-01, TR-06)."""

import pytest
from pydantic import ValidationError

from core.executor.tool_registry import SecurityConfigurationError, ToolRegistry
from integrations.tools.base import BaseToolArgs, ToolAdapter
from packages.contracts.tools import (
    ToolCapability,
    ToolManifest,
    ToolPermission,
)


def test_manifest_requires_permissions_and_limits() -> None:
    """TR-01: ToolManifest enforces non-null permissions, limitations, and valid risk level."""
    # Attempting to construct without permissions should fail validation
    with pytest.raises(ValidationError):
        ToolManifest(
            name="test_tool",
            version="1.0.0",
            description="A test tool",
            capabilities=[
                ToolCapability(
                    id="port_scan",
                    description="Scans ports",
                    observation_types=["port"],
                    action_categories=["network_recon"],
                    requires_active_verification=False,
                )
            ],
            inputs_schema={},
            # missing permissions
            limitations=[],
            risk_level="LOW",
            cost="LOW",
            requires_confirmation=False,
            docs_url=None,
            availability_check="native",
        )


def test_manifest_serializes_to_json_schema() -> None:
    """TR-01: ToolManifest and its input schemas serialize properly to JSON schemas."""
    manifest = ToolManifest(
        name="test_probe",
        version="1.0.0",
        description="Test probe",
        capabilities=[
            ToolCapability(
                id="service_fingerprint",
                description="Fingerprints service",
                observation_types=["service_info"],
                action_categories=["service_fingerprint"],
                requires_active_verification=False,
            )
        ],
        inputs_schema={"type": "object", "properties": {"target": {"type": "string"}}},
        permissions=ToolPermission(
            network_egress=True,
            filesystem_read=[],
            filesystem_write=[],
            service_access=[],
            handles_secrets=False,
        ),
        limitations=["HTTP only"],
        risk_level="LOW",
        cost="LOW",
        requires_confirmation=False,
        docs_url=None,
        availability_check="native",
    )

    schema = manifest.model_dump(mode="json")
    assert schema["name"] == "test_probe"
    assert schema["risk_level"] == "LOW"
    assert schema["permissions"]["network_egress"] is True
    assert schema["capabilities"][0]["id"] == "service_fingerprint"


def test_registry_rejects_adapter_without_manifest() -> None:
    """TR-01, TR-06: ToolRegistry rejects any adapter lacking a valid ToolManifest."""
    registry = ToolRegistry()

    class NoManifestAdapter(ToolAdapter):
        tool_name = "nomanifest"
        capabilities = ["network_recon"]
        categories = ["network_recon"]
        risk_level = "LOW"
        args_schema = BaseToolArgs

        @property
        def manifest(self) -> None:  # type: ignore[override]
            return None

        def validate_args(self, args):
            return False

        def build_command(self, args):
            return ["test"]

        def parse_output(self, raw, evidence_id):
            return []

    with pytest.raises(SecurityConfigurationError, match="must provide a ToolManifest"):
        registry.register(NoManifestAdapter())


def test_registry_rejects_unknown_capability_categories() -> None:
    """TR-06: Manifest linting rejects capabilities with unknown action categories."""
    registry = ToolRegistry()

    class BadCategoryAdapter(ToolAdapter):
        tool_name = "bad_cat"
        capabilities = ["exploit"]
        categories = ["network_recon"]
        risk_level = "LOW"
        args_schema = BaseToolArgs

        @property
        def manifest(self) -> ToolManifest:
            return ToolManifest(
                name="bad_cat",
                version="1.0",
                description="Bad category tool",
                capabilities=[
                    ToolCapability(
                        id="exploit",
                        description="Exploits targets",
                        observation_types=["exploit_result"],
                        action_categories=["arbitrary_rce_magic"],  # Invalid category!
                        requires_active_verification=True,
                    )
                ],
                inputs_schema={},
                permissions=ToolPermission(
                    network_egress=True,
                    filesystem_read=[],
                    filesystem_write=[],
                    service_access=[],
                    handles_secrets=False,
                ),
                limitations=[],
                risk_level="LOW",
                cost="LOW",
                requires_confirmation=False,
                docs_url=None,
                availability_check="native",
            )

        def validate_args(self, args):
            return False

        def build_command(self, args):
            return ["test"]

        def parse_output(self, raw, evidence_id):
            return []

    with pytest.raises(SecurityConfigurationError, match="maps to unknown category"):
        registry.register(BadCategoryAdapter())


def test_registry_rejects_unconfirmed_high_risk_tool() -> None:
    """TR-06: HIGH-risk tools must have requires_confirmation=True."""
    registry = ToolRegistry()

    class DangerousAdapter(ToolAdapter):
        tool_name = "dangerous"
        capabilities = ["content_discovery"]
        categories = ["content_discovery"]
        risk_level = "HIGH"
        args_schema = BaseToolArgs

        @property
        def manifest(self) -> ToolManifest:
            return ToolManifest(
                name="dangerous",
                version="1.0",
                description="Dangerous tool",
                capabilities=[
                    ToolCapability(
                        id="content_discovery",
                        description="Dangerous fuzzing",
                        observation_types=["endpoints"],
                        action_categories=["content_discovery"],
                        requires_active_verification=False,
                    )
                ],
                inputs_schema={},
                permissions=ToolPermission(
                    network_egress=True,
                    filesystem_read=[],
                    filesystem_write=[],
                    service_access=[],
                    handles_secrets=False,
                ),
                limitations=[],
                risk_level="HIGH",
                cost="HIGH",
                requires_confirmation=False,  # Should fail because risk is HIGH!
                docs_url=None,
                availability_check="native",
            )

        def validate_args(self, args):
            return False

        def build_command(self, args):
            return ["test"]

        def parse_output(self, raw, evidence_id):
            return []

    with pytest.raises(SecurityConfigurationError, match="does not require confirmation"):
        registry.register(DangerousAdapter())

