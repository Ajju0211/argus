"""Unit tests for Nuclei reliability, provenance, and defensive parsing (LE-05)."""

import hashlib
import logging
from pathlib import Path
from unittest.mock import patch

import pytest

from core.evidence.evidence_vault import EvidenceVault
from engine.graph import AssessmentOrchestrator, create_initial_state
from integrations.tools.nuclei_adapter import NucleiAdapter
from packages.contracts.actions import ActionProposal
from packages.contracts.scope import normalize_scope


def test_template_hash_in_evidence_metadata(tmp_path: Path) -> None:
    """LE-05: Evidence metadata records the SHA-256 hash of the template executed."""
    templates_dir = tmp_path / "templates"
    templates_dir.mkdir()
    template_file = templates_dir / "cve-2024-test.yaml"
    template_content = "id: cve-2024-test\ninfo:\n  name: Test CVE\n  severity: high\n"
    template_file.write_text(template_content, encoding="utf-8")
    expected_hash = hashlib.sha256(template_content.encode("utf-8")).hexdigest()

    adapter = NucleiAdapter(templates_dir=templates_dir)
    assert adapter.get_template_sha256("cve-2024-test.yaml") == expected_hash

    meta = adapter.get_execution_metadata({"template": "cve-2024-test.yaml"})
    assert meta["template_sha256"] == expected_hash
    assert "nuclei_version" in meta

    # Test that when orchestrator executes nuclei tool, metadata is persisted into EvidenceVault artifact
    vault = EvidenceVault(base_dir=tmp_path / "vault")
    scope = normalize_scope(
        {
            "targets": ["192.168.100.5"],
            "allowed_actions": ["active_template_check"],
            "allowed_ports": [8080],
        }
    )

    def mock_executor(proposal: ActionProposal) -> tuple[int, str, str]:
        return 0, '{"template-id": "cve-2024-test", "info": {"name": "Test", "severity": "high"}, "host": "192.168.100.5"}', ""

    orchestrator = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=vault,
        tool_executor=mock_executor,
        simulation_mode=False,
    )
    # Register our test adapter with custom templates dir
    orchestrator.tool_registry.register(adapter)

    state = create_initial_state(
        assessment_id="asm-nuclei-prov",
        target={"type": "web", "value": "http://192.168.100.5:8080"},
        objective={"type": "find_cve"},
        scope=scope,
        scope_yaml_raw="targets: [192.168.100.5]",
    )
    proposal = ActionProposal(
        action_id="act-nuclei-001",
        target_host="192.168.100.5",
        target_port=8080,
        tool_name="nuclei",
        action_category="active_template_check",
        arguments={"template": "cve-2024-test.yaml", "target": "http://192.168.100.5:8080"},
        rationale="Provenance test",
        expected_evidence="Evidence with template sha256",
    )
    state["current_action"] = proposal.model_dump()

    updates = orchestrator.execute_tool_node(state)
    assert len(updates["evidence_refs"]) == 1
    ev_id = updates["evidence_refs"][0]["evidence_id"]
    artifact = vault.get_artifact("asm-nuclei-prov", ev_id)
    assert artifact is not None
    assert artifact.metadata.get("template_sha256") == expected_hash
    assert "nuclei_version" in artifact.metadata


def test_malformed_jsonl_is_skipped_with_warning(caplog: pytest.LogCaptureFixture) -> None:
    """LE-05: Malformed JSONL line logs a warning and does not drop valid findings."""
    adapter = NucleiAdapter()
    raw_output = "\n".join(
        [
            '{"template-id": "good-cve-1", "info": {"name": "Good 1", "severity": "high"}, "host": "192.168.100.5"}',
            '{"template-id": "corrupted", INVALID_JSON_LINE',
            '{"template-id": "good-cve-2", "info": {"name": "Good 2", "severity": "medium"}, "host": "192.168.100.5"}',
        ]
    )

    with caplog.at_level(logging.WARNING):
        observations = adapter.parse_output(raw_output, evidence_id="ev-test-123")

    # Both valid records were parsed successfully
    assert len(observations) == 2
    template_ids = [obs.data["template_id"] for obs in observations]
    assert template_ids == ["good-cve-1", "good-cve-2"]

    # Warning was emitted for the malformed line
    assert any("Skipping malformed Nuclei output line" in record.message for record in caplog.records)


def test_missing_template_dir_fails_preflight(tmp_path: Path) -> None:
    """LE-05: Missing or empty template directory fails check_availability with a clear reason."""
    missing_dir = tmp_path / "does_not_exist"
    adapter_missing = NucleiAdapter(templates_dir=missing_dir)

    with patch("shutil.which", return_value="/usr/local/bin/nuclei"):
        is_avail, reason = adapter_missing.check_availability()
        assert is_avail is False
        assert "does not exist" in reason.lower()

    empty_dir = tmp_path / "empty_templates"
    empty_dir.mkdir()
    adapter_empty = NucleiAdapter(templates_dir=empty_dir)

    with patch("shutil.which", return_value="/usr/local/bin/nuclei"):
        is_avail, reason = adapter_empty.check_availability()
        assert is_avail is False
        assert "contains no .yaml templates" in reason.lower()

