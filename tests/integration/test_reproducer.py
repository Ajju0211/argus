"""Integration Tests for Independent Reproducer (FV-03)."""

from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest

from core.evidence.evidence_vault import EvidenceVault
from core.findings.reproducer import FindingReproducer, ReproductionResult
from packages.contracts.findings import LayerStatus
from packages.contracts.scope import normalize_scope


@pytest.fixture
def auth_scope():
    return normalize_scope({
        "assessment_id": "asm-repro-test",
        "targets": {"allowed_hosts": ["192.168.100.5"]},
        "ports": {"allowed_ports": [8080]},
        "actions": {"allowed_categories": ["network_recon", "active_template_check"]},
    })


def test_reproducer_does_not_import_detector() -> None:
    """FV-03: FindingReproducer module must not import NucleiAdapter or ZapAdapter."""
    import sys
    from core.findings import reproducer

    # Check imported modules in reproducer
    mod_source = Path(reproducer.__file__).read_text()
    assert "NucleiAdapter" not in mod_source
    assert "ZapAdapter" not in mod_source
    assert "NmapAdapter" not in mod_source


def test_path_traversal_reproduced_independently(auth_scope, tmp_path: Path) -> None:
    """FV-03: Path traversal is verified via native HTTP replay and stored as a T3 artifact."""
    vault = EvidenceVault(base_dir=tmp_path / "vault")
    reproducer = FindingReproducer(scope=auth_scope, evidence_vault=vault)

    mock_client = MagicMock()
    # Primary probe response
    probe_resp = MagicMock()
    probe_resp.status_code = 200
    probe_resp.text = "root:x:0:0:root:/root:/bin/bash\n"
    probe_resp.content = b"root:x:0:0:root:/root:/bin/bash\n"
    probe_resp.headers = {"content-type": "text/plain"}

    # Baseline response
    base_resp = MagicMock()
    base_resp.status_code = 404
    base_resp.text = "Not Found"
    base_resp.headers = {"content-type": "text/html"}

    mock_client.request.return_value = probe_resp
    mock_client.get.return_value = base_resp
    reproducer._client = mock_client

    result = reproducer.reproduce(
        claim_type="path_traversal",
        target_url="http://192.168.100.5:8080/icons/.%2e/%2e%2e/%2e%2e/etc/passwd",
        assessment_id="asm-repro-test",
    )

    assert result.success is True
    assert result.status == LayerStatus.PASSED
    assert result.evidence_id is not None

    # Verify T3 metadata in stored artifact
    art = vault.get_artifact("asm-repro-test", result.evidence_id)
    assert art is not None
    assert art.metadata["tier"] == "T3"
    assert art.metadata["kind"] == "reproduction"
    assert art.metadata["claim"] == "path_traversal"


def test_reproduction_mismatch_rejects(auth_scope, tmp_path: Path) -> None:
    """FV-03: If target is patched (returns 404 or non-matching body), reproduction fails."""
    vault = EvidenceVault(base_dir=tmp_path / "vault")
    reproducer = FindingReproducer(scope=auth_scope, evidence_vault=vault)

    mock_client = MagicMock()
    probe_resp = MagicMock()
    probe_resp.status_code = 403
    probe_resp.text = "Forbidden"
    probe_resp.content = b"Forbidden"
    probe_resp.headers = {"content-type": "text/html"}

    mock_client.request.return_value = probe_resp
    reproducer._client = mock_client

    result = reproducer.reproduce(
        claim_type="path_traversal",
        target_url="http://192.168.100.5:8080/icons/.%2e/%2e%2e/%2e%2e/etc/passwd",
        assessment_id="asm-repro-test",
    )

    assert result.success is False
    assert result.status == LayerStatus.FAILED
    assert "Reproduction mismatch" in result.reason
    assert result.evidence_id is None


def test_reproduction_out_of_scope_is_blocked(auth_scope) -> None:
    """FV-03: Reproduction against an unauthorized target is blocked by the policy engine."""
    reproducer = FindingReproducer(scope=auth_scope)

    # 10.99.99.99 is not in auth_scope (allowed_hosts: 192.168.100.5)
    result = reproducer.reproduce(
        claim_type="path_traversal",
        target_url="http://10.99.99.99:8080/icons/../../etc/passwd",
        assessment_id="asm-repro-test",
    )

    assert result.success is False
    assert result.status == LayerStatus.FAILED
    assert "Policy gate denied reproduction" in result.reason


def test_non_http_claim_is_not_reproducible(auth_scope) -> None:
    """FV-03: Non-HTTP claims return NOT_APPLICABLE without fabricating proof."""
    reproducer = FindingReproducer(scope=auth_scope)

    result = reproducer.reproduce(
        claim_type="port_scan",
        target_url="http://192.168.100.5:8080",
        assessment_id="asm-repro-test",
    )

    assert result.success is False
    assert result.status == LayerStatus.NOT_APPLICABLE
    assert "Non-HTTP" in result.reason

