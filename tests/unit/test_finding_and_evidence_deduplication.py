"""Unit and integration tests for Evidence Vault and Finding deduplication (normal & resume).

Verifies:
1. EvidenceVault.store_artifact deduplicates identical content/commands without writing
   duplicate raw files or duplicate metadata records, preserving Merkle chain continuity.
2. Finding deduplication correctly identifies duplicates across URL formatting differences,
   casing, and shared CVEs/template IDs.
3. Database.save_finding updates existing vulnerability rows instead of creating duplicates.
4. Database.get_findings returns deduplicated findings.
5. Resuming an assessment with prior findings/observations does not create duplicate findings
   or duplicate evidence artifacts.
"""

from datetime import UTC, datetime
import json
from pathlib import Path
from typing import Any
import uuid

import pytest

from apps.api.database import Database
from core.evidence.evidence_vault import EvidenceVault
from core.findings.finding_verifier import (
    FindingVerifier,
    are_findings_duplicates,
    deduplicate_findings,
    merge_two_findings,
    normalize_asset,
)
from packages.contracts.findings import (
    ConfidenceLevel,
    Finding,
    FindingVerification,
    LayerStatus,
    SeverityLevel,
    VerificationLayer,
)


class TestEvidenceVaultDeduplication:
    """Verifies that EvidenceVault eliminates duplicate evidence artifacts in normal and resume runs."""

    def test_store_identical_artifact_returns_existing_record(self, tmp_path: Path) -> None:
        vault = EvidenceVault(base_dir=tmp_path)
        asm_id = "asm-dedup-test"

        raw_output = "HTTP/1.1 200 OK\nServer: Apache/2.4.49\n\nroot:x:0:0:root:/root:/bin/bash"
        cmd = "curl -s http://10.0.0.5:8080/cgi-bin/.%2e/.%2e/bin/sh"

        art1 = vault.store_artifact(
            assessment_id=asm_id,
            tool_name="http_probe",
            raw_content=raw_output,
            cmd=cmd,
            metadata={"phase": "recon", "retcode": 0},
        )

        # Storing the exact same content and command for the same assessment
        art2 = vault.store_artifact(
            assessment_id=asm_id,
            tool_name="http_probe",
            raw_content=raw_output,
            cmd=cmd,
            metadata={"phase": "verify", "retcode": 0},
        )

        # Must return the exact same evidence_id
        assert art1.evidence_id == art2.evidence_id
        assert art1.sha256 == art2.sha256
        assert art1.file_path == art2.file_path

        # Must only have written ONE .raw file
        raw_files = list((tmp_path / asm_id).glob("*.raw"))
        assert len(raw_files) == 1

        # Must only have ONE line in metadata.jsonl
        metadata_lines = (
            (tmp_path / asm_id / "metadata.jsonl").read_text(encoding="utf-8").strip().splitlines()
        )
        assert len(metadata_lines) == 1

        # Hash chain must remain valid
        valid, msg, count = vault.verify_chain_integrity(asm_id)
        assert valid is True
        assert count == 1

    def test_store_different_artifact_creates_new_record(self, tmp_path: Path) -> None:
        vault = EvidenceVault(base_dir=tmp_path)
        asm_id = "asm-diff-test"

        art1 = vault.store_artifact(
            assessment_id=asm_id,
            tool_name="nmap",
            raw_content="PORT 80/tcp open http",
            cmd="nmap -p 80 10.0.0.5",
        )
        art2 = vault.store_artifact(
            assessment_id=asm_id,
            tool_name="nmap",
            raw_content="PORT 8080/tcp open http-proxy",
            cmd="nmap -p 8080 10.0.0.5",
        )

        assert art1.evidence_id != art2.evidence_id
        raw_files = list((tmp_path / asm_id).glob("*.raw"))
        assert len(raw_files) == 2

        valid, msg, count = vault.verify_chain_integrity(asm_id)
        assert valid is True
        assert count == 2


class TestFindingDeduplicationLogic:
    """Verifies finding comparison and deduplication algorithms."""

    def test_normalize_asset(self) -> None:
        assert normalize_asset("http://10.0.0.5:8080/") == "10.0.0.5:8080"
        assert normalize_asset("https://10.0.0.5:8080") == "10.0.0.5:8080"
        assert normalize_asset("10.0.0.5:8080") == "10.0.0.5:8080"
        assert normalize_asset("http://target.local/path/to/page") == "target.local"
        assert normalize_asset("10.0.0.5") == "10.0.0.5"

    def test_are_findings_duplicates_by_cve(self) -> None:
        f1 = {
            "finding_id": "find-001",
            "title": "Apache 2.4.49 - Remote Code Execution (CVE-2021-41773)",
            "affected_asset": "http://10.0.0.5:8080/",
            "evidence_ids": ["ev-1"],
        }
        f2 = {
            "finding_id": "find-002",
            "title": "Path Traversal and Remote Code Execution in Apache HTTP Server",
            "affected_asset": "10.0.0.5:8080",
            "template_id": "cve-2021-41773",
            "evidence_ids": ["ev-2"],
        }
        assert are_findings_duplicates(f1, f2) is True

    def test_are_findings_duplicates_different_ports_are_not_duplicates(self) -> None:
        f1 = {
            "finding_id": "find-001",
            "title": "Apache CVE-2021-41773",
            "affected_asset": "http://10.0.0.5:8080",
        }
        f2 = {
            "finding_id": "find-002",
            "title": "Apache CVE-2021-41773",
            "affected_asset": "http://10.0.0.5:8443",
        }
        assert are_findings_duplicates(f1, f2) is False

    def test_deduplicate_findings_merges_evidence_and_higher_confidence(self) -> None:
        f1 = {
            "finding_id": "find-first",
            "title": "Apache 2.4.49 Path Traversal",
            "affected_asset": "http://10.0.0.5:8080",
            "confidence": "POTENTIAL",
            "severity": "MEDIUM",
            "evidence_ids": ["ev-scan-01"],
            "description": "Short description",
        }
        f2 = {
            "finding_id": "find-second",
            "title": "Apache 2.4.49 - Path Traversal (CVE-2021-41773)",
            "affected_asset": "10.0.0.5:8080/",
            "confidence": "CONFIRMED",
            "severity": "HIGH",
            "evidence_ids": ["ev-probe-02"],
            "description": "Detailed verified reproduction description",
        }

        merged_list = deduplicate_findings([f1, f2])
        assert len(merged_list) == 1
        res = merged_list[0]

        # Stable ID preserved from first
        assert res["finding_id"] == "find-first"
        # Confidence upgraded to CONFIRMED
        assert res["confidence"] == "CONFIRMED"
        # Severity upgraded to HIGH
        assert res["severity"] == "HIGH"
        # Evidence IDs combined without duplicates
        assert set(res["evidence_ids"]) == {"ev-scan-01", "ev-probe-02"}
        assert res["description"] == "Detailed verified reproduction description"


class TestDatabaseFindingDeduplication:
    """Verifies that Database.save_finding and get_findings prevent duplicate rows."""

    def test_save_finding_updates_existing_vulnerability_row(self, tmp_path: Path) -> None:
        db = Database(str(tmp_path / "argus.db"))
        asm_id = "asm-db-dedup"

        # Create assessment record
        db.create(
            assessment_id=asm_id,
            name="Dedup Assessment",
            status="RUNNING",
            target={"type": "web", "value": "http://10.0.0.5:8080"},
            objective={"type": "find_cve"},
            scope={"targets": {"allowed_hosts": ["10.0.0.5"]}},
            scope_raw="targets:\n  allowed_hosts: ['10.0.0.5']\n",
            simulation=False,
            max_iterations=5,
            execution_mode="live",
        )

        finding_v1 = {
            "finding_id": "find-v1",
            "assessment_id": asm_id,
            "title": "Apache 2.4.49 Path Traversal (CVE-2021-41773)",
            "severity": "HIGH",
            "confidence": "POTENTIAL",
            "affected_asset": "http://10.0.0.5:8080",
            "evidence_ids": ["ev-01"],
            "impact": "Information disclosure",
        }
        db.save_finding(asm_id, finding_v1)
        assert len(db.get_findings(asm_id)) == 1

        # Save duplicate finding under new ID from another probe or on resume
        finding_v2 = {
            "finding_id": "find-v2",
            "assessment_id": asm_id,
            "title": "Apache HTTP Server 2.4.49 - Remote Code Execution (CVE-2021-41773)",
            "severity": "CRITICAL",
            "confidence": "CONFIRMED",
            "affected_asset": "10.0.0.5:8080/",
            "evidence_ids": ["ev-02"],
            "impact": "Remote code execution",
        }
        db.save_finding(asm_id, finding_v2)

        # Database must still have only 1 finding row!
        findings = db.get_findings(asm_id)
        assert len(findings) == 1
        res = findings[0]

        assert res["finding_id"] == "find-v1"
        assert res["confidence"] == "CONFIRMED"
        assert res["severity"] == "CRITICAL"
        assert set(res["evidence_ids"]) == {"ev-01", "ev-02"}


class TestResumeFindingAndEvidenceDeduplication:
    """Verifies that resuming an assessment never duplicates findings or evidence artifacts."""

    def test_verify_finding_node_on_resume_does_not_duplicate_findings(self, tmp_path: Path) -> None:
        from engine.graph import AssessmentOrchestrator
        from packages.contracts.actions import ActionProposal
        from packages.contracts.scope import ActionConfig, PortConfig, ScopeDocument, TargetConfig

        vault = EvidenceVault(base_dir=tmp_path / "artifacts")
        scope = ScopeDocument(
            schema_version="1.0",
            assessment_id="asm-resume-scope",
            targets=TargetConfig(allowed_hosts=["10.0.0.5"]),
            ports=PortConfig(allowed_ports=[8080]),
            actions=ActionConfig(allowed_categories=["network_recon", "active_template_check"]),
        )

        orchestrator = AssessmentOrchestrator(
            scope=scope,
            evidence_vault=vault,
            simulation_mode=True,
        )

        # Pre-existing evidence
        art = vault.store_artifact(
            assessment_id="asm-resume-01",
            tool_name="nuclei",
            raw_content="root:x:0:0:root:/root:/bin/bash\n",
            cmd="nuclei -t cve-2021-41773.yaml",
        )

        # Pre-existing finding before pause/resume
        prior_finding = {
            "finding_id": "find-prior-01",
            "assessment_id": "asm-resume-01",
            "title": "Apache 2.4.49 - Remote Code Execution",
            "description": "Verified CVE-2021-41773",
            "severity": "HIGH",
            "confidence": "CONFIRMED",
            "affected_asset": "http://10.0.0.5:8080",
            "affected_service": "web",
            "verification_method": "nuclei",
            "reproduction_steps": "curl http://10.0.0.5:8080",
            "impact": "RCE",
            "remediation": "Update to Apache 2.4.51+",
            "evidence_ids": [art.evidence_id],
            "created_at": datetime.now(UTC).isoformat(),
        }

        # Simulated state upon resume containing prior finding and observations
        resumed_state = {
            "assessment_id": "asm-resume-01",
            "target": {"type": "web", "value": "http://10.0.0.5:8080"},
            "assessment_objective": {"type": "find_cve"},
            "scope_id": "asm-resume-scope",
            "scope_version": "1.0",
            "scope_snapshot_hash": "hash123",
            "status": "RUNNING",
            "findings": [prior_finding],
            "rejected_findings": [],
            "footholds": [],
            "evidence_refs": [{"evidence_id": art.evidence_id, "tool": "nuclei"}],
            "observations": [
                {
                    "observation_type": "vuln_candidate",
                    "raw_evidence_id": art.evidence_id,
                    "target": "http://10.0.0.5:8080/",
                    "tool": "nuclei",
                    "data": {
                        "name": "Apache 2.4.49 - Remote Code Execution",
                        "template_id": "CVE-2021-41773",
                        "severity": "CRITICAL",
                    },
                }
            ],
            "simulation_mode": True,
        }

        # Run verify_finding_node on resumed state
        result = orchestrator.verify_finding_node(resumed_state)

        # MUST NOT create duplicate findings: should still have exactly 1 finding!
        findings = result["findings"]
        assert len(findings) == 1
        assert findings[0]["finding_id"] == "find-prior-01"
        assert art.evidence_id in findings[0]["evidence_ids"]

        # Ensure storing identical output again in vault returns the existing artifact
        art_recheck = vault.store_artifact(
            assessment_id="asm-resume-01",
            tool_name="nuclei",
            raw_content="root:x:0:0:root:/root:/bin/bash\n",
            cmd="nuclei -t cve-2021-41773.yaml",
        )
        assert art_recheck.evidence_id == art.evidence_id
        raw_files = list((tmp_path / "artifacts" / "asm-resume-01").glob("*.raw"))
        assert len(raw_files) == 1
