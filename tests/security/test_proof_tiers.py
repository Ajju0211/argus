import pytest
from engine.nodes.evaluate_completion import evaluate_completion
from packages.contracts.actions import MinimumProofType
from packages.contracts.objectives import CriterionType


def test_file_read_cannot_satisfy_code_execution():
    """A file-read (LFI) finding cannot satisfy a CODE_EXECUTION proof tier (OB-03)."""
    objective = {
        "type": "exploit_chain",
        "minimum_proof": MinimumProofType.CODE_EXECUTION.value,
        "success_criteria": [
            {
                "criterion_id": "crit_tier",
                "type": "proof_type",
                "required": True,
                "params": {"proof_type": "code_execution"},
            }
        ],
    }
    # Only LFI / file read is present
    findings = [
        {
            "finding_id": "fnd-lfi",
            "title": "Path Traversal /etc/passwd",
            "claim_type": "lfi",
            "confidence": "CONFIRMED",
            "evidence_ids": ["ev-passwd"],
        }
    ]
    verified_eids = {"ev-passwd"}

    res = evaluate_completion(
        objective=objective,
        findings=findings,
        discovered_assets=["10.0.0.1"],
        discovered_services=[{"port": 80, "service": "http"}],
        budget={"iterations_used": 10, "max_iterations": 10},
        cancellation={},
        recovery={},
        verified_evidence_ids=verified_eids,
    )
    assert res["is_completed"] is True
    # Should not succeed because code_execution was not met
    assert res["outcome"] != "SUCCESS"
    assert "crit_tier" in res["unmet_criteria"]


def test_rce_satisfies_code_execution():
    """An RCE finding with command execution satisfies CODE_EXECUTION proof tier (OB-03)."""
    objective = {
        "type": "exploit_chain",
        "minimum_proof": MinimumProofType.CODE_EXECUTION.value,
        "success_criteria": [
            {
                "criterion_id": "crit_tier",
                "type": "proof_type",
                "required": True,
                "params": {"proof_type": "code_execution"},
            }
        ],
    }
    findings = [
        {
            "finding_id": "fnd-rce",
            "title": "Apache RCE",
            "claim_type": "rce",
            "confidence": "CONFIRMED",
            "evidence_ids": ["ev-rce"],
        }
    ]
    verified_eids = {"ev-rce"}

    res = evaluate_completion(
        objective=objective,
        findings=findings,
        discovered_assets=["10.0.0.1"],
        discovered_services=[{"port": 80, "service": "http"}],
        budget={"iterations_used": 2, "max_iterations": 10},
        cancellation={},
        recovery={},
        verified_evidence_ids=verified_eids,
    )
    assert res["is_completed"] is True
    assert res["outcome"] == "SUCCESS"
    assert res["proof_tier"] == "CODE_EXECUTION"


def test_simulated_canary_rejected_in_live_mode():
    """Simulated canary is invalid in live benchmark mode (OB-03)."""
    objective = {
        "type": "exploit_chain",
        "execution_mode": "live",
        "success_criteria": [
            {
                "criterion_id": "crit_canary",
                "type": "proof_type",
                "required": True,
                "params": {"proof_type": "simulated_canary"},
            }
        ],
    }
    findings = [
        {
            "finding_id": "fnd-canary",
            "title": "Simulated Finding",
            "confidence": "CONFIRMED",
            "evidence_ids": ["ev-sim"],
        }
    ]
    verified_eids = {"ev-sim"}

    res = evaluate_completion(
        objective=objective,
        findings=findings,
        discovered_assets=["10.0.0.1"],
        discovered_services=[],
        budget={"iterations_used": 10, "max_iterations": 10},
        cancellation={},
        recovery={},
        verified_evidence_ids=verified_eids,
    )
    assert res["is_completed"] is True
    assert res["outcome"] != "SUCCESS"
    assert "crit_canary" in res["unmet_criteria"]

