import pytest
from engine.nodes.evaluate_completion import evaluate_completion
from packages.contracts.objectives import CriterionType, SuccessCriterion


def test_all_required_met_success():
    objective = {
        "type": "custom_eval",
        "success_criteria": [
            {
                "criterion_id": "c1",
                "type": "service_coverage",
                "required": True,
                "params": {"min_services": 1},
            },
            {
                "criterion_id": "c2",
                "type": "confirmed_finding",
                "required": True,
                "params": {"count": 1},
            },
        ],
    }
    findings = [
        {
            "finding_id": "fnd-1",
            "title": "Path Traversal",
            "confidence": "CONFIRMED",
            "evidence_ids": ["ev-1"],
            "severity": "HIGH",
        }
    ]
    verified_eids = {"ev-1"}
    discovered_services = [{"port": 80, "service": "http"}]

    res = evaluate_completion(
        objective=objective,
        findings=findings,
        discovered_assets=["10.0.0.1"],
        discovered_services=discovered_services,
        budget={"iterations_used": 1, "max_iterations": 10},
        cancellation={},
        recovery={},
        verified_evidence_ids=verified_eids,
    )
    assert res["is_completed"] is True
    assert res["outcome"] == "SUCCESS"
    assert "ev-1" in res["verification_evidence_ids"]
    assert len(res["criteria_results"]) == 2
    assert all(c["met"] for c in res["criteria_results"])


def test_some_required_met_partial():
    objective = {
        "type": "custom_eval",
        "success_criteria": [
            {
                "criterion_id": "c1",
                "type": "service_coverage",
                "required": True,
                "params": {"min_services": 1},
            },
            {
                "criterion_id": "c2",
                "type": "confirmed_finding",
                "required": True,
                "params": {"count": 2},  # Requires 2 findings, only 1 exists
            },
        ],
    }
    findings = [
        {
            "finding_id": "fnd-1",
            "title": "Path Traversal",
            "confidence": "CONFIRMED",
            "evidence_ids": ["ev-1"],
        }
    ]
    verified_eids = {"ev-1"}
    discovered_services = [{"port": 80, "service": "http"}]

    res = evaluate_completion(
        objective=objective,
        findings=findings,
        discovered_assets=["10.0.0.1"],
        discovered_services=discovered_services,
        budget={"iterations_used": 10, "max_iterations": 10},  # Budget exhausted
        cancellation={},
        recovery={},
        verified_evidence_ids=verified_eids,
    )
    assert res["is_completed"] is True
    assert res["outcome"] == "PARTIAL_SUCCESS"
    assert "c2" in res["unmet_criteria"]
    assert "PARTIAL_SUCCESS" in res["summary"]


def test_zero_met_no_findings():
    objective = {
        "type": "custom_eval",
        "success_criteria": [
            {
                "criterion_id": "c1",
                "type": "confirmed_finding",
                "required": True,
                "params": {"count": 1},
            }
        ],
    }
    res = evaluate_completion(
        objective=objective,
        findings=[],  # 0 findings
        discovered_assets=["10.0.0.1"],
        discovered_services=[{"port": 80, "service": "http"}],
        budget={"iterations_used": 10, "max_iterations": 10},  # Budget exhausted
        cancellation={},
        recovery={},
        verified_evidence_ids=set(),
    )
    assert res["is_completed"] is True
    assert res["outcome"] == "NO_FINDINGS"
    assert "c1" in res["unmet_criteria"]


def test_unverified_evidence_does_not_count():
    objective = {
        "type": "custom_eval",
        "success_criteria": [
            {
                "criterion_id": "c1",
                "type": "confirmed_finding",
                "required": True,
                "params": {"count": 1},
            }
        ],
    }
    findings = [
        {
            "finding_id": "fnd-1",
            "title": "Unverified Finding",
            "confidence": "CONFIRMED",
            "evidence_ids": ["fake-ev-id"],
        }
    ]
    # verified_evidence_ids does NOT contain fake-ev-id
    res = evaluate_completion(
        objective=objective,
        findings=findings,
        discovered_assets=["10.0.0.1"],
        discovered_services=[],
        budget={"iterations_used": 10, "max_iterations": 10},
        cancellation={},
        recovery={},
        verified_evidence_ids={"different-id"},
    )
    assert res["is_completed"] is True
    # Without verified evidence, finding does not count
    assert res["outcome"] == "NO_FINDINGS"

