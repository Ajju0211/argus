import pytest
from engine.nodes.evaluate_completion import evaluate_completion


def test_three_step_with_two_verified_returns_partial():
    """A 3-step objective with 2 verified steps returns PARTIAL_SUCCESS (OB-04)."""
    objective = {
        "type": "exploit_chain",
        "max_chain_depth": 3,
        "success_criteria": [
            {
                "criterion_id": "crit_chain_depth",
                "type": "chain_depth",
                "required": True,
                "params": {"depth": 3},
            }
        ],
    }

    chain_progress = [
        {
            "step_index": 1,
            "parent_action_id": None,
            "evidence_id": "ev-step-1",
            "verification_status": "PASSED",
            "status": "CONFIRMED",
        },
        {
            "step_index": 2,
            "parent_action_id": "act-1",
            "evidence_id": "ev-step-2",
            "verification_status": "PASSED",
            "status": "CONFIRMED",
        },
        # Step 3 is missing!
    ]
    verified_eids = {"ev-step-1", "ev-step-2"}

    res = evaluate_completion(
        objective=objective,
        findings=[],
        discovered_assets=["10.0.0.1"],
        discovered_services=[{"port": 80, "service": "http"}],
        budget={"iterations_used": 10, "max_iterations": 10},
        cancellation={},
        recovery={},
        chain_progress=chain_progress,
        verified_evidence_ids=verified_eids,
    )
    assert res["is_completed"] is True
    # Must be PARTIAL_SUCCESS, not SUCCESS
    assert res["outcome"] == "PARTIAL_SUCCESS"
    assert "crit_chain_depth" in res["unmet_criteria"]


def test_three_step_contiguous_success():
    """A 3-step contiguous chain with vault-verified proof returns SUCCESS (OB-04)."""
    objective = {
        "type": "exploit_chain",
        "max_chain_depth": 3,
        "success_criteria": [
            {
                "criterion_id": "crit_chain_depth",
                "type": "chain_depth",
                "required": True,
                "params": {"depth": 3},
            }
        ],
    }

    chain_progress = [
        {
            "step_index": 1,
            "parent_action_id": None,
            "evidence_id": "ev-step-1",
            "verification_status": "PASSED",
        },
        {
            "step_index": 2,
            "parent_action_id": "act-1",
            "evidence_id": "ev-step-2",
            "verification_status": "PASSED",
        },
        {
            "step_index": 3,
            "parent_action_id": "act-2",
            "evidence_id": "ev-step-3",
            "verification_status": "PASSED",
        },
    ]
    verified_eids = {"ev-step-1", "ev-step-2", "ev-step-3"}

    res = evaluate_completion(
        objective=objective,
        findings=[],
        discovered_assets=["10.0.0.1"],
        discovered_services=[{"port": 80, "service": "http"}],
        budget={"iterations_used": 3, "max_iterations": 10},
        cancellation={},
        recovery={},
        chain_progress=chain_progress,
        verified_evidence_ids=verified_eids,
    )
    assert res["is_completed"] is True
    assert res["outcome"] == "SUCCESS"


def test_skipped_step_breaks_contiguity():
    """Skipping a step (e.g. step 1 then step 3) breaks contiguity and fails (OB-04)."""
    objective = {
        "type": "exploit_chain",
        "max_chain_depth": 3,
        "success_criteria": [
            {
                "criterion_id": "crit_chain_depth",
                "type": "chain_depth",
                "required": True,
                "params": {"depth": 3},
            }
        ],
    }

    # Step 2 is skipped!
    chain_progress = [
        {
            "step_index": 1,
            "parent_action_id": None,
            "evidence_id": "ev-step-1",
            "verification_status": "PASSED",
        },
        {
            "step_index": 3,
            "parent_action_id": "act-1",
            "evidence_id": "ev-step-3",
            "verification_status": "PASSED",
        },
    ]
    verified_eids = {"ev-step-1", "ev-step-3"}

    res = evaluate_completion(
        objective=objective,
        findings=[],
        discovered_assets=["10.0.0.1"],
        discovered_services=[],
        budget={"iterations_used": 10, "max_iterations": 10},
        cancellation={},
        recovery={},
        chain_progress=chain_progress,
        verified_evidence_ids=verified_eids,
    )
    assert res["is_completed"] is True
    assert res["outcome"] != "SUCCESS"
    assert "crit_chain_depth" in res["unmet_criteria"]

