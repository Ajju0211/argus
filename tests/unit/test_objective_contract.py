import pytest
from packages.contracts.actions import ExploitChainObjective, MinimumProofType
from packages.contracts.objectives import (
    CriterionType,
    ObjectiveContract,
    SuccessCriterion,
    coerce_to_objective_contract,
)


def test_exploit_chain_objective_conversion():
    obj = ExploitChainObjective(
        target_asset="192.168.100.5",
        minimum_proof=MinimumProofType.CODE_EXECUTION,
        max_chain_depth=3,
        flag_pattern=r"flag\{.*\}",
    )
    contract = coerce_to_objective_contract(obj)
    assert isinstance(contract, ObjectiveContract)
    assert contract.type == "exploit_chain"
    assert contract.max_chain_depth == 3
    assert contract.flag_pattern == r"flag\{.*\}"

    crit_types = [c.type for c in contract.success_criteria]
    assert CriterionType.PROOF_TYPE in crit_types
    assert CriterionType.FLAG_CAPTURE in crit_types
    assert CriterionType.CHAIN_DEPTH in crit_types


def test_default_objective_contract():
    # Unknown string or dict defaults to discover_services or find_cve, never exploitation
    contract_str = coerce_to_objective_contract("unknown_objective_string")
    assert contract_str.type == "find_cve"
    assert len(contract_str.success_criteria) == 1
    assert contract_str.success_criteria[0].type == CriterionType.CONFIRMED_FINDING

    contract_recon = coerce_to_objective_contract("discover_services")
    assert contract_recon.type == "discover_services"
    assert contract_recon.success_criteria[0].type == CriterionType.SERVICE_COVERAGE


def test_custom_criteria_contract():
    criteria = [
        SuccessCriterion(
            criterion_id="crit-1",
            type=CriterionType.MINIMUM_SEVERITY,
            required=True,
            params={"severity": "HIGH"},
        ),
        SuccessCriterion(
            criterion_id="crit-2",
            type=CriterionType.CONFIRMED_FINDING,
            required=False,
            params={"count": 2},
        ),
    ]
    contract = ObjectiveContract(
        type="custom_audit",
        description="High severity audit",
        success_criteria=criteria,
    )
    assert len(contract.success_criteria) == 2
    assert contract.success_criteria[0].required is True
    assert contract.success_criteria[1].required is False

