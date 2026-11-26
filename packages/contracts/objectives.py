"""Objective and Success Criteria Contracts for ARGUS (D-13, OB-01).

Defines explicit, typed success criteria, proof tier requirements, and multi-step
evaluation contracts for autonomous security assessments.
"""

from enum import Enum
from typing import Any
from pydantic import BaseModel, ConfigDict, Field

from packages.contracts.actions import ExploitChainObjective, MinimumProofType


class CriterionType(str, Enum):
    """Types of measurable success criteria."""

    CONFIRMED_FINDING = "confirmed_finding"
    MINIMUM_SEVERITY = "minimum_severity"
    PROOF_TYPE = "proof_type"  # code_execution | data_exposure | auth_bypass
    SERVICE_COVERAGE = "service_coverage"
    FLAG_CAPTURE = "flag_capture"
    CHAIN_DEPTH = "chain_depth"
    NO_CRITICAL_FINDINGS = "no_critical_findings"


class SuccessCriterion(BaseModel):
    """Discrete, typed evaluation criterion required to complete an objective."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    criterion_id: str
    type: CriterionType
    required: bool = True
    params: dict[str, Any] = Field(default_factory=dict)
    weight: float = 1.0


class ObjectiveContract(BaseModel):
    """Complete specification of an assessment objective and its success criteria (OB-01)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    type: str = "find_cve"
    description: str = ""
    success_criteria: list[SuccessCriterion] = Field(default_factory=list)
    minimum_proof: MinimumProofType | None = None
    allow_pivoting: bool = False
    max_chain_depth: int = 1
    flag_pattern: str | None = None


def coerce_to_objective_contract(obj: Any) -> ObjectiveContract:
    """Converts raw dicts, strings, or legacy ExploitChainObjective into ObjectiveContract."""
    if isinstance(obj, ObjectiveContract):
        return obj

    if isinstance(obj, ExploitChainObjective):
        criteria = [
            SuccessCriterion(
                criterion_id="crit_proof_tier",
                type=CriterionType.PROOF_TYPE,
                required=True,
                params={"proof_type": obj.minimum_proof.value if hasattr(obj.minimum_proof, "value") else str(obj.minimum_proof)},
            )
        ]
        if obj.flag_pattern:
            criteria.append(
                SuccessCriterion(
                    criterion_id="crit_flag",
                    type=CriterionType.FLAG_CAPTURE,
                    required=True,
                    params={"pattern": obj.flag_pattern},
                )
            )
        if obj.max_chain_depth > 1:
            criteria.append(
                SuccessCriterion(
                    criterion_id="crit_chain",
                    type=CriterionType.CHAIN_DEPTH,
                    required=True,
                    params={"depth": obj.max_chain_depth},
                )
            )
        return ObjectiveContract(
            type="exploit_chain",
            description=f"Multi-step exploit chain targeting {obj.target_asset or 'asset'}",
            success_criteria=criteria,
            minimum_proof=obj.minimum_proof,
            allow_pivoting=obj.allow_pivoting,
            max_chain_depth=obj.max_chain_depth,
            flag_pattern=obj.flag_pattern,
        )

    # If dict with explicit success_criteria
    if isinstance(obj, dict):
        if "success_criteria" in obj and isinstance(obj["success_criteria"], list):
            parsed_crit = []
            for c in obj["success_criteria"]:
                if isinstance(c, SuccessCriterion):
                    parsed_crit.append(c)
                elif isinstance(c, dict):
                    parsed_crit.append(SuccessCriterion.model_validate(c))
            return ObjectiveContract(
                type=str(obj.get("type", "custom")),
                description=str(obj.get("description", "")),
                success_criteria=parsed_crit,
                minimum_proof=obj.get("minimum_proof"),
                allow_pivoting=bool(obj.get("allow_pivoting", False)),
                max_chain_depth=int(obj.get("max_chain_depth", 1)),
                flag_pattern=obj.get("flag_pattern"),
            )

        # Legacy dict format (e.g. {"find_cve": True} or {"type": "service_discovery"})
        otype = str(obj.get("type") or obj.get("objective_type") or "").lower()
        if otype in ("service_discovery", "discover_services", "recon"):
            return ObjectiveContract(
                type="discover_services",
                description="Service and asset reconnaissance",
                success_criteria=[
                    SuccessCriterion(
                        criterion_id="crit_service_coverage",
                        type=CriterionType.SERVICE_COVERAGE,
                        required=True,
                        params={"min_services": 1},
                    )
                ],
            )
        elif otype in ("exploit_chain", "chain", "multi_step"):
            min_proof = obj.get("minimum_proof", MinimumProofType.DATA_EXPOSURE)
            criteria = [
                SuccessCriterion(
                    criterion_id="crit_proof_tier",
                    type=CriterionType.PROOF_TYPE,
                    required=True,
                    params={"proof_type": min_proof.value if hasattr(min_proof, "value") else str(min_proof)},
                )
            ]
            depth = int(obj.get("max_chain_depth", 2))
            if depth > 1:
                criteria.append(
                    SuccessCriterion(
                        criterion_id="crit_chain",
                        type=CriterionType.CHAIN_DEPTH,
                        required=True,
                        params={"depth": depth},
                    )
                )
            return ObjectiveContract(
                type="exploit_chain",
                description="Exploitation chain",
                success_criteria=criteria,
                minimum_proof=min_proof,
                allow_pivoting=bool(obj.get("allow_pivoting", False)),
                max_chain_depth=depth,
                flag_pattern=obj.get("flag_pattern"),
            )
        else:
            # Default to find_cve
            count = int(obj.get("count", 1))
            return ObjectiveContract(
                type="find_cve",
                description="Identify and verify security vulnerabilities",
                success_criteria=[
                    SuccessCriterion(
                        criterion_id="crit_confirmed_finding",
                        type=CriterionType.CONFIRMED_FINDING,
                        required=True,
                        params={"count": count},
                    )
                ],
            )

    # String input or None
    raw_str = str(obj or "").strip().lower()
    if raw_str in ("discover_services", "recon", "service_discovery"):
        return ObjectiveContract(
            type="discover_services",
            description="Service discovery",
            success_criteria=[
                SuccessCriterion(
                    criterion_id="crit_service_coverage",
                    type=CriterionType.SERVICE_COVERAGE,
                    required=True,
                    params={"min_services": 1},
                )
            ],
        )

    # Safe default: find_cve, never exploitation
    return ObjectiveContract(
        type="find_cve",
        description="Identify and verify security vulnerabilities",
        success_criteria=[
            SuccessCriterion(
                criterion_id="crit_confirmed_finding",
                type=CriterionType.CONFIRMED_FINDING,
                required=True,
                params={"count": 1},
            )
        ],
    )

