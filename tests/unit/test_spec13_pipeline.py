"""Unit tests for Module 13 — Zero-Friction Autonomous Pentest Pipeline.

Tests target-in/report-out contracts, automated scope derivation, fail-closed safety,
and autonomous pentest objective completion evaluation.
"""

from apps.api.models import AssessmentCreate, AssessmentTarget
from core.scope.validator import ScopeValidator
from engine.nodes.evaluate_completion import evaluate_completion
from packages.contracts.scope import compute_scope_hash


class TestSpec13ScopeDerivation:
    """Tests automatic scope synthesis from target and optional ports (Spec 13 Section 3.2)."""

    def test_derive_scope_from_url_succeeds(self):
        target = "http://192.168.100.5:8080"
        scope = ScopeValidator.derive_autonomous_scope(target)

        assert scope.schema_version == "1.0"
        assert "192.168.100.5" in scope.targets.allowed_hosts
        assert 8080 in scope.ports.allowed_ports
        # Must enforce default SEC-01 fail-closed denylists (cloud metadata; 127.0.0.1 is authorizable)
        assert "169.254.169.254" in scope.targets.denied_hosts
        assert "127.0.0.1" not in scope.targets.denied_hosts
        assert 22 in scope.ports.denied_ports
        assert 25 in scope.ports.denied_ports
        # Safe action categories allowed
        assert "network_recon" in scope.actions.allowed_categories
        assert "web_crawl" in scope.actions.allowed_categories
        assert "active_template_check" in scope.actions.allowed_categories
        # Valid SHA-256 hash can be computed
        scope_hash = compute_scope_hash(scope)
        assert scope_hash.startswith("sha256:")
        assert len(scope_hash.replace("sha256:", "")) == 64

    def test_derive_scope_with_custom_ports(self):
        target = "192.168.100.5"
        scope = ScopeValidator.derive_autonomous_scope(target, ports=[80, 8080, 8443])

        assert "192.168.100.5" in scope.targets.allowed_hosts
        assert 80 in scope.ports.allowed_ports
        assert 8080 in scope.ports.allowed_ports
        assert 8443 in scope.ports.allowed_ports

    def test_derive_scope_with_comma_separated_ports_string(self):
        target = "192.168.100.5"
        scope = ScopeValidator.derive_autonomous_scope(target, ports="80, 8080, 3000")

        assert "192.168.100.5" in scope.targets.allowed_hosts
        assert {80, 8080, 3000}.issubset(set(scope.ports.allowed_ports))


class TestSpec13AssessmentModel:
    """Tests simplified AssessmentCreate contract allowing target-only intake."""

    def test_assessment_create_minimal_target_only(self):
        payload = AssessmentCreate(target="http://mock-target-lab:8080")

        assert isinstance(payload.target, AssessmentTarget)
        assert payload.target.value == "http://mock-target-lab:8080"
        assert payload.target.type == "web"
        # Objective defaults to autonomous_pentest
        assert isinstance(payload.objective, dict)
        assert payload.objective.get("type") == "autonomous_pentest"
        assert payload.auto_confirm is True
        assert payload.auto_start is True
        assert payload.name == "Assessment-http://mock-target-lab:8080"

    def test_assessment_create_with_ports(self):
        payload = AssessmentCreate(
            target="192.168.100.10",
            ports="21, 22, 8080",
        )
        assert payload.ports == "21, 22, 8080"
        assert payload.target.value == "192.168.100.10"
        assert payload.target.type == "network"


class TestSpec13AutonomousCompletion:
    """Tests evaluate_completion with autonomous_pentest objective."""

    def test_autonomous_pentest_in_progress_during_recon(self):
        eval_res = evaluate_completion(
            objective={"type": "autonomous_pentest"},
            findings=[],
            discovered_assets=["192.168.100.5"],
            discovered_services=[],  # No services discovered yet
            budget={"iterations_used": 1, "max_iterations": 10},
            cancellation={"is_cancelled": False},
            recovery={"consecutive_failures": 0},
            verified_evidence_ids=set(),
        )
        assert eval_res["is_completed"] is False
        assert eval_res["outcome"] == "IN_PROGRESS"

    def test_autonomous_pentest_completes_with_verified_findings(self):
        eval_res = evaluate_completion(
            objective={"type": "autonomous_pentest"},
            findings=[
                {
                    "title": "Apache 2.4.49 Path Traversal",
                    "confidence": "CONFIRMED",
                    "evidence_ids": ["ev-123456"],
                }
            ],
            discovered_assets=["192.168.100.5"],
            discovered_services=[{"port": 8080, "service": "http"}],
            budget={"iterations_used": 4, "max_iterations": 10},
            cancellation={"is_cancelled": False},
            recovery={"consecutive_failures": 0},
            verified_evidence_ids={"ev-123456"},
        )
        assert eval_res["is_completed"] is True
        assert eval_res["outcome"] == "SUCCESS"
        assert "AUTONOMOUS_PENTEST_COMPLETED" in eval_res["satisfied_goals"]
        assert "ev-123456" in eval_res["verification_evidence_ids"]

    def test_autonomous_pentest_continues_multi_vector_when_under_min_iterations(self):
        # Even if 1 finding is confirmed on iteration 1, it must keep auditing remaining vectors (SQLi, Admin, etc.)
        eval_res = evaluate_completion(
            objective={"type": "autonomous_pentest", "min_audit_iterations": 4},
            findings=[
                {
                    "title": "Apache 2.4.49 Path Traversal",
                    "confidence": "CONFIRMED",
                    "evidence_ids": ["ev-123456"],
                }
            ],
            discovered_assets=["192.168.100.5"],
            discovered_services=[{"port": 8080, "service": "http"}],
            budget={"iterations_used": 1, "max_iterations": 10},
            cancellation={"is_cancelled": False},
            recovery={"consecutive_failures": 0},
            verified_evidence_ids={"ev-123456"},
        )
        assert eval_res["is_completed"] is False
        assert eval_res["outcome"] == "IN_PROGRESS"
        assert "Multi-vector audit in progress" in eval_res["summary"]
