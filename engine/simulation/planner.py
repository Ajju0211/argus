"""Sequential multi-vector simulation planner for offline/safe testing (D-04, LE-02)."""

from typing import Any
from packages.contracts.actions import ActionProposal, AssessmentDecision, DecisionType
from packages.contracts.scope import ScopeDocument


class SimulationPlanner:
    """Sequential multi-vector simulation planner for offline/safe testing."""

    def __init__(self, scope: ScopeDocument) -> None:
        self.scope = scope
        self.step = 0

    def plan(self, prompt: str = "") -> AssessmentDecision:
        target_host = "target"
        if getattr(self.scope.targets, "allowed_hosts", None) and self.scope.targets.allowed_hosts:
            target_host = self.scope.targets.allowed_hosts[0]
        elif getattr(self.scope.targets, "allowed_subnets", None) and self.scope.targets.allowed_subnets:
            target_host = self.scope.targets.allowed_subnets[0].split("/")[0]
        elif isinstance(self.scope.targets, list) and self.scope.targets:
            target_host = getattr(self.scope.targets[0], "value", str(self.scope.targets[0]))
        elif getattr(self.scope, "target", None):
            target_host = getattr(self.scope.target, "value", str(self.scope.target))
        port = 80
        if self.scope.ports and self.scope.ports.allowed_ports:
            port = sorted(self.scope.ports.allowed_ports)[0]

        step = self.step
        self.step += 1

        if step == 0:
            return AssessmentDecision(
                decision_type=DecisionType.EXECUTE_ACTION,
                proposed_action=ActionProposal(
                    action_id="sim-act-001",
                    target_host=target_host,
                    target_port=port,
                    tool_name="nuclei",
                    action_category="active_template_check",
                    arguments={"template": "cve-2021-41773", "target": f"http://{target_host}:{port}"},
                    rationale=f"[SIMULATION_MODE] Reconnaissance discovered active HTTP service on port {port}. Initiating Vector 1: Testing Apache web service for path traversal and arbitrary file read (CVE-2021-41773).",
                    expected_evidence="Path traversal payload returning /etc/passwd contents",
                ),
                rationale=f"[SIMULATION_MODE] Analyzing attack surface: Apache web service detected on port {port}. Proposing targeted path traversal check.",
            )
        elif step == 1:
            return AssessmentDecision(
                decision_type=DecisionType.EXECUTE_ACTION,
                proposed_action=ActionProposal(
                    action_id="sim-act-002",
                    target_host=target_host,
                    target_port=port,
                    tool_name="nuclei",
                    action_category="active_template_check",
                    arguments={"template": "sqli-error-based", "target": f"http://{target_host}:{port}/api/search?q=1"},
                    rationale=f"[SIMULATION_MODE] Path traversal confirmed with cryptographic proof. Initiating Vector 2: Testing input endpoints for SQL injection vulnerabilities (CWE-89) on port {port}.",
                    expected_evidence="Database syntax error or Boolean differential confirming SQL injection",
                ),
                rationale="[SIMULATION_MODE] Path traversal established. Moving to web application data layer: probing query parameters for SQL injection.",
            )
        elif step == 2:
            return AssessmentDecision(
                decision_type=DecisionType.EXECUTE_ACTION,
                proposed_action=ActionProposal(
                    action_id="sim-act-003",
                    target_host=target_host,
                    target_port=port,
                    tool_name="nuclei",
                    action_category="active_template_check",
                    arguments={"template": "admin-unauthenticated-access", "target": f"http://{target_host}:{port}/admin"},
                    rationale=f"[SIMULATION_MODE] SQL injection confirmed. Initiating Vector 3: Auditing administrative interfaces and access control policies for unauthenticated portal access (CWE-306).",
                    expected_evidence="HTTP 200 with administrative interface elements bypassing login",
                ),
                rationale="[SIMULATION_MODE] Database vector confirmed. Advancing to access control audit: testing administrative routes for missing authentication.",
            )
        elif step == 3:
            return AssessmentDecision(
                decision_type=DecisionType.EXECUTE_ACTION,
                proposed_action=ActionProposal(
                    action_id="sim-act-004",
                    target_host=target_host,
                    target_port=port,
                    tool_name="zap",
                    action_category="passive_vuln_scan",
                    arguments={"target": f"http://{target_host}:{port}", "max_crawl_minutes": 1},
                    rationale=f"[SIMULATION_MODE] Access control flaw confirmed. Initiating Vector 4: Conducting OWASP ZAP baseline audit for security misconfigurations and information disclosure.",
                    expected_evidence="Missing Content Security Policy and server header leakage",
                ),
                rationale="[SIMULATION_MODE] Administrative vulnerability confirmed. Finalizing surface audit: running configuration and security header assessment.",
            )
        else:
            return AssessmentDecision(
                decision_type=DecisionType.OBJECTIVE_ACHIEVED,
                rationale="[SIMULATION_MODE] Comprehensive autonomous penetration test completed. All major vectors (Path Traversal/LFI, SQL Injection, Unauthenticated Administrative Access, and Security Misconfigurations) have been evaluated with verified cryptographic proofs.",
                completion_summary="[SIMULATION_MODE] Autonomous penetration testing lifecycle concluded successfully. Confirmed 4 distinct vulnerabilities across target service with full cryptographic evidence chain.",
            )


def default_mock_model_gateway(scope: ScopeDocument, planner: SimulationPlanner | None = None) -> Any:
    """Returns a callable gateway delegating to a SimulationPlanner instance."""
    p = planner or SimulationPlanner(scope)
    return p.plan

