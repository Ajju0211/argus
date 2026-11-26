"""Independent Verification Reproducer Subsystem for ARGUS (D-08, FV-03).

Executes independent, native HTTP reproducibility probes using httpx to confirm
vulnerabilities without relying on original detector tools or re-running scanners.
"""

from dataclasses import dataclass, field
import hashlib
import json
import time
from typing import Any
from urllib.parse import urlparse
import uuid

import httpx

from core.evidence.evidence_vault import EvidenceVault
from core.findings.claim_validators import validate_claim
from core.policy.policy_engine import PolicyEngine
from packages.contracts.actions import ActionProposal
from packages.contracts.findings import LayerStatus
from packages.contracts.scope import ScopeDocument


@dataclass
class ReproductionResult:
    """Outcome of an independent reproduction attempt (FV-03)."""

    success: bool
    status: LayerStatus
    evidence_id: str | None = None
    request_details: dict[str, Any] = field(default_factory=dict)
    response_details: dict[str, Any] = field(default_factory=dict)
    reason: str | None = None
    diff: str | None = None


class FindingReproducer:
    """Orchestrates independent reproduction probes against authorized targets."""

    def __init__(
        self,
        scope: ScopeDocument | None = None,
        policy_engine: PolicyEngine | None = None,
        evidence_vault: EvidenceVault | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self.scope = scope
        self.policy_engine = policy_engine or (PolicyEngine(scope) if scope else None)
        self.evidence_vault = evidence_vault
        self._client = client

    def _get_client(self) -> httpx.Client:
        if self._client is not None:
            return self._client
        return httpx.Client(
            timeout=5.0,
            verify=False,
            follow_redirects=False,
            headers={"User-Agent": "ARGUS-Reproducer/1.0"},
        )

    def reproduce(
        self,
        claim_type: str,
        target_url: str,
        claim_params: dict[str, Any] | None = None,
        assessment_id: str = "asm-reproduction",
        baseline_url: str | None = None,
    ) -> ReproductionResult:
        """Independently verifies vulnerability claim via native probe (FV-03)."""
        norm_claim = claim_type.strip().lower().replace("-", "_")
        params = claim_params or {}

        # 1. Non-HTTP claims are not reproducible via HTTP reproducer
        if norm_claim in ("network_recon", "port_scan", "banner_grab", "host_discovery"):
            return ReproductionResult(
                success=False,
                status=LayerStatus.NOT_APPLICABLE,
                reason="Non-HTTP network recon claims are not applicable for independent HTTP reproduction probe",
            )

        parsed = urlparse(target_url)
        host = parsed.hostname or target_url
        port = parsed.port or (443 if parsed.scheme == "https" else 80)

        # 2. Scope and Policy Check (verification_replay category)
        if self.policy_engine:
            proposal = ActionProposal(
                action_id=f"act-repro-{uuid.uuid4().hex[:8]}",
                target_host=host,
                target_port=port,
                tool_name="reproducer",
                action_category="verification_replay",
                arguments={"url": target_url, "claim": norm_claim, **params},
                rationale=f"Independent reproduction replay for {norm_claim}",
                expected_evidence="Reproduction HTTP trace",
            )
            decision = self.policy_engine.evaluate(proposal)
            if not decision.approved:
                return ReproductionResult(
                    success=False,
                    status=LayerStatus.FAILED,
                    reason=f"Policy gate denied reproduction: {decision.reason}",
                )

        client = self._get_client()
        try:
            # 3. Execute Primary Probe
            t0 = time.monotonic()
            method = str(params.get("method", "GET")).upper()
            headers = {"User-Agent": "ARGUS-Reproducer/1.0", **params.get("headers", {})}
            data = params.get("data")

            resp = client.request(method, target_url, headers=headers, data=data)
            duration = time.monotonic() - t0

            req_data = {
                "url": target_url,
                "method": method,
                "headers": headers,
                "data": data,
                "path": parsed.path,
                **params,
            }
            resp_data = {
                "status_code": resp.status_code,
                "headers": dict(resp.headers),
                "body": resp.text,
                "duration": duration,
            }

            # 4. Execute Negative Control Baseline Request
            base_data: dict[str, Any] | None = None
            if baseline_url or norm_claim in ("path_traversal", "file_read", "directory_listing", "command_injection"):
                b_url = baseline_url or f"{parsed.scheme}://{parsed.netloc}/nonexistent-control-{uuid.uuid4().hex[:8]}"
                try:
                    b_resp = client.get(b_url, headers={"User-Agent": "ARGUS-Reproducer/1.0"})
                    base_data = {
                        "status_code": b_resp.status_code,
                        "headers": dict(b_resp.headers),
                        "body": b_resp.text,
                    }
                except Exception:
                    base_data = None

            # 5. Validate Claim with Domain Validator
            val_res = validate_claim(norm_claim, req_data, resp_data, base_data)
            if not val_res.valid:
                diff_summary = f"Expected valid {norm_claim} proof, but response was status {resp.status_code} with body snippet: {resp.text[:200]!r}"
                return ReproductionResult(
                    success=False,
                    status=LayerStatus.FAILED,
                    request_details=req_data,
                    response_details=resp_data,
                    reason=f"Reproduction mismatch: {val_res.reason}",
                    diff=diff_summary,
                )

            # 6. Store Reproduction Artifact in Evidence Vault (Tier T3)
            evidence_id = None
            if self.evidence_vault:
                raw_repr = (
                    f"=== ARGUS INDEPENDENT REPRODUCTION TRACE ===\n"
                    f"Timestamp: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}\n"
                    f"Claim: {norm_claim}\n"
                    f"Claim parameters: {json.dumps(params, sort_keys=True, default=str)}\n"
                    f"Request: {method} {target_url}\n"
                    f"Headers: {json.dumps(headers)}\n\n"
                    f"HTTP/{resp.http_version if hasattr(resp, 'http_version') else '1.1'} {resp.status_code} {getattr(resp, 'reason_phrase', 'OK')}\n"
                    f"{resp.text[:4096]}"
                )
                art = self.evidence_vault.store_artifact(
                    assessment_id=assessment_id,
                    tool_name="reproducer",
                    raw_content=raw_repr,
                    cmd=f"httpx.{method.lower()}({target_url})",
                    tool_version="1.0.0",
                    content_type="text/plain",
                    metadata={
                        "tier": "T3",
                        "kind": "reproduction",
                        "claim": norm_claim,
                        "claim_params": {k: str(v) for k, v in params.items() if k != "headers"},
                        "target_url": target_url,
                        "http_status": resp.status_code,
                        "response_sha256": hashlib.sha256(resp.content).hexdigest(),
                    },
                )
                evidence_id = art.evidence_id

            return ReproductionResult(
                success=True,
                status=LayerStatus.PASSED,
                evidence_id=evidence_id,
                request_details=req_data,
                response_details=resp_data,
                reason="Vulnerability independently reproduced and confirmed",
            )

        except Exception as err:
            return ReproductionResult(
                success=False,
                status=LayerStatus.FAILED,
                reason=f"Reproduction probe encountered connection error: {err}",
            )

