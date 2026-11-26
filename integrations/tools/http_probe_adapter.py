"""Native HTTP Probe Security Adapter for ARGUS (D-01, TR-04).

Performs lightweight, non-destructive HTTP/HTTPS probing, banner grabbing, technology
fingerprinting, and security header auditing with zero external binary dependencies.
"""

import json
import re
import time
from typing import Any
from urllib.parse import urlparse

import httpx
from pydantic import ValidationError, model_validator

from integrations.tools.base import (
    BaseToolArgs,
    NormalizedObservation,
    ToolAdapter,
    prefer_http_url,
)
from packages.contracts.tools import (
    ToolCapability,
    ToolInvocation,
    ToolManifest,
    ToolPermission,
    ToolResult,
)


class HttpProbeArgs(BaseToolArgs):
    """Schema for http_probe execution arguments (X-04, TR-04)."""

    target: str | None = None
    target_url: str | None = None
    path: str = "/"
    timeout_seconds: int = 10
    follow_redirects: bool = False

    @model_validator(mode="before")
    @classmethod
    def normalize_keys(cls, data: Any) -> Any:
        if isinstance(data, dict):
            d = dict(data)
            if "url" in d and "target" not in d and "target_url" not in d:
                d["target"] = d["url"]
            return d
        return data

    @model_validator(mode="after")
    def validate_http_params(self) -> "HttpProbeArgs":
        target = prefer_http_url(self.target, self.target_url) or ""
        if not target:
            raise ValueError("Target URL must not be empty")

        if any(c in target for c in [";", "&", "|", "`", "$", "(", ")", "\n", "\r", " "]):
            raise ValueError(f"Dangerous characters in target '{target}'")

        if not target.startswith(("http://", "https://")):
            raise ValueError(f"Target must use http:// or https:// scheme, got: '{target}'")

        return self


class HttpProbeAdapter(ToolAdapter):
    """Adapter for native HTTP probing, fingerprinting, and header auditing (TR-04)."""

    @property
    def args_schema(self) -> type[HttpProbeArgs]:
        return HttpProbeArgs

    @property
    def tool_name(self) -> str:
        return "http_probe"

    @property
    def capabilities(self) -> list[str]:
        return ["service_fingerprint", "header_audit"]

    @property
    def categories(self) -> list[str]:
        return ["service_fingerprint", "network_recon"]

    @property
    def risk_level(self) -> str:
        return "LOW"

    @property
    def manifest(self) -> ToolManifest:
        return ToolManifest(
            name="http_probe",
            version="1.0.0",
            description="Native HTTP probing and technology fingerprinting adapter",
            capabilities=[
                ToolCapability(
                    id="service_fingerprint",
                    description="Fingerprints web servers, titles, technology stacks, and response codes",
                    observation_types=["service_version", "service_info"],
                    action_categories=["service_fingerprint", "network_recon"],
                    requires_active_verification=False,
                ),
                ToolCapability(
                    id="header_audit",
                    description="Evaluates presence and configuration of security headers (CSP, HSTS, X-Frame-Options)",
                    observation_types=["vuln_candidate"],
                    action_categories=["service_fingerprint", "passive_vuln_scan"],
                    requires_active_verification=False,
                ),
            ],
            inputs_schema=self.args_schema.model_json_schema(),
            permissions=ToolPermission(
                network_egress=True,
                filesystem_read=[],
                filesystem_write=[],
                service_access=[],
                handles_secrets=False,
            ),
            limitations=["Limited to HTTP and HTTPS protocols", "Does not execute client-side JavaScript"],
            risk_level="LOW",
            cost="LOW",
            requires_confirmation=False,
            docs_url=None,
            availability_check="native",
        )

    def check_availability(self) -> tuple[bool, str]:
        """Native Python adapter is always available (TR-04)."""
        return True, "Native Python http_probe adapter is available"

    def validate_args(self, args: dict[str, Any]) -> bool:
        try:
            HttpProbeArgs.model_validate(args)
            return True
        except (ValidationError, ValueError):
            return False

    def build_command(self, args: dict[str, Any]) -> list[str]:
        """Synthesizes representative command for logging / auditing."""
        parsed = HttpProbeArgs.model_validate(args)
        target = prefer_http_url(parsed.target, parsed.target_url) or ""
        return ["http_probe", "--url", str(target), "--path", parsed.path]

    def execute(self, invocation_or_args: dict[str, Any] | ToolInvocation) -> ToolResult:
        """Executes HTTP probe via httpx and returns structured probe telemetry."""
        if isinstance(invocation_or_args, ToolInvocation):
            args = invocation_or_args.arguments
            timeout = invocation_or_args.timeout_seconds
        else:
            args = invocation_or_args
            timeout = int(args.get("timeout_seconds", 10))

        if not self.validate_args(args):
            return ToolResult(
                exit_code=1,
                stdout="",
                stderr=f"Invalid arguments for http_probe: {args}",
            )

        parsed = HttpProbeArgs.model_validate(args)
        target = prefer_http_url(parsed.target, parsed.target_url) or ""
        path = parsed.path if parsed.path.startswith("/") else f"/{parsed.path}"
        url = f"{target.rstrip('/')}{path}"

        t0 = time.monotonic()
        try:
            headers = {"User-Agent": "ARGUS-Scanner/1.0"}
            with httpx.Client(timeout=timeout, verify=False, follow_redirects=parsed.follow_redirects) as client:
                resp = client.get(url, headers=headers)

            body_sample = resp.text[:4096]
            title_match = re.search(r"<title>(.*?)</title>", body_sample, re.IGNORECASE | re.DOTALL)
            title = title_match.group(1).strip() if title_match else ""

            resp_headers = {str(k).lower(): str(v) for k, v in resp.headers.items()} if hasattr(resp.headers, "items") else {}
            server_header = resp_headers.get("server", "")
            security_header_gaps = []
            if "content-security-policy" not in resp_headers:
                security_header_gaps.append("Content-Security-Policy header not set")
            if "x-frame-options" not in resp_headers and "frame-ancestors" not in resp_headers.get("content-security-policy", ""):
                security_header_gaps.append("X-Frame-Options header not set (clickjacking risk)")
            if "x-content-type-options" not in resp_headers:
                security_header_gaps.append("X-Content-Type-Options header not set (MIME sniffing risk)")
            if url.startswith("https://") and "strict-transport-security" not in resp_headers:
                security_header_gaps.append("Strict-Transport-Security (HSTS) header not set")

            result_data = {
                "target_url": url,
                "status_code": resp.status_code,
                "reason_phrase": str(getattr(resp, "reason_phrase", "") or ""),
                "server": server_header,
                "title": title,
                "headers": dict(resp.headers),
                "security_gaps": security_header_gaps,
                "body_snippet": body_sample[:500],
            }

            duration = time.monotonic() - t0
            return ToolResult(
                exit_code=0,
                stdout=json.dumps(result_data),
                stderr="",
                duration_seconds=duration,
                evidence_metadata={
                    "status_code": resp.status_code,
                    "server": server_header,
                    "title": title,
                },
            )
        except Exception as err:
            duration = time.monotonic() - t0
            return ToolResult(
                exit_code=1,
                stdout="",
                stderr=f"HTTP probe connection error for {url}: {err}",
                duration_seconds=duration,
            )

    def parse_output(self, raw_output: str, evidence_id: str) -> list[NormalizedObservation]:
        """Parses probe output into service_version and vuln_candidate observations."""
        observations: list[NormalizedObservation] = []
        if not raw_output.strip().startswith("{"):
            return observations

        try:
            data = json.loads(raw_output)
        except json.JSONDecodeError:
            return observations

        target_url = data.get("target_url", "")
        parsed_target = urlparse(target_url)
        host = parsed_target.hostname or target_url
        server = data.get("server", "")
        title = data.get("title", "")
        status_code = data.get("status_code", 200)

        # 1. Service version / fingerprint observation
        observations.append(
            NormalizedObservation(
                tool=self.tool_name,
                target=host,
                observation_type="service_version",
                data={
                    "url": target_url,
                    "port": parsed_target.port or (443 if parsed_target.scheme == "https" else 80),
                    "service": parsed_target.scheme or "http",
                    "product": server or "web-server",
                    "server": server,
                    "title": title,
                    "status_code": status_code,
                },
                severity_hint="INFO",
                raw_evidence_id=evidence_id,
            )
        )

        # 2. Security header gaps
        gap_header_names = {
            "Content-Security-Policy header not set": "content-security-policy",
            "X-Frame-Options header not set (clickjacking risk)": "x-frame-options",
            "X-Content-Type-Options header not set (MIME sniffing risk)": "x-content-type-options",
            "Strict-Transport-Security (HSTS) header not set": "strict-transport-security",
        }
        # Only retain headers needed for claim validation. Avoid persisting cookies
        # or other response metadata in normalized state.
        security_header_names = {
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
            "strict-transport-security",
            "referrer-policy",
            "permissions-policy",
        }
        response_headers = {
            str(key).lower(): str(value)
            for key, value in (data.get("headers") or {}).items()
            if str(key).lower() in security_header_names
        }
        for gap in data.get("security_gaps", []):
            observations.append(
                NormalizedObservation(
                    tool=self.tool_name,
                    target=host,
                    observation_type="vuln_candidate",
                    data={
                        "name": gap,
                        "description": f"Audited URL {target_url} is missing standard security hardening header.",
                        "matched_at": target_url,
                        "solution": "Configure appropriate HTTP security headers in server response.",
                        "header_name": gap_header_names.get(gap, ""),
                        "cwe_id": "CWE-693",
                        # MEDIUM matches the CWE-693 derived CVSS base score
                        # (5.3) so severity and CVSS never contradict.
                        "severity": "MEDIUM",
                        "headers": response_headers,
                    },
                    severity_hint="MEDIUM",
                    raw_evidence_id=evidence_id,
                )
            )

        return observations
