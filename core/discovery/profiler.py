"""Target Profiling and Environment Adaptation Subsystem for ARGUS (EA-01, EA-05).

Deterministically analyzes and profiles targets using passive observation, safe HTTP
probes, TLS connection inspection, and OpenAPI discovery before planning actions.
Replaces implicit lab assumptions with evidence-backed target capabilities.
"""

from __future__ import annotations

import json
import logging
import re
import socket
import ssl
from enum import Enum
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
from pydantic import BaseModel, Field

from core.discovery.openapi import OpenApiEndpoint, discover_openapi
from core.evidence.evidence_vault import EvidenceVault

logger = logging.getLogger(__name__)


class TargetKind(str, Enum):
    """Categorized architectural kind of an assessment target (EA-01)."""

    WEB_APP = "web_app"
    API = "api"
    STATIC_SITE = "static_site"
    NETWORK_HOST = "network_host"
    AUTH_WALLED = "auth_walled"
    UNKNOWN = "unknown"


class TargetProfile(BaseModel):
    """Structured architectural profile of a target host/service (EA-01, EA-05)."""

    kind: TargetKind = TargetKind.UNKNOWN
    scheme: Literal["http", "https", "tcp"] = "tcp"
    server: str | None = None
    title: str | None = None
    tech_hints: list[str] = Field(default_factory=list)
    tls: dict[str, Any] | None = None
    auth_required: bool = False
    openapi: bool = False
    openapi_endpoints: list[OpenApiEndpoint] = Field(default_factory=list)
    robots: bool = False
    sitemap: bool = False
    confidence: float = 0.5
    evidence_ids: list[str] = Field(default_factory=list)
    security_gaps: list[str] = Field(default_factory=list)


def inspect_tls_certificate(host: str, port: int = 443, timeout: float = 3.0) -> dict[str, Any] | None:
    """Safely extracts TLS certificate details without failing on self-signed certs (EA-05)."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert(binary_form=False)
                version = ssock.version()
                cipher = ssock.cipher()
                return {
                    "version": version,
                    "cipher": cipher[0] if cipher else None,
                    "bits": cipher[2] if cipher else None,
                    "subject": cert.get("subject") if cert else None,
                    "issuer": cert.get("issuer") if cert else None,
                    "expiry": cert.get("notAfter") if cert else None,
                }
    except Exception as exc:
        logger.debug("TLS inspection failed for %s:%d: %s", host, port, exc)
        return None


class TargetProfiler:
    """Deterministic environment profiler for targets (EA-01)."""

    def __init__(
        self,
        evidence_vault: EvidenceVault | None = None,
        assessment_id: str = "asm-profiling",
        client: httpx.Client | None = None,
    ) -> None:
        self.evidence_vault = evidence_vault
        self.assessment_id = assessment_id
        self._client = client

    def profile_target(
        self,
        target_host: str,
        target_port: int | None = None,
        allowed_ports: list[int] | None = None,
        discovered_services: list[dict[str, Any]] | None = None,
    ) -> TargetProfile:
        """Analyzes target surface to determine architecture, tech stack, and auth requirements."""
        clean_host = target_host.strip()
        if "://" in clean_host:
            parsed = urlparse(clean_host)
            clean_host = parsed.hostname or clean_host
            scheme_hint = parsed.scheme.lower()
            if parsed.port and not target_port:
                target_port = parsed.port
        else:
            scheme_hint = "https" if target_port in (443, 8443) else "http"

        tech_hints: set[str] = set()
        evidence_ids: list[str] = []
        server_banner: str | None = None
        page_title: str | None = None
        auth_required = False
        security_gaps: list[str] = []
        tls_info: dict[str, Any] | None = None
        robots_found = False
        sitemap_found = False
        openapi_found = False
        openapi_endpoints: list[OpenApiEndpoint] = []

        # 1. Incorporate known services from nmap/recon baseline
        services = discovered_services or []
        for svc in services:
            prod = svc.get("product")
            ver = svc.get("version")
            if prod:
                tech_hints.add(f"{prod} {ver}".strip() if ver else prod)
                if not server_banner:
                    server_banner = f"{prod} {ver}".strip() if ver else prod

        # 2. Determine primary web ports to probe
        ports_to_probe: list[int] = []
        if target_port:
            ports_to_probe.append(target_port)
        elif allowed_ports:
            for p in allowed_ports:
                if p in (80, 443, 8080, 8443, 3000, 5000, 8000) and p not in ports_to_probe:
                    ports_to_probe.append(p)
        if not ports_to_probe:
            ports_to_probe = [80]

        primary_port = ports_to_probe[0]
        effective_scheme = "https" if (primary_port in (443, 8443) or scheme_hint == "https") else "http"
        base_url = f"{effective_scheme}://{clean_host}:{primary_port}"

        # 3. TLS Inspection if HTTPS
        if effective_scheme == "https":
            tls_info = inspect_tls_certificate(clean_host, port=primary_port)
            if tls_info:
                tech_hints.add(f"TLS {tls_info.get('version', '')}".strip())

        # 4. Safe HTTP Probe
        client = self._client or httpx.Client(timeout=4.0, verify=False, follow_redirects=False)
        should_close = self._client is None
        try:
            try:
                resp = client.get(
                    f"{base_url}/",
                    headers={"User-Agent": "ARGUS-Profiler/1.0", "Accept": "*/*"},
                )
                status_code = resp.status_code
                headers = {k.lower(): v for k, v in resp.headers.items()}
                body_sample = resp.text[:4096]

                # Store raw evidence
                if self.evidence_vault:
                    art = self.evidence_vault.store_artifact(
                        assessment_id=self.assessment_id,
                        tool_name="profiler",
                        raw_content=f"GET {base_url}/\nHTTP {status_code}\n" + json.dumps(dict(resp.headers), indent=2) + "\n\n" + body_sample,
                        cmd=f"profiler.get({base_url}/)",
                        metadata={"phase": "profiling", "status_code": status_code},
                    )
                    evidence_ids.append(art.evidence_id)

                # Check Auth Wall
                if status_code in (401, 403):
                    auth_required = True
                    tech_hints.add(f"HTTP {status_code} Auth Required")

                # Extract Server & Tech Headers
                if "server" in headers:
                    server_banner = headers["server"]
                    tech_hints.add(server_banner)
                if "x-powered-by" in headers:
                    tech_hints.add(headers["x-powered-by"])

                # Extract HTML Title
                title_match = re.search(r"<title>(.*?)</title>", body_sample, re.IGNORECASE | re.DOTALL)
                if title_match:
                    page_title = title_match.group(1).strip()

                # Extract generator meta tags
                gen_match = re.search(r'<meta\s+name=["\']generator["\']\s+content=["\']([^"\']+)["\']', body_sample, re.IGNORECASE)
                if gen_match:
                    tech_hints.add(gen_match.group(1).strip())

                # SPA hints
                if re.search(r'<div\s+id=["\'](?:root|app)["\']', body_sample, re.IGNORECASE):
                    tech_hints.add("Single-Page Application (SPA)")

                # Security headers check
                if "content-security-policy" not in headers:
                    security_gaps.append("Missing Content-Security-Policy")
                if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
                    security_gaps.append("Missing X-Frame-Options")
                if "x-content-type-options" not in headers:
                    security_gaps.append("Missing X-Content-Type-Options")
                if effective_scheme == "https" and "strict-transport-security" not in headers:
                    security_gaps.append("Missing HSTS")

            except Exception as exc:
                logger.debug("Base probe to %s failed: %s", base_url, exc)
                # Unreachable target
                if not services:
                    return TargetProfile(
                        kind=TargetKind.UNKNOWN,
                        scheme=effective_scheme,
                        confidence=0.0,
                        tech_hints=["Unreachable endpoint"],
                    )

            # 5. Check well-known resources: robots.txt, sitemap.xml
            try:
                r_resp = client.get(f"{base_url}/robots.txt", headers={"User-Agent": "ARGUS-Profiler/1.0"})
                if r_resp.status_code == 200 and "user-agent" in r_resp.text.lower():
                    robots_found = True
                    tech_hints.add("robots.txt")
            except Exception:
                pass

            try:
                s_resp = client.get(f"{base_url}/sitemap.xml", headers={"User-Agent": "ARGUS-Profiler/1.0"})
                if s_resp.status_code == 200 and "<urlset" in s_resp.text.lower():
                    sitemap_found = True
                    tech_hints.add("sitemap.xml")
            except Exception:
                pass

            # 6. Passive OpenAPI discovery
            try:
                api_disc = discover_openapi(base_url, client=client, timeout=2.0)
                if api_disc.found:
                    openapi_found = True
                    openapi_endpoints = api_disc.endpoints
                    tech_hints.add(f"OpenAPI ({api_disc.title or 'API Spec'})")
                    if api_disc.auth_required:
                        auth_required = True
            except Exception:
                pass

        finally:
            if should_close:
                client.close()

        # 7. Classify target kind
        if auth_required:
            kind = TargetKind.AUTH_WALLED
            confidence = 0.95
        elif openapi_found:
            kind = TargetKind.API
            confidence = 0.95
        elif any("spa" in h.lower() or "react" in h.lower() or "vue" in h.lower() for h in tech_hints):
            kind = TargetKind.WEB_APP
            confidence = 0.9
        elif page_title or robots_found or sitemap_found:
            kind = TargetKind.WEB_APP
            confidence = 0.8
        elif services and not any(s.get("port") in (80, 443, 8080, 8443) for s in services):
            kind = TargetKind.NETWORK_HOST
            confidence = 0.85
        elif server_banner:
            kind = TargetKind.STATIC_SITE
            confidence = 0.7
        else:
            kind = TargetKind.UNKNOWN
            confidence = 0.2

        return TargetProfile(
            kind=kind,
            scheme=effective_scheme,
            server=server_banner,
            title=page_title,
            tech_hints=sorted(tech_hints),
            tls=tls_info,
            auth_required=auth_required,
            openapi=openapi_found,
            openapi_endpoints=openapi_endpoints,
            robots=robots_found,
            sitemap=sitemap_found,
            confidence=confidence,
            evidence_ids=evidence_ids,
            security_gaps=security_gaps,
        )
