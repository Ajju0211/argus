"""Passive OpenAPI / Swagger Discovery and Schema Parsing for ARGUS (EA-04).

Discovers, parses, and summarizes REST/OpenAPI schemas passively (GET only) without
invoking state-changing endpoints or attempting authentication bypass.
"""

from __future__ import annotations

import json
import logging
from typing import Any
from urllib.parse import urljoin

import httpx
from pydantic import BaseModel, Field

logger = logging.getLogger(__name__)

WELL_KNOWN_OPENAPI_PATHS = [
    "/openapi.json",
    "/swagger.json",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
]


class OpenApiEndpoint(BaseModel):
    """Normalized API endpoint summary from OpenAPI / Swagger spec."""

    path: str
    method: str
    summary: str = ""
    parameters: list[str] = Field(default_factory=list)
    auth_required: bool = False
    auth_schemes: list[str] = Field(default_factory=list)


class OpenApiDiscovery(BaseModel):
    """Result of passive OpenAPI schema discovery."""

    found: bool = False
    spec_url: str | None = None
    spec_version: str | None = None
    title: str = ""
    version: str = ""
    endpoints: list[OpenApiEndpoint] = Field(default_factory=list)
    auth_required: bool = False
    raw_spec: dict[str, Any] | None = None


def parse_openapi_spec(spec_data: dict[str, Any], spec_url: str = "") -> OpenApiDiscovery:
    """Parses Swagger 2.0 or OpenAPI 3.0+ JSON schemas into normalized endpoints."""
    spec_version = (
        str(spec_data.get("openapi") or spec_data.get("swagger") or "").strip() or "unknown"
    )
    info = spec_data.get("info") or {}
    title = str(info.get("title") or "API Spec").strip()
    version = str(info.get("version") or "1.0.0").strip()

    # Detect global security definitions
    global_security = spec_data.get("security") or []
    components = spec_data.get("components") or {}
    security_schemes = (
        components.get("securitySchemes") or spec_data.get("securityDefinitions") or {}
    )
    has_global_auth = bool(global_security)

    endpoints: list[OpenApiEndpoint] = []
    paths = spec_data.get("paths") or {}
    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            if method.lower() not in ("get", "post", "put", "delete", "patch", "options", "head"):
                continue
            if not isinstance(operation, dict):
                continue

            summary = str(operation.get("summary") or operation.get("description") or "").strip()
            # Extract parameters
            params = []
            for p in operation.get("parameters") or []:
                if isinstance(p, dict) and "name" in p:
                    params.append(p["name"])

            # Check operation security
            op_security = operation.get("security")
            if op_security is not None:
                op_auth = len(op_security) > 0
                schemes = [list(s.keys())[0] for s in op_security if isinstance(s, dict) and s]
            else:
                op_auth = has_global_auth
                schemes = list(security_schemes.keys()) if has_global_auth else []

            endpoints.append(
                OpenApiEndpoint(
                    path=path,
                    method=method.upper(),
                    summary=summary[:100],
                    parameters=params[:10],
                    auth_required=op_auth,
                    auth_schemes=schemes,
                )
            )

    any_auth = has_global_auth or any(e.auth_required for e in endpoints)
    return OpenApiDiscovery(
        found=True,
        spec_url=spec_url,
        spec_version=spec_version,
        title=title,
        version=version,
        endpoints=endpoints,
        auth_required=any_auth,
        raw_spec=spec_data,
    )


def discover_openapi(
    base_url: str,
    client: httpx.Client | None = None,
    timeout: float = 3.0,
) -> OpenApiDiscovery:
    """Attempts passive GET requests on well-known OpenAPI documentation endpoints (EA-04)."""
    clean_base = base_url.rstrip("/")
    should_close = False
    if client is None:
        client = httpx.Client(timeout=timeout, verify=False, follow_redirects=False)
        should_close = True

    try:
        for path in WELL_KNOWN_OPENAPI_PATHS:
            target_url = urljoin(clean_base + "/", path.lstrip("/"))
            try:
                resp = client.get(
                    target_url,
                    headers={"User-Agent": "ARGUS-Discovery/1.0", "Accept": "application/json"},
                )
                if resp.status_code == 200:
                    text = resp.text.strip()
                    if text.startswith("{"):
                        data = json.loads(text)
                        if isinstance(data, dict) and ("paths" in data or "openapi" in data or "swagger" in data):
                            return parse_openapi_spec(data, spec_url=target_url)
            except Exception:
                continue

        return OpenApiDiscovery(found=False)
    finally:
        if should_close:
            client.close()

