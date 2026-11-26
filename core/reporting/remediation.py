"""Actionable Vulnerability Remediation Catalog for ARGUS (RP-03, D-11).

Provides specific, authoritative remediation guidance mapped by CWE, tool output
(ZAP solution / Nuclei remediation), or catalog standards, complete with retest
commands, effort ratings, and standard references.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Literal

from pydantic import BaseModel, Field

from core.reporting.severity import ZAP_PLUGIN_CWE_MAP, normalize_cwe_id

logger = logging.getLogger(__name__)


class Remediation(BaseModel):
    """Structured, actionable remediation guidance (RP-03, D-11)."""

    cwe_id: str | None = None
    title: str
    fix_steps: list[str]
    references: list[str] = Field(default_factory=list)
    effort: Literal["LOW", "MEDIUM", "HIGH"] = "MEDIUM"
    retest_command: str | None = None
    source: Literal["CATALOG", "TOOL", "GENERIC"]


# Vetted remediation guidance catalog keyed by canonical CWE ID
REMEDIATION_CATALOG: dict[str, dict[str, Any]] = {
    "CWE-22": {
        "title": "Sanitize Path Traversal and Restrict File Access",
        "fix_steps": [
            "Validate all user-supplied file and path arguments against a strict whitelist of alphanumeric basenames.",
            "Resolve paths to their canonical target using secure path normalization (e.g. os.path.realpath) and verify that the target starts with the intended base directory.",
            "Harden web server configuration: enforce strict root directory access controls and ensure the web server is upgraded to the latest secure vendor release.",
        ],
        "references": [
            "https://cwe.mitre.org/data/definitions/22.html",
            "https://owasp.org/www-community/attacks/Path_Traversal",
        ],
        "effort": "MEDIUM",
    },
    "CWE-78": {
        "title": "Prevent OS Command Injection via Safe Parameterized APIs",
        "fix_steps": [
            "Eliminate shell execution invocations (e.g. system(), exec(), popen(), shell=True) and replace with parameterized process APIs.",
            "Pass execution parameters as discrete argument vectors rather than concatenated command strings.",
            "Enforce strict input validation using an allowlist of permitted characters before executing any process.",
        ],
        "references": [
            "https://cwe.mitre.org/data/definitions/78.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
        ],
        "effort": "HIGH",
    },
    "CWE-79": {
        "title": "Context-Aware Output Encoding and Content Security Policy",
        "fix_steps": [
            "Apply contextual output encoding (HTML, JavaScript, CSS, URL) to all untrusted data before rendering in web responses.",
            "Implement a strict Content-Security-Policy (CSP) HTTP header with object-src 'none' and nonces for scripts.",
            "Ensure sensitive session cookies are marked with HttpOnly, Secure, and SameSite=Strict/Lax flags.",
        ],
        "references": [
            "https://cwe.mitre.org/data/definitions/79.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
        ],
        "effort": "MEDIUM",
    },
    "CWE-89": {
        "title": "Use Parameterized Queries to Neutralize SQL Injection",
        "fix_steps": [
            "Refactor all dynamic database interactions to use parameterized prepared statements or a hardened ORM.",
            "Avoid string concatenation, formatting, or interpolation when building SQL queries.",
            "Configure least-privilege database user credentials restricting administrative or schema-altering commands.",
        ],
        "references": [
            "https://cwe.mitre.org/data/definitions/89.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
        ],
        "effort": "HIGH",
    },
    "CWE-200": {
        "title": "Restrict Access to Sensitive Configuration and Environment Files",
        "fix_steps": [
            "Configure web server rules to deny access to sensitive files (.env, .git, config.json, backup archives).",
            "Store production configuration and secrets in environment secret vaults rather than static web directories.",
            "Disable directory listing and server banner version exposure in web server settings.",
        ],
        "references": [
            "https://cwe.mitre.org/data/definitions/200.html",
        ],
        "effort": "LOW",
    },
    "CWE-319": {
        "title": "Enforce Encrypted Transport with TLS and HSTS",
        "fix_steps": [
            "Redirect all plaintext HTTP traffic to HTTPS (port 443) with an HTTP 301 Permanent Redirect.",
            "Deploy the HTTP Strict-Transport-Security (HSTS) header: max-age=31536000; includeSubDomains; preload.",
            "Disable legacy cipher suites and enforce TLS 1.2 or TLS 1.3.",
        ],
        "references": [
            "https://cwe.mitre.org/data/definitions/319.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Protection_Cheat_Sheet.html",
        ],
        "effort": "LOW",
    },
    "CWE-693": {
        "title": "Deploy Hardened HTTP Security Headers",
        "fix_steps": [
            "Add X-Content-Type-Options: nosniff header to prevent MIME type sniffing.",
            "Add X-Frame-Options: DENY or SAMEORIGIN header to prevent UI redressing / clickjacking.",
            "Add Content-Security-Policy and Referrer-Policy headers to restrict resource loading and leakage.",
        ],
        "references": [
            "https://cwe.mitre.org/data/definitions/693.html",
            "https://owasp.org/www-project-secure-headers/",
        ],
        "effort": "LOW",
    },
    "CWE-16": {
        "title": "Harden Server and Application Configuration",
        "fix_steps": [
            "Audit web server configuration files to disable unnecessary modules, default pages, and test endpoints.",
            "Set secure cache control headers (Cache-Control: no-store) on sensitive application responses.",
            "Review access permissions on configuration and credential assets.",
        ],
        "references": [
            "https://cwe.mitre.org/data/definitions/16.html",
        ],
        "effort": "LOW",
    },
}


HEADER_REMEDIATION_CATALOG: dict[str, dict[str, Any]] = {
    "content-security-policy": {
        "title": "Deploy a Restrictive Content-Security-Policy",
        "fix_steps": [
            "Define a Content-Security-Policy header for all HTML responses, starting from default-src 'self'.",
            "Restrict script execution with nonces or hashes and set object-src 'none' and base-uri 'self'.",
            "Roll out in report-only mode first, then enforce after validating legitimate application resources.",
        ],
        "references": [
            "https://owasp.org/www-project-secure-headers/",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
        ],
    },
    "x-frame-options": {
        "title": "Prevent Clickjacking with Frame Controls",
        "fix_steps": [
            "Add X-Frame-Options: DENY, or SAMEORIGIN when same-origin framing is required.",
            "Prefer a Content-Security-Policy frame-ancestors directive for modern browsers and keep X-Frame-Options as a fallback.",
            "Verify that sensitive state-changing actions cannot be triggered from framed third-party pages.",
        ],
        "references": [
            "https://owasp.org/www-project-secure-headers/",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options",
        ],
    },
    "x-content-type-options": {
        "title": "Disable MIME Sniffing with X-Content-Type-Options",
        "fix_steps": [
            "Add X-Content-Type-Options: nosniff to all responses.",
            "Ensure every response declares an accurate Content-Type header.",
            "Retest that browsers no longer reinterpret uploaded or user-controlled content.",
        ],
        "references": [
            "https://owasp.org/www-project-secure-headers/",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
        ],
    },
    "strict-transport-security": {
        "title": "Enforce HTTPS with HTTP Strict Transport Security",
        "fix_steps": [
            "Redirect all plaintext HTTP traffic to HTTPS with a permanent redirect.",
            "Add Strict-Transport-Security: max-age=31536000; includeSubDomains after confirming HTTPS coverage.",
            "Only add the preload directive after all subdomains are verified as HTTPS-only.",
        ],
        "references": [
            "https://owasp.org/www-project-secure-headers/",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security",
        ],
    },
}


def _extract_retest_command(
    observation_data: dict[str, Any],
    target_url: str | None = None,
) -> str | None:
    """Derives a reproducible retest curl command from observation data or target."""
    curl_cmd = observation_data.get("curl_command") or observation_data.get("curl_raw")
    if curl_cmd:
        clean = (
            str(curl_cmd)
            .replace("“", '"')
            .replace("”", '"')
            .replace("‘", "'")
            .replace("’", "'")
            .strip()
        )
        return clean

    matched_at = observation_data.get("matched_at") or target_url or observation_data.get("url")
    if matched_at and str(matched_at).startswith(("http://", "https://")):
        return f'curl -sS -i -X GET "{matched_at}"'

    return None


def resolve_remediation(
    observation_data: dict[str, Any] | None = None,
    tool_name: str | None = None,
    target_url: str | None = None,
    explicit_cwe: str | None = None,
) -> Remediation:
    """Resolves tailored, actionable remediation guidance following D-11 precedence order.

    Order:
    1. Exact CWE match in REMEDIATION_CATALOG (source="CATALOG")
    2. Tool-provided remediation:
       - ZAP alert 'solution' (source="TOOL")
       - Nuclei template 'remediation' (source="TOOL")
    3. Generic fallback naming the responsible owner (source="GENERIC")
    """
    data = observation_data or {}
    cwe = explicit_cwe or normalize_cwe_id(data.get("cwe_id") or data.get("cweid"))
    plugin_id = str(data.get("plugin_id") or data.get("pluginid") or "").strip()

    if not cwe and plugin_id in ZAP_PLUGIN_CWE_MAP:
        cwe = ZAP_PLUGIN_CWE_MAP[plugin_id]

    retest = _extract_retest_command(data, target_url)

    # 0. Header-specific guidance avoids returning a mixed CWE-693 checklist for
    # every missing-security-header finding.
    header_name = str(data.get("header_name") or "").strip().lower()
    if header_name in HEADER_REMEDIATION_CATALOG:
        entry = HEADER_REMEDIATION_CATALOG[header_name]
        return Remediation(
            cwe_id=cwe or "CWE-693",
            title=entry["title"],
            fix_steps=list(entry["fix_steps"]),
            references=list(entry["references"]),
            effort="LOW",
            retest_command=retest,
            source="CATALOG",
        )

    # 1. Exact CWE match in catalog (CATALOG)
    if cwe and cwe in REMEDIATION_CATALOG:
        entry = REMEDIATION_CATALOG[cwe]
        return Remediation(
            cwe_id=cwe,
            title=entry["title"],
            fix_steps=list(entry["fix_steps"]),
            references=list(entry["references"]),
            effort=entry["effort"],
            retest_command=retest,
            source="CATALOG",
        )

    # 2. Tool-provided remediation (TOOL)
    # ZAP solution field
    zap_solution = data.get("solution")
    if zap_solution and str(zap_solution).strip():
        solution_clean = str(zap_solution).strip()
        steps = [s.strip() for s in solution_clean.split("\n") if s.strip()]
        ref = data.get("reference")
        refs = [str(ref)] if ref else ["https://www.zaproxy.org/"]
        return Remediation(
            cwe_id=cwe,
            title=f"Remediation for {data.get('name', 'Identified Issue')}",
            fix_steps=steps,
            references=refs,
            effort="MEDIUM",
            retest_command=retest,
            source="TOOL",
        )

    # Nuclei template remediation field
    nuclei_remediation = data.get("remediation")
    if nuclei_remediation and str(nuclei_remediation).strip():
        n_steps = [s.strip() for s in str(nuclei_remediation).split("\n") if s.strip()]
        refs = data.get("references") or []
        if isinstance(refs, str):
            refs = [refs]
        return Remediation(
            cwe_id=cwe,
            title=f"Remediation for {data.get('name', 'Vulnerability')}",
            fix_steps=n_steps,
            references=list(refs),
            effort="MEDIUM",
            retest_command=retest,
            source="TOOL",
        )

    # 3. Generic fallback naming the responsible owner (GENERIC)
    responsible_owner = (
        "Vendor patch: Upgrade the affected component to a supported, patched release; "
        "Configuration: Restrict network and application access; "
        "Code change: Sanitize and validate untrusted input before processing."
    )
    return Remediation(
        cwe_id=cwe,
        title="Generic Vulnerability Remediation",
        fix_steps=[
            responsible_owner,
            "Consult the vendor's official security advisory for recommended configuration workarounds.",
            "Verify that access to the affected asset is restricted to authorized administrative networks.",
        ],
        references=["https://cwe.mitre.org/"],
        effort="MEDIUM",
        retest_command=retest,
        source="GENERIC",
    )

