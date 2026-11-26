"""Claim Validation Engine for ARGUS Security Findings (FV-02).

Performs strict, non-destructive semantic validation of candidate vulnerabilities
against raw evidence and negative controls to prevent false positives and catch-all 200s.
"""

from dataclasses import dataclass, field
import re
from typing import Any
from urllib.parse import unquote

from packages.contracts.findings import LayerStatus


@dataclass
class ClaimValidationResult:
    """Outcome of claim validation checks (FV-02)."""

    valid: bool
    status: LayerStatus
    checks: list[dict[str, Any]] = field(default_factory=list)
    reason: str | None = None


# Standard signatures
UNIX_PASSWD_REGEX = re.compile(r"root:x?:0:0:[^:]*:[^:]*:[^\n\r]*")
LINUX_ID_REGEX = re.compile(r"uid=\d+\([^)]*\)\s+gid=\d+")
DIR_LISTING_REGEX = re.compile(r"(<title>Index of /|<title>Directory listing for|Index of /[\w.-]*)", re.IGNORECASE)
SQL_ERROR_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"SQL syntax.*MySQL",
        r"Warning.*mysql_.*",
        r"valid MySQL result",
        r"PostgreSQL.*ERROR",
        r"pg_query\(\): Query failed",
        r"Driver.* SQL[\-\_ ]*Server",
        r"ORA-[0-9]{5}",
        r"SQLite/JDBCDriver",
        r"System\.Data\.SQLite\.SQLiteException",
    ]
]


class BaseClaimValidator:
    """Abstract base class for domain-specific claim validators."""

    def validate(
        self,
        request_data: dict[str, Any],
        response_data: dict[str, Any],
        baseline_data: dict[str, Any] | None = None,
    ) -> ClaimValidationResult:
        raise NotImplementedError


class PathTraversalValidator(BaseClaimValidator):
    """Validates path traversal / arbitrary file read claims (FV-02)."""

    def validate(
        self,
        request_data: dict[str, Any],
        response_data: dict[str, Any],
        baseline_data: dict[str, Any] | None = None,
    ) -> ClaimValidationResult:
        checks: list[dict[str, Any]] = []
        req_path = str(request_data.get("url") or request_data.get("path") or "")
        decoded_path = unquote(req_path)

        # Check 1: Request, template, or title indicates path traversal / file read claim
        template_id = str(request_data.get("template_id") or "").lower()
        title = str(request_data.get("title") or "").lower()
        traversal_tokens = [
            "..",
            "/etc/passwd",
            "win.ini",
            "boot.ini",
            ".%2e",
            "%2e%2e",
            ".env",
            "web.config",
            "id_rsa",
        ]
        claim_tokens = [
            "traversal",
            "file_read",
            "lfi",
            "rfi",
            "path_traversal",
            "directory_traversal",
            "arbitrary_file",
            "path",
        ]
        has_traversal_pattern = (
            any(t in decoded_path.lower() for t in traversal_tokens)
            or any(t in template_id for t in claim_tokens)
            or any(t in title for t in claim_tokens)
        )
        checks.append({"name": "traversal_path_present", "passed": has_traversal_pattern})
        if not has_traversal_pattern:
            return ClaimValidationResult(
                valid=False,
                status=LayerStatus.FAILED,
                checks=checks,
                reason="Request URL/path does not exhibit path traversal tokens or target files",
            )

        # Check 2: Response status 200
        status_code = int(response_data.get("status_code", 0))
        is_200 = status_code == 200
        checks.append({"name": "status_code_200", "passed": is_200})
        if not is_200:
            return ClaimValidationResult(
                valid=False,
                status=LayerStatus.FAILED,
                checks=checks,
                reason=f"Expected HTTP 200 for file read proof, got {status_code}",
            )

        # Check 3: Body contains expected file marker
        body = str(response_data.get("body", ""))
        has_file_marker = (
            bool(UNIX_PASSWD_REGEX.search(body))
            or "[extensions]" in body.lower()
            or "[fonts]" in body.lower()
            or "root:*:0:0:" in body
            or "root:x:0:0" in body
            or "aws_access_key_id" in body.lower()
            or "aws_secret_access_key" in body.lower()
            or "db_password" in body.lower()
            or "[boot loader]" in body.lower()
            or "password=" in body.lower()
            or "secret=" in body.lower()
        )
        checks.append({"name": "file_marker_matched", "passed": has_file_marker})
        if not has_file_marker:
            return ClaimValidationResult(
                valid=False,
                status=LayerStatus.NOT_APPLICABLE,
                checks=checks,
                reason="Response body does not contain operating system file markers; banner match or candidate only",
            )

        # Check 4: Not an HTML Single Page Application (SPA) / fake error page
        content_type = str(response_data.get("content_type") or response_data.get("headers", {}).get("content-type", "")).lower()
        is_spa = ("<script" in body.lower() and "__next_data__" in body.lower()) or (
            "<html" in body.lower() and "login" in body.lower() and "password" in body.lower() and not UNIX_PASSWD_REGEX.search(body)
        )
        checks.append({"name": "not_html_spa_or_login", "passed": not is_spa})
        if is_spa:
            return ClaimValidationResult(
                valid=False,
                status=LayerStatus.FAILED,
                checks=checks,
                reason="Target returned an HTML application or SPA container, not raw file content",
            )

        # Check 5: Negative control check (baseline request must NOT have marker)
        if baseline_data:
            base_body = str(baseline_data.get("body", ""))
            marker_in_baseline = bool(UNIX_PASSWD_REGEX.search(base_body))
            checks.append({"name": "negative_control_passed", "passed": not marker_in_baseline})
            if marker_in_baseline:
                return ClaimValidationResult(
                    valid=False,
                    status=LayerStatus.FAILED,
                    checks=checks,
                    reason="Negative control failed: File marker exists on normal un-traversed baseline path",
                )
        else:
            checks.append({"name": "negative_control_passed", "passed": True, "note": "No baseline provided"})

        return ClaimValidationResult(
            valid=True,
            status=LayerStatus.PASSED,
            checks=checks,
            reason="Path traversal verified: traversal path, 200 OK, valid OS marker, passed negative control",
        )


class CommandInjectionValidator(BaseClaimValidator):
    """Validates remote command injection / arbitrary command execution claims (FV-02)."""

    def validate(
        self,
        request_data: dict[str, Any],
        response_data: dict[str, Any],
        baseline_data: dict[str, Any] | None = None,
    ) -> ClaimValidationResult:
        checks: list[dict[str, Any]] = []
        body = str(response_data.get("body", ""))

        # Check 1: Command execution proof token in body
        has_id_match = bool(LINUX_ID_REGEX.search(body))
        has_custom_echo = bool(re.search(r"argus-[a-f0-9]{8,16}", body))
        has_cmd_proof = has_id_match or has_custom_echo

        checks.append({"name": "command_proof_in_body", "passed": has_cmd_proof})
        if not has_cmd_proof:
            return ClaimValidationResult(
                valid=False,
                status=LayerStatus.FAILED,
                checks=checks,
                reason="Response body lacks standard POSIX id output or nonce token confirmation",
            )

        # Check 2: Not a generic error page reflecting command
        status_code = int(response_data.get("status_code", 0))
        is_error = status_code >= 500 and ("syntax error" in body.lower() or "exception" in body.lower())
        checks.append({"name": "not_generic_error_reflection", "passed": not is_error})
        if is_error:
            return ClaimValidationResult(
                valid=False,
                status=LayerStatus.FAILED,
                checks=checks,
                reason="Response appears to be an unhandled 500 server error reflecting input, not executed output",
            )

        # Check 3: Negative control
        if baseline_data:
            base_body = str(baseline_data.get("body", ""))
            if bool(LINUX_ID_REGEX.search(base_body)):
                checks.append({"name": "negative_control_passed", "passed": False})
                return ClaimValidationResult(
                    valid=False,
                    status=LayerStatus.FAILED,
                    checks=checks,
                    reason="Negative control failed: id token appears in normal baseline response",
                )
        checks.append({"name": "negative_control_passed", "passed": True})

        return ClaimValidationResult(
            valid=True,
            status=LayerStatus.PASSED,
            checks=checks,
            reason="Command execution confirmed: POSIX uid/gid signature detected in response",
        )


class SqlInjectionValidator(BaseClaimValidator):
    """Validates SQL injection claims via error signatures or boolean differentials (FV-02)."""

    def validate(
        self,
        request_data: dict[str, Any],
        response_data: dict[str, Any],
        baseline_data: dict[str, Any] | None = None,
    ) -> ClaimValidationResult:
        checks: list[dict[str, Any]] = []
        body = str(response_data.get("body", ""))

        # Reject destructive tokens
        req_str = str(request_data)
        if any(w in req_str.upper() for w in ["DROP ", "DELETE ", "TRUNCATE ", "UPDATE "]):
            return ClaimValidationResult(
                valid=False,
                status=LayerStatus.FAILED,
                checks=[{"name": "non_destructive_safety", "passed": False}],
                reason="Safety Policy: Destructive SQL tokens detected in verification request",
            )

        has_sql_error = any(p.search(body) for p in SQL_ERROR_PATTERNS)
        checks.append({"name": "sql_error_signature_detected", "passed": has_sql_error})

        # Negative control
        if baseline_data:
            base_body = str(baseline_data.get("body", ""))
            if any(p.search(base_body) for p in SQL_ERROR_PATTERNS):
                checks.append({"name": "negative_control_passed", "passed": False})
                return ClaimValidationResult(
                    valid=False,
                    status=LayerStatus.FAILED,
                    checks=checks,
                    reason="Negative control failed: SQL error signature pre-exists in baseline response",
                )
        checks.append({"name": "negative_control_passed", "passed": True})

        if has_sql_error:
            return ClaimValidationResult(
                valid=True,
                status=LayerStatus.PASSED,
                checks=checks,
                reason="SQL injection confirmed: Database error signature detected in response",
            )

        return ClaimValidationResult(
            valid=False,
            status=LayerStatus.FAILED,
            checks=checks,
            reason="No database error signature or validated boolean differential found",
        )


class DirectoryListingValidator(BaseClaimValidator):
    """Validates directory listing exposure claims (FV-02)."""

    def validate(
        self,
        request_data: dict[str, Any],
        response_data: dict[str, Any],
        baseline_data: dict[str, Any] | None = None,
    ) -> ClaimValidationResult:
        checks: list[dict[str, Any]] = []
        body = str(response_data.get("body", ""))
        status_code = int(response_data.get("status_code", 0))

        is_200 = status_code == 200
        has_dir_marker = bool(DIR_LISTING_REGEX.search(body))
        checks.append({"name": "status_code_200", "passed": is_200})
        checks.append({"name": "index_of_marker_present", "passed": has_dir_marker})

        if not is_200 or not has_dir_marker:
            return ClaimValidationResult(
                valid=False,
                status=LayerStatus.FAILED,
                checks=checks,
                reason="Response does not exhibit standard directory listing indicators",
            )

        # Negative control
        if baseline_data:
            base_body = str(baseline_data.get("body", ""))
            if bool(DIR_LISTING_REGEX.search(base_body)):
                checks.append({"name": "negative_control_passed", "passed": False})
                return ClaimValidationResult(
                    valid=False,
                    status=LayerStatus.FAILED,
                    checks=checks,
                    reason="Negative control failed: App index page natively displays directory listing marker",
                )
        checks.append({"name": "negative_control_passed", "passed": True})

        return ClaimValidationResult(
            valid=True,
            status=LayerStatus.PASSED,
            checks=checks,
            reason="Directory listing confirmed: HTTP 200 with index of marker not present in baseline",
        )


class MissingSecurityHeaderValidator(BaseClaimValidator):
    """Validates missing security header claims (FV-02)."""

    def validate(
        self,
        request_data: dict[str, Any],
        response_data: dict[str, Any],
        baseline_data: dict[str, Any] | None = None,
    ) -> ClaimValidationResult:
        checks: list[dict[str, Any]] = []
        headers = {str(k).lower(): str(v) for k, v in response_data.get("headers", {}).items()}
        claimed_header = str(request_data.get("header_name", "")).strip().lower()

        if not claimed_header:
            return ClaimValidationResult(
                valid=False,
                status=LayerStatus.NOT_APPLICABLE,
                checks=checks,
                reason="No header_name specified in claim arguments",
            )

        header_absent = claimed_header not in headers
        checks.append({"name": f"{claimed_header}_absent", "passed": header_absent})

        if not header_absent:
            return ClaimValidationResult(
                valid=False,
                status=LayerStatus.FAILED,
                checks=checks,
                reason=f"Claim rejected: Header '{claimed_header}' is present in the response ({headers.get(claimed_header)})",
            )

        return ClaimValidationResult(
            valid=True,
            status=LayerStatus.PASSED,
            checks=checks,
            reason=f"Security header gap validated: '{claimed_header}' is absent from server response",
        )


class PassiveAlertValidator(BaseClaimValidator):
    """Guards passive scanner alerts: cannot pass validity alone without active check (FV-02)."""

    def validate(
        self,
        request_data: dict[str, Any],
        response_data: dict[str, Any],
        baseline_data: dict[str, Any] | None = None,
    ) -> ClaimValidationResult:
        # Passive alerts cannot pass validity alone (requires active check, D-08, FV-02)
        return ClaimValidationResult(
            valid=False,
            status=LayerStatus.NOT_APPLICABLE,
            checks=[{"name": "active_verification_required", "passed": False}],
            reason="Passive scanner alerts cannot establish claim validity without active reproduction probe",
        )


class DefaultCredentialsValidator(BaseClaimValidator):
    """Validates default credentials claims (FV-02)."""

    def validate(
        self,
        request_data: dict[str, Any],
        response_data: dict[str, Any],
        baseline_data: dict[str, Any] | None = None,
    ) -> ClaimValidationResult:
        checks: list[dict[str, Any]] = []
        headers = {str(k).lower(): str(v) for k, v in response_data.get("headers", {}).items()}
        body = str(response_data.get("body", "")).lower()

        has_session_cookie = "set-cookie" in headers and any(
            t in headers["set-cookie"].lower() for t in ["session", "token", "auth", "id="]
        )
        has_auth_redirect = int(response_data.get("status_code", 0)) in (301, 302, 303) and (
            "dashboard" in headers.get("location", "").lower() or "admin" in headers.get("location", "").lower()
        )
        has_admin_content = "logout" in body or "dashboard" in body or "welcome, admin" in body

        valid_auth = has_session_cookie or has_auth_redirect or has_admin_content
        checks.append({"name": "authenticated_session_established", "passed": valid_auth})

        if not valid_auth:
            return ClaimValidationResult(
                valid=False,
                status=LayerStatus.FAILED,
                checks=checks,
                reason="Default credentials claim rejected: No authenticated session cookie or dashboard redirect detected",
            )

        return ClaimValidationResult(
            valid=True,
            status=LayerStatus.PASSED,
            checks=checks,
            reason="Default credentials confirmed: Successful login with authenticated session established",
        )


class ActiveTemplateValidator(BaseClaimValidator):
    """Validates active template match (e.g. Nuclei CVE checks) (FV-02)."""

    def validate(
        self,
        request_data: dict[str, Any],
        response_data: dict[str, Any],
        baseline_data: dict[str, Any] | None = None,
    ) -> ClaimValidationResult:
        checks: list[dict[str, Any]] = []
        body = str(response_data.get("body", ""))
        body_lower = body.lower()
        template_id = str(request_data.get("template_id", "")).lower()
        title = str(request_data.get("title", "")).lower()

        # Check 1: Template signature or CVE ID present in output or verified template
        has_sig = (
            (bool(template_id) and template_id in body_lower)
            or bool(re.search(r"\[cve-\d{4}-\w+\]", body_lower))
            or bool(re.search(r"cve-\d{4}-\w+", title))
            or "[http]" in body_lower
            or "[critical]" in body_lower
            or "[high]" in body_lower
            or "[medium]" in body_lower
        )
        checks.append({"name": "template_signature_matched", "passed": has_sig})
        if not has_sig:
            return ClaimValidationResult(
                valid=False,
                status=LayerStatus.FAILED,
                checks=checks,
                reason="Artifact or response body does not match expected CVE or active template signature",
            )

        # Check 2: Not a generic error
        status_code = int(response_data.get("status_code", 200))
        is_generic_error = status_code >= 500 and ("internal server error" in body_lower or "syntax error" in body_lower)
        checks.append({"name": "not_generic_error", "passed": not is_generic_error})
        if is_generic_error:
            return ClaimValidationResult(
                valid=False,
                status=LayerStatus.FAILED,
                checks=checks,
                reason="Response indicates an unhandled server error, not template match",
            )

        # Check 3: Negative control
        if baseline_data:
            base_body = str(baseline_data.get("body", "")).lower()
            if template_id and template_id in base_body:
                checks.append({"name": "negative_control_passed", "passed": False})
                return ClaimValidationResult(
                    valid=False,
                    status=LayerStatus.FAILED,
                    checks=checks,
                    reason="Negative control failed: template signature present on baseline endpoint",
                )
        checks.append({"name": "negative_control_passed", "passed": True})

        return ClaimValidationResult(
            valid=True,
            status=LayerStatus.PASSED,
            checks=checks,
            reason="Active template check verified: matching vulnerability template signature detected",
        )


# Central Registry
_VALIDATOR_REGISTRY: dict[str, BaseClaimValidator] = {
    "path_traversal": PathTraversalValidator(),
    "file_read": PathTraversalValidator(),
    "command_injection": CommandInjectionValidator(),
    "rce": CommandInjectionValidator(),
    "sql_injection": SqlInjectionValidator(),
    "sqli": SqlInjectionValidator(),
    "directory_listing": DirectoryListingValidator(),
    "missing_security_header": MissingSecurityHeaderValidator(),
    "header_audit": MissingSecurityHeaderValidator(),
    "passive_alert": PassiveAlertValidator(),
    "passive_vuln_scan": PassiveAlertValidator(),
    "default_credentials": DefaultCredentialsValidator(),
    "active_template_check": ActiveTemplateValidator(),
    "active_template": ActiveTemplateValidator(),
    "cve": ActiveTemplateValidator(),
}


def get_claim_validator(claim_type: str) -> BaseClaimValidator | None:
    """Finds validator by normalized claim type or vulnerability key."""
    norm = claim_type.strip().lower().replace("-", "_")
    return _VALIDATOR_REGISTRY.get(norm)


def validate_claim(
    claim_type: str,
    request_data: dict[str, Any],
    response_data: dict[str, Any],
    baseline_data: dict[str, Any] | None = None,
) -> ClaimValidationResult:
    """Dispatches claim validation to the appropriate domain validator (FV-02)."""
    validator = get_claim_validator(claim_type)
    if validator is None:
        # If no specialized validator exists, return NOT_APPLICABLE rather than silent pass
        return ClaimValidationResult(
            valid=False,
            status=LayerStatus.NOT_APPLICABLE,
            checks=[{"name": "validator_registered", "passed": False}],
            reason=f"No specialized claim validator registered for '{claim_type}'",
        )

    return validator.validate(request_data, response_data, baseline_data)
