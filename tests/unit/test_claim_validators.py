"""Tests for Claim Validators and Negative Controls (FV-02)."""

import pytest

from core.findings.claim_validators import validate_claim
from packages.contracts.findings import LayerStatus


def test_path_traversal_validator_positive() -> None:
    """FV-02: Valid path traversal with /etc/passwd contents passes validation."""
    req = {"url": "http://192.168.100.5:8080/icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd"}
    resp = {
        "status_code": 200,
        "body": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
        "headers": {"content-type": "text/plain"},
    }
    baseline = {
        "status_code": 200,
        "body": "<html><body>Welcome to Apache</body></html>",
    }

    res = validate_claim("path_traversal", req, resp, baseline)
    assert res.valid is True
    assert res.status == LayerStatus.PASSED


def test_path_traversal_negative_control_catchall_200_fails() -> None:
    """FV-02: If baseline also contains the file marker (catchall / SPA), validation fails."""
    req = {"url": "http://192.168.100.5:8080/icons/../../etc/passwd"}
    resp = {
        "status_code": 200,
        "body": "root:x:0:0:root:/root:/bin/bash\n",
    }
    # Baseline negative control also has root:x:0:0 (e.g. static string in mock app)
    baseline = {
        "status_code": 200,
        "body": "root:x:0:0:root:/root:/bin/bash\n",
    }

    res = validate_claim("path_traversal", req, resp, baseline)
    assert res.valid is False
    assert res.status == LayerStatus.FAILED
    assert "Negative control failed" in res.reason


def test_path_traversal_spa_html_container_fails() -> None:
    """FV-02: An HTML SPA returning 200 with script tags is rejected."""
    req = {"url": "http://192.168.100.5:8080/../../etc/passwd"}
    resp = {
        "status_code": 200,
        "body": "<html><head><script id=\"__NEXT_DATA__\">root:x:0:0:root:/root:/bin/bash</script></head><body>Login</body></html>",
        "headers": {"content-type": "text/html"},
    }

    res = validate_claim("path_traversal", req, resp)
    assert res.valid is False
    assert "SPA container" in res.reason


def test_command_injection_positive() -> None:
    """FV-02: POSIX id command execution confirmed."""
    req = {"cmd": "id"}
    resp = {
        "status_code": 200,
        "body": "uid=33(www-data) gid=33(www-data) groups=33(www-data)",
    }
    baseline = {"body": "normal output"}

    res = validate_claim("command_injection", req, resp, baseline)
    assert res.valid is True
    assert res.status == LayerStatus.PASSED


def test_command_injection_generic_500_error_rejected() -> None:
    """FV-02: 500 error reflecting input is rejected."""
    req = {"cmd": "id"}
    resp = {
        "status_code": 500,
        "body": "Syntax error: id command failed with exception",
    }

    res = validate_claim("command_injection", req, resp)
    assert res.valid is False
    assert res.status == LayerStatus.FAILED


def test_sql_injection_positive() -> None:
    """FV-02: SQL injection error signature confirmed."""
    req = {"param": "'"}
    resp = {
        "status_code": 200,
        "body": "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version",
    }

    res = validate_claim("sql_injection", req, resp)
    assert res.valid is True
    assert res.status == LayerStatus.PASSED


def test_sql_injection_rejects_destructive_query() -> None:
    """FV-02: Destructive queries are rejected by policy gate."""
    req = {"param": "'; DROP TABLE users;--"}
    resp = {"status_code": 200, "body": "OK"}

    res = validate_claim("sql_injection", req, resp)
    assert res.valid is False
    assert "Destructive SQL tokens" in res.reason


def test_directory_listing_positive_and_negative_control() -> None:
    """FV-02: Directory listing confirmed on 200 with index of marker."""
    req = {"path": "/images/"}
    resp = {
        "status_code": 200,
        "body": "<title>Index of /images</title><h1>Index of /images</h1>",
    }
    baseline = {"body": "<html><body>Home</body></html>"}

    res = validate_claim("directory_listing", req, resp, baseline)
    assert res.valid is True

    # If baseline is also Index of /, fails negative control
    bad_base = {"body": "<title>Index of /</title>"}
    res_bad = validate_claim("directory_listing", req, resp, bad_base)
    assert res_bad.valid is False


def test_missing_security_header_positive_and_present() -> None:
    """FV-02: Missing header confirmed when absent; rejected when present."""
    req = {"header_name": "content-security-policy"}
    resp_missing = {"headers": {"server": "nginx"}}
    resp_present = {"headers": {"server": "nginx", "content-security-policy": "default-src 'self'"}}

    res_missing = validate_claim("missing_security_header", req, resp_missing)
    assert res_missing.valid is True

    res_present = validate_claim("missing_security_header", req, resp_present)
    assert res_present.valid is False
    assert "is present" in res_present.reason


def test_passive_scanner_alert_cannot_pass_validity_alone() -> None:
    """FV-02: Passive scanner alerts return NOT_APPLICABLE without active reproduction."""
    req = {"url": "http://target/app"}
    resp = {"body": "cookie without httponly"}

    res = validate_claim("passive_alert", req, resp)
    assert res.valid is False
    assert res.status == LayerStatus.NOT_APPLICABLE
    assert "active reproduction probe" in res.reason
