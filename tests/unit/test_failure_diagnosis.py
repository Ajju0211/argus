import pytest

from engine.nodes.diagnose_failure import (
    DIAGNOSIS_AUTH_REQUIRED,
    DIAGNOSIS_INVALID_ARGUMENTS,
    DIAGNOSIS_NO_FINDING,
    DIAGNOSIS_OUTPUT_UNPARSEABLE,
    DIAGNOSIS_RATE_LIMITED,
    DIAGNOSIS_SCOPE_BLOCKED,
    DIAGNOSIS_SERVICE_UNAVAILABLE,
    DIAGNOSIS_TIMEOUT,
    DIAGNOSIS_TOOL_MISSING,
    classify_action_failure,
    diagnose_failure_node,
)
from engine.recovery import FailureType, classify_error, failure_type_for_diagnosis

FIXTURES = [
    # (signal, exit_code, stdout, stderr, tool_name, expected_class, expected_retryable)
    ("bash: nuclei: command not found", 127, "", "nuclei: not found", "nuclei", DIAGNOSIS_TOOL_MISSING, False),
    ("Connection refused", None, "", "connect: connection refused", "nmap", DIAGNOSIS_SERVICE_UNAVAILABLE, True),
    ("HTTP 401 Unauthorized", None, "credentials required to access resource", "", "http_probe", DIAGNOSIS_AUTH_REQUIRED, False),
    ("HTTP 403 Forbidden", None, "Access denied. Auth required.", "", "zap", DIAGNOSIS_AUTH_REQUIRED, False),
    ("HTTP 429 Too Many Requests", None, "rate limit exceeded", "", "bifrost", DIAGNOSIS_RATE_LIMITED, True),
    ("Tool subprocess timed out after 30s", 124, "", "signal: deadline exceeded", "nuclei", DIAGNOSIS_TIMEOUT, True),
    ("json.decoder.JSONDecodeError", 0, "", "parse error", "ffuf", DIAGNOSIS_OUTPUT_UNPARSEABLE, True),
    (
        "Invalid arguments for 'nuclei': Template 'cves/2021/CVE-2021-41773.yaml' is not in pinned registry",
        None,
        "",
        "Invalid or dangerous arguments for 'nuclei'",
        "nuclei",
        DIAGNOSIS_INVALID_ARGUMENTS,
        True,
    ),
    ("Policy gate rejected target 10.0.0.1 (out of scope)", None, "", "denied", "nmap", DIAGNOSIS_SCOPE_BLOCKED, False),
    ("zero results found", 0, "0 vulnerabilities found", "", "nuclei", DIAGNOSIS_NO_FINDING, False),
]


@pytest.mark.parametrize(
    "signal, exit_code, stdout, stderr, tool_name, expected_class, expected_retryable",
    FIXTURES,
)
def test_failure_classification_table(
    signal, exit_code, stdout, stderr, tool_name, expected_class, expected_retryable
):
    result = classify_action_failure(
        signal=signal,
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        tool_name=tool_name,
    )
    assert result["classification"] == expected_class
    assert result["retryable"] == expected_retryable
    assert len(result["explanation"]) > 0
    assert "evidence" in result


def test_invalid_arguments_are_not_terminal():
    failure_type = classify_error(1, "Invalid or dangerous arguments for Nuclei: bad template")
    assert failure_type == FailureType.RECOVERABLE_INVALID_ARGS
    assert failure_type_for_diagnosis(DIAGNOSIS_INVALID_ARGUMENTS) == (
        FailureType.RECOVERABLE_INVALID_ARGS
    )


def test_unknown_error_is_bounded_but_recoverable():
    assert classify_error(1, "some unexpected adapter failure") == (
        FailureType.RECOVERABLE_DEPENDENCY
    )


def test_diagnose_failure_node_state_update():
    state = {
        "current_action": {"tool_name": "nuclei"},
        "executed_actions": [
            {
                "tool_name": "nuclei",
                "error": "timed out after 60s",
                "exit_code": 124,
            }
        ],
        "replan_count": 1,
    }
    update = diagnose_failure_node(state)
    assert "failure_diagnosis" in update
    assert update["failure_diagnosis"]["classification"] == DIAGNOSIS_TIMEOUT
    assert update["replan_count"] == 2

