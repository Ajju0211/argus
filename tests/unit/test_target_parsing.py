"""Tests for target specification parsing and lab-agnostic host aliasing (D-14, LE-07).

Validates:
- No hardcoded 'mock-target-lab' rewrite without configuration.
- Host aliases are applied only when configured.
- IPv6, URLs, bare IPs, and host:port parsing remain accurate and robust.
"""

from engine.targets import parse_target_spec, apply_host_aliases, resolve_target_spec


def test_no_lab_rewrite_without_config() -> None:
    """LE-07: Localhost targets are not rewritten to mock-target-lab without config."""
    # When aliases is empty, localhost:8888 remains localhost:8888
    spec, aliased = resolve_target_spec("http://localhost:8888/test", aliases={})
    assert spec["host"] == "localhost"
    assert spec["port"] == 8888
    assert spec["scheme"] == "http"
    assert spec["path"] == "/test"
    assert not aliased

    spec2, aliased2 = resolve_target_spec("127.0.0.1:8080", aliases={})
    assert spec2["host"] == "127.0.0.1"
    assert spec2["port"] == 8080
    assert not aliased2


def test_alias_applied_once_and_traced() -> None:
    """LE-07: Configured aliases are applied deterministically and flagged as aliased."""
    aliases = {
        "localhost:8888": "mock-target-lab:8080",
        "internal.corp": "10.0.0.5:8443",
    }

    # 1. Exact match with port
    host, port, aliased = apply_host_aliases("localhost", 8888, aliases=aliases)
    assert host == "mock-target-lab"
    assert port == 8080
    assert aliased is True

    # 2. Hostname only match
    host2, port2, aliased2 = apply_host_aliases("internal.corp", None, aliases=aliases)
    assert host2 == "10.0.0.5"
    assert port2 == 8443
    assert aliased2 is True

    # 3. Unconfigured host remains untouched
    host3, port3, aliased3 = apply_host_aliases("example.com", 443, aliases=aliases)
    assert host3 == "example.com"
    assert port3 == 443
    assert aliased3 is False


def test_ipv6_and_url_parsing_unchanged() -> None:
    """LE-07: IPv6, URLs, bare IPs, and dict targets parse without regressions."""
    # 1. Standard URL
    s1 = parse_target_spec("https://api.example.com:8443/v1/health")
    assert s1["scheme"] == "https"
    assert s1["host"] == "api.example.com"
    assert s1["port"] == 8443
    assert s1["path"] == "/v1/health"

    # 2. Bracketed IPv6 URL with port
    s2 = parse_target_spec("http://[2001:db8::1]:9000/status")
    assert s2["scheme"] == "http"
    assert s2["host"] == "2001:db8::1"
    assert s2["port"] == 9000
    assert s2["path"] == "/status"

    # 3. Bare IPv6 address
    s3 = parse_target_spec("2001:db8::1")
    assert s3["host"] == "2001:db8::1"
    assert s3["port"] is None
    assert s3["scheme"] == "tcp"

    # 4. Target dict
    s4 = parse_target_spec({"type": "web", "value": "http://10.10.10.10:8000"})
    assert s4["host"] == "10.10.10.10"
    assert s4["port"] == 8000
    assert s4["scheme"] == "http"

