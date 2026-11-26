"""Target specification parsing and configuration-based host aliasing (D-14, LE-07).

Provides clean, lab-agnostic extraction of target hosts, ports, schemes, and paths,
supporting IPv4, IPv6, URLs, and optional external host alias mapping.
"""

from __future__ import annotations

import ipaddress
from typing import Any
import urllib.parse

from core.config import get_settings


def parse_target_spec(target: Any) -> dict[str, Any]:
    """Extracts host, port, scheme, and path from a target specification without hardcoded rewrites.

    Args:
        target: Target URL, hostname, IP, or dict {'type': ..., 'value': ...}.

    Returns:
        Dict with keys 'host', 'port', 'scheme', 'path'.
    """
    if isinstance(target, dict):
        val = str(
            target.get("value", "") or target.get("host", "") or target.get("url", "")
        ).strip()
        explicit_port = target.get("port")
    else:
        val = str(target).strip()
        explicit_port = None

    if isinstance(explicit_port, str) and explicit_port.isdigit():
        explicit_port = int(explicit_port)
    elif not isinstance(explicit_port, int):
        explicit_port = None

    if not val:
        return {"host": "", "port": explicit_port, "scheme": "tcp", "path": ""}

    if "://" in val:
        parsed = urllib.parse.urlsplit(val)
        scheme = parsed.scheme.lower()
        host = parsed.hostname or ""
        port = parsed.port
        path = parsed.path
    elif val.startswith("[") and "]" in val:
        # IPv6 format [2001:db8::1]:8080/path or [2001:db8::1]
        try:
            parsed = urllib.parse.urlsplit(f"//{val}")
            host = parsed.hostname or ""
            port = parsed.port
            path = parsed.path
        except ValueError:
            host = val.strip("[]").split("/", 1)[0]
            port = None
            path = ""
        scheme = "tcp"
    else:
        # Check if bare IPv4/IPv6 address or CIDR network
        try:
            ip_obj = ipaddress.ip_address(val)
            host = str(ip_obj)
            port = None
            scheme = "tcp"
            path = ""
        except ValueError:
            try:
                net_obj = ipaddress.ip_network(val, strict=False)
                host = str(net_obj)
                port = None
                scheme = "tcp"
                path = ""
            except ValueError:
                # Handle host:port[/path] and scheme-less host/path safely
                try:
                    parsed = urllib.parse.urlsplit(f"//{val}")
                    host = parsed.hostname or val
                    port = parsed.port
                    path = parsed.path
                except ValueError:
                    host = val.split("/", 1)[0]
                    port = None
                    path = ""
                scheme = "tcp"

    if explicit_port is not None:
        port = explicit_port
    elif port is None:
        if scheme == "http":
            port = 80
        elif scheme == "https":
            port = 443

    return {"host": host, "port": port, "scheme": scheme, "path": path}


def apply_host_aliases(
    host: str,
    port: int | None = None,
    aliases: dict[str, str] | None = None,
) -> tuple[str, int | None, bool]:
    """Applies configured host aliases before policy evaluation (D-14, LE-07).

    Args:
        host: Original parsed host.
        port: Original parsed port.
        aliases: Optional alias mapping. If omitted, uses settings.HOST_ALIASES.

    Returns:
        tuple of (resolved_host, resolved_port, was_aliased)
    """
    if aliases is None:
        aliases = get_settings().HOST_ALIASES

    if not aliases or not host:
        return host, port, False

    # 1. Check exact "host:port" match
    if port is not None:
        key_with_port = f"{host}:{port}"
        if key_with_port in aliases:
            target_alias = aliases[key_with_port]
            alias_spec = parse_target_spec(target_alias)
            return alias_spec["host"], alias_spec["port"] or port, True

    # 2. Check "host" match
    if host in aliases:
        target_alias = aliases[host]
        alias_spec = parse_target_spec(target_alias)
        return alias_spec["host"], alias_spec["port"] or port, True

    return host, port, False


def resolve_target_spec(
    target: Any,
    aliases: dict[str, str] | None = None,
) -> tuple[dict[str, Any], bool]:
    """Parses target spec and applies aliases in a single step (LE-07).

    Returns:
        tuple of (spec_dict, was_aliased)
    """
    spec = parse_target_spec(target)
    resolved_host, resolved_port, aliased = apply_host_aliases(
        spec["host"], spec["port"], aliases=aliases
    )
    spec["host"] = resolved_host
    spec["port"] = resolved_port
    return spec, aliased

