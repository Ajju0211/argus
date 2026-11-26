"""Scope Validator implementation for ARGUS.

Handles safe multi-format parsing, schema conformance checking,
semantic validation, and pre-flight read-back generation (Spec 12).
"""

import hashlib
import ipaddress
import json
import re
import urllib.parse
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, ValidationError

from core.scope.intake import (
    MAX_SCOPE_BYTES,
    ScopeIntake,
    ScopeIntakeError,
    read_scope_intake,
)
from packages.contracts.actions import ExploitChainObjective, MinimumProofType
from packages.contracts.scope import ScopeDocument, compute_scope_hash, normalize_scope

_TRAILING_HOST_PUNCTUATION = ".,;:)]}"
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)
_DEFAULT_SCOPE_PORTS = [80, 443]


class HostTableRow(BaseModel):
    """One row in the What-was-read Host | Ports | Source table."""

    host: str
    ports: list[int] = Field(default_factory=list)
    source: str = "scope document"


class ScopeReadBackBudget(BaseModel):
    max_iterations: int = 8
    max_duration_minutes: int = 30


class ScopeReadBackSummaryData(BaseModel):
    authorized_targets: list[str] = Field(default_factory=list)
    allowed_subnets: list[str] = Field(default_factory=list)
    denied_boundaries: list[str] = Field(default_factory=list)
    permitted_ports: list[int] = Field(default_factory=list)
    permitted_actions: list[str] = Field(default_factory=list)
    multi_host_pivoting: bool = False
    objective: dict[str, Any] = Field(default_factory=dict)
    budget: ScopeReadBackBudget = Field(default_factory=ScopeReadBackBudget)
    sources: dict[str, str] = Field(default_factory=dict)
    builtin_safety_rules: list[dict[str, Any]] = Field(default_factory=list)
    excluded_by_scope: list[str] = Field(default_factory=list)
    policy_engine_verified: bool = False
    objective_stated_in_scope: bool = False
    port_conflict: bool = False
    port_conflict_message: str | None = None
    form_ports: list[int] = Field(default_factory=list)
    host_table: list[dict[str, Any]] = Field(default_factory=list)
    not_treated_as_scope: list[str] = Field(default_factory=list)


class ScopeReadBackSummary(BaseModel):
    assessment_name: str
    scope_hash: str
    parsed_format: str
    parsing_confidence: str  # "DETERMINISTIC" | "HEURISTIC"
    summary: ScopeReadBackSummaryData
    sources: dict[str, str] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)


class ScopeParseResult(BaseModel):
    is_valid: bool
    scope_hash: str | None = None
    format_detected: str = "UNKNOWN"
    parsing_confidence: str = "DETERMINISTIC"
    scope_document: ScopeDocument | None = None
    read_back: ScopeReadBackSummary | None = None
    normalized_yaml: str | None = None
    execution_mode: str = "live"
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    host_ports: dict[str, list[int]] = Field(default_factory=dict)
    not_treated_as_scope: list[str] = Field(default_factory=list)
    file_type: str = "UNKNOWN"
    extracted_text: str | None = None
    ai_assisted: bool = False
    ai_model: str | None = None
    ai_notes: list[str] = Field(default_factory=list)
    intake_filename: str | None = None
    intake_declared_type: str | None = None
    intake_size_bytes: int = 0
    intake_sha256: str | None = None
    intake_metadata: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Strict parser helpers (single path for every source)
# ---------------------------------------------------------------------------


def _port_out_of_range(port: int) -> ValueError:
    return ValueError(f"Port {port} is out of valid range (1-65535)")


def _strict_parse_ports(value: Any) -> list[int]:
    """Parse a port specification without ever guessing or dropping a token."""
    if value is None:
        raise ValueError("Port specification is empty.")
    if isinstance(value, (list, tuple, set)) and not value:
        return []

    items = value if isinstance(value, (list, tuple, set)) else [value]
    ports: set[int] = set()

    for item in items:
        if isinstance(item, bool):
            raise ValueError(f"Unsupported port value {item!r}.")
        if isinstance(item, int):
            if not 1 <= item <= 65535:
                raise _port_out_of_range(item)
            ports.add(item)
            continue
        if not isinstance(item, str):
            raise ValueError(f"Unsupported port value {item!r}.")

        spec = item.strip()
        if not spec:
            raise ValueError("Port specification contains an empty value.")
        if spec.lower() == "all":
            raise ValueError(
                "Port specification 'all' is not allowed; list explicit ports or ranges."
            )

        for raw_token in spec.split(","):
            token = raw_token.strip()
            if not token:
                raise ValueError(
                    f"Invalid port specification '{spec}' (offending token: '<empty>')"
                )
            if token.lower() == "all":
                raise ValueError(
                    "Port specification 'all' is not allowed; list explicit ports or ranges."
                )
            if any(char.isspace() for char in token):
                raise ValueError(f"Invalid port range format '{token}'")
            if "-" in token:
                parts = token.split("-")
                if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
                    raise ValueError(f"Invalid port range format '{token}'")
                start, end = int(parts[0]), int(parts[1])
                if start > end or (end - start) > 1000:
                    raise ValueError(
                        f"Invalid or excessively broad port range '{token}' (max 1000 ports)"
                    )
                if start < 1 or end > 65535:
                    raise ValueError(
                        f"Port range '{token}' is out of valid range (1-65535)"
                    )
                ports.update(range(start, end + 1))
            elif token.isdigit():
                port = int(token)
                if not 1 <= port <= 65535:
                    raise _port_out_of_range(port)
                ports.add(port)
            else:
                raise ValueError(f"Unrecognized port specification '{token}'")

    if not ports:
        raise ValueError("Port specification is empty.")
    return sorted(ports)


def _validate_hostname(host: str, original: str) -> str:
    if not host.isascii():
        raise ValueError(
            f"Invalid host '{original}': hostnames must be ASCII "
            "(Unicode lookalikes are refused)."
        )
    if "*" in host:
        if not host.startswith("*."):
            raise ValueError(
                f"Invalid wildcard host '{original}': wildcards must use the "
                "'*.example.com' form."
            )
        suffix = host[2:]
        if (
            not suffix
            or "*" in suffix
            or suffix.endswith(tuple(_TRAILING_HOST_PUNCTUATION))
            or not _HOSTNAME_RE.fullmatch(suffix)
            or "." not in suffix
        ):
            raise ValueError(
                f"Invalid wildcard host '{original}': wildcards must use the "
                "'*.example.com' form."
            )
        return host.lower()
    if not _HOSTNAME_RE.fullmatch(host):
        raise ValueError(
            f"Invalid host '{original}': not a valid hostname or IP address."
        )
    return host.lower()


def _parse_host_token(value: Any) -> tuple[str, int | None, bool]:
    """Parse one host entry into (host, inline_port, is_subnet).

    Accepted forms: IP, hostname, URL, host:port, IPv6 literal, and CIDR.
    Every malformed form raises instead of being dropped or repaired.
    """
    if not isinstance(value, str):
        raise ValueError(f"Invalid host entry: expected a string, got {type(value).__name__}.")
    original = value
    clean = value.strip()
    if not clean:
        raise ValueError("Invalid host entry: host is empty.")
    if not clean.isascii():
        raise ValueError(
            f"Invalid host '{original}': hostnames must be ASCII "
            "(Unicode lookalikes are refused)."
        )

    if clean.startswith("[") and clean.endswith("]"):
        ipv6_host = clean.strip("[]")
        try:
            parsed_ip = ipaddress.ip_address(ipv6_host)
        except ValueError as exc:
            raise ValueError(f"Invalid host '{original}': not a valid IPv6 literal.") from exc
        if not isinstance(parsed_ip, ipaddress.IPv6Address):
            raise ValueError(f"Invalid host '{original}': not a valid IPv6 literal.")
        return str(parsed_ip), None, False

    if clean.startswith("[") and "]:" in clean:
        host_part, port_part = clean.split("]:", 1)
        ipv6_host = host_part.lstrip("[")
        try:
            parsed_ip = ipaddress.ip_address(ipv6_host)
        except ValueError as exc:
            raise ValueError(f"Invalid host '{original}': not a valid IPv6 literal.") from exc
        if not isinstance(parsed_ip, ipaddress.IPv6Address):
            raise ValueError(f"Invalid host '{original}': not a valid IPv6 literal.")
        port_token = port_part.split("/", 1)[0]
        if not port_token.isdigit():
            raise ValueError(f"Invalid port '{port_token}' in host entry '{original}'.")
        port = int(port_token)
        if not 1 <= port <= 65535:
            raise _port_out_of_range(port)
        return str(parsed_ip), port, False

    if "*" in clean:
        return _validate_hostname(clean, original), None, False

    if clean.endswith(tuple(_TRAILING_HOST_PUNCTUATION)):
        raise ValueError(
            f"Invalid host '{original}': trailing punctuation is not allowed."
        )

    if "://" in clean:
        parsed = urllib.parse.urlsplit(clean)
        if not parsed.hostname:
            raise ValueError(f"Invalid host '{original}': URL has no hostname.")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f"Invalid port in URL '{original}'.") from exc
        host = _validate_hostname(parsed.hostname, original)
        return host, port, False

    if "/" in clean:
        try:
            network = ipaddress.ip_network(clean, strict=False)
        except ValueError as exc:
            raise ValueError(
                f"Invalid CIDR subnet format '{original}': not valid CIDR notation."
            ) from exc
        return str(network), None, True

    try:
        parsed_ip = ipaddress.ip_address(clean)
    except ValueError:
        parsed_ip = None
    if parsed_ip is not None:
        return str(parsed_ip), None, False

    if re.fullmatch(r"[0-9.]+", clean) and clean.count(".") == 3:
        raise ValueError(f"Invalid host '{original}': not a valid IPv4 address.")

    if clean.count(":") == 1:
        host_part, port_part = clean.rsplit(":", 1)
        port_token = port_part.split("/", 1)[0]
        if not port_token.isdigit():
            raise ValueError(f"Invalid port '{port_token}' in host entry '{original}'.")
        port = int(port_token)
        if not 1 <= port <= 65535:
            raise _port_out_of_range(port)
        host = _validate_hostname(host_part, original)
        return host, port, False

    return _validate_hostname(clean, original), None, False


def _parse_host_list(value: Any, *, allow_subnets: bool = True) -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, (list, tuple, set)) else [value]
    hosts: list[str] = []
    for item in items:
        host, _, is_subnet = _parse_host_token(item)
        if is_subnet and not allow_subnets:
            raise ValueError(f"Invalid host '{host}': CIDR notation is not allowed here.")
        hosts.append(host)
    return list(dict.fromkeys(hosts))


def _validate_host_form(host: str) -> None:
    """Validate an already-normalized host string without changing it."""
    if not host.isascii():
        raise ValueError(
            f"Invalid host '{host}': hostnames must be ASCII "
            "(Unicode lookalikes are refused)."
        )
    if host.endswith(tuple(_TRAILING_HOST_PUNCTUATION)):
        raise ValueError(
            f"Invalid host '{host}': trailing punctuation is not allowed."
        )
    if host.startswith("*."):
        suffix = host[2:]
        if (
            not suffix
            or "*" in suffix
            or suffix.endswith(tuple(_TRAILING_HOST_PUNCTUATION))
            or not _HOSTNAME_RE.fullmatch(suffix)
            or "." not in suffix
        ):
            raise ValueError(
                f"Invalid wildcard host '{host}': wildcards must use the "
                "'*.example.com' form."
            )
        return
    if "*" in host:
        raise ValueError(
            f"Invalid wildcard host '{host}': wildcards must use the "
            "'*.example.com' form."
        )
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    if "/" in host:
        try:
            ipaddress.ip_network(host, strict=False)
            return
        except ValueError as exc:
            raise ValueError(f"Invalid subnet '{host}': not valid CIDR notation.") from exc
    if not _HOSTNAME_RE.fullmatch(host):
        raise ValueError(
            f"Invalid host '{host}': not a valid hostname or IP address."
        )


class ScopeValidator:
    """Validates scope documents against contracts, invariants, and pre-flight authorization rules."""

    @classmethod
    def normalize_scope(cls, raw_data: dict[str, Any] | ScopeDocument | str) -> ScopeDocument:
        """Normalizes unstructured or aliased scope specifications into a valid ScopeDocument (L-02)."""
        return normalize_scope(raw_data)

    @classmethod
    def _prepare_strict_scope_data(
        cls, data: dict[str, Any]
    ) -> tuple[dict[str, Any], dict[str, list[int]], list[str]]:
        """Validate and normalize raw scope data before the contract is built.

        This is the single strict parser path for every source. It accepts the legacy
        ``allowed_hosts``/``allowed_ports`` form and the per-host ``targets.hosts:
        [{host, ports}]`` form, normalizes both into one internal structure, and
        refuses every malformed host, malformed port, and conflicting duplicate.
        """
        prepared = dict(data)
        host_ports: dict[str, set[int] | None] = {}
        subnets: list[str] = []
        denied: list[str] = []
        unknown_target_keys: dict[str, Any] = {}

        def add_host(host: str, ports: list[int] | None) -> None:
            if host in host_ports:
                existing = host_ports[host]
                if existing is None and ports is None:
                    return
                if existing is None:
                    host_ports[host] = set(ports or [])
                    return
                if ports is None:
                    return
                if set(ports) != existing:
                    raise ValueError(
                        f"Conflicting ports for host '{host}': "
                        f"{sorted(existing)} vs {sorted(set(ports))}."
                    )
                return
            host_ports[host] = set(ports) if ports is not None else None

        def add_allowed_entry(item: Any, *, per_host: bool) -> None:
            if isinstance(item, dict):
                allowed_keys = {"host", "value", "url", "ports", "port"}
                extra = sorted(set(item) - allowed_keys)
                if extra:
                    raise ValueError(
                        f"Unsupported scope field(s): targets.hosts.{', '.join(extra)}."
                    )
                host_value = item.get("host") or item.get("value") or item.get("url")
                if host_value is None:
                    raise ValueError("targets.hosts entry is missing 'host'.")
                ports_value = item.get("ports", item.get("port"))
                if per_host and ports_value is None:
                    raise ValueError(
                        f"Host '{host_value}' must specify explicit 'ports'; "
                        "ports are never guessed."
                    )
                host, inline_port, is_subnet = _parse_host_token(host_value)
                if is_subnet:
                    raise ValueError(
                        f"Invalid host '{host_value}': CIDR subnets belong in allowed_subnets."
                    )
                parsed_ports = (
                    _strict_parse_ports(ports_value) if ports_value is not None else None
                )
                if (
                    inline_port is not None
                    and parsed_ports is not None
                    and inline_port not in parsed_ports
                ):
                    raise ValueError(
                        f"Conflicting ports for host '{host}': inline port "
                        f"{inline_port} is not in {parsed_ports}."
                    )
                if parsed_ports is None and inline_port is not None:
                    parsed_ports = [inline_port]
                add_host(host, parsed_ports)
                return

            host, inline_port, is_subnet = _parse_host_token(item)
            if is_subnet:
                subnets.append(host)
                return
            add_host(host, [inline_port] if inline_port is not None else None)

        def add_subnet_entry(item: Any) -> None:
            host, _, is_subnet = _parse_host_token(item)
            if not is_subnet:
                raise ValueError(f"Invalid CIDR subnet format '{item}': expected CIDR notation.")
            subnets.append(host)

        def add_denied_entry(item: Any) -> None:
            host, _, _ = _parse_host_token(item)
            denied.append(host)

        raw_targets = prepared.pop("targets", None)
        top_allowed = prepared.pop("allowed_hosts", None)
        top_subnets = prepared.pop("allowed_subnets", None)
        top_denied = prepared.pop("denied_hosts", None)
        top_target = prepared.pop("target", None)
        top_entry_hosts = prepared.pop("entry_hosts", None)

        has_top_target_source = any(
            value is not None
            for value in (top_allowed, top_subnets, top_denied, top_target, top_entry_hosts)
        )
        if raw_targets is not None and has_top_target_source:
            raise ValueError(
                "Specify targets either under 'targets' or as top-level "
                "'target'/'allowed_hosts'/'allowed_subnets'/'denied_hosts', not both."
            )

        has_target_source = raw_targets is not None or has_top_target_source

        if isinstance(raw_targets, dict):
            target_dict = dict(raw_targets)
            hosts_raw = target_dict.pop("hosts", None)
            allowed_raw = target_dict.pop("allowed_hosts", None)
            if allowed_raw is None:
                allowed_raw = target_dict.pop("entry_hosts", None)
            else:
                target_dict.pop("entry_hosts", None)
            subnets_raw = target_dict.pop("subnets", None)
            if subnets_raw is None:
                subnets_raw = target_dict.pop("allowed_subnets", None)
            else:
                target_dict.pop("allowed_subnets", None)
            denied_raw = target_dict.pop("denied", None)
            if denied_raw is None:
                denied_raw = target_dict.pop("denied_hosts", None)
            else:
                target_dict.pop("denied_hosts", None)
            unknown_target_keys = target_dict

            if hosts_raw is not None:
                if not isinstance(hosts_raw, list):
                    raise ValueError(
                        "targets.hosts must be a list of {host, ports} entries."
                    )
                for entry in hosts_raw:
                    add_allowed_entry(entry, per_host=True)

            for item in cls._as_list(allowed_raw):
                add_allowed_entry(item, per_host=False)
            for item in cls._as_list(subnets_raw):
                add_subnet_entry(item)
            for item in cls._as_list(denied_raw):
                add_denied_entry(item)
        elif raw_targets is not None:
            for item in cls._as_list(raw_targets):
                add_allowed_entry(item, per_host=False)

        for item in cls._as_list(top_allowed):
            add_allowed_entry(item, per_host=False)
        for item in cls._as_list(top_entry_hosts):
            add_allowed_entry(item, per_host=False)
        for item in cls._as_list(top_target):
            add_allowed_entry(item, per_host=False)
        for item in cls._as_list(top_subnets):
            add_subnet_entry(item)
        for item in cls._as_list(top_denied):
            add_denied_entry(item)

        raw_ports = prepared.get("ports")
        allowed_alias = prepared.pop("allowed_ports", None)
        target_alias = prepared.pop("target_ports", None)
        alias_ports = allowed_alias if allowed_alias is not None else target_alias
        if raw_ports is not None and alias_ports is not None:
            raise ValueError(
                "Specify ports either under 'ports' or via an alias, not both."
            )

        explicit_global: list[int] | None = None
        denied_ports: list[int] = []
        if raw_ports is not None:
            if isinstance(raw_ports, dict):
                raw_ports_dict = dict(raw_ports)
                allowed_value = raw_ports_dict.pop("allowed", None)
                if "allowed_ports" in raw_ports_dict:
                    allowed_value = raw_ports_dict.pop("allowed_ports")
                denied_value = raw_ports_dict.pop("denied", None)
                if "denied_ports" in raw_ports_dict:
                    denied_value = raw_ports_dict.pop("denied_ports")
                if raw_ports_dict:
                    raise ValueError(
                        "Unsupported scope field(s): ports."
                        + ", ports.".join(sorted(raw_ports_dict))
                        + "."
                    )
                if allowed_value is not None:
                    explicit_global = _strict_parse_ports(allowed_value)
                if denied_value is not None:
                    denied_ports = _strict_parse_ports(denied_value)
            else:
                explicit_global = _strict_parse_ports(raw_ports)
        elif alias_ports is not None:
            explicit_global = _strict_parse_ports(alias_ports)

        specified_host_ports = {
            host: sorted(ports)
            for host, ports in host_ports.items()
            if ports is not None
        }
        unspecified_hosts = [host for host, ports in host_ports.items() if ports is None]

        if explicit_global is not None:
            global_ports = explicit_global
            for host, ports in specified_host_ports.items():
                missing = sorted(set(ports) - set(global_ports))
                if missing:
                    raise ValueError(
                        f"Per-host ports for '{host}' ({ports}) are not included in "
                        f"allowed_ports ({global_ports}); missing {missing}."
                    )
        else:
            union: set[int] = set()
            for ports in specified_host_ports.values():
                union.update(ports)
            global_ports = sorted(union) if union else list(_DEFAULT_SCOPE_PORTS)

        for host in unspecified_hosts:
            specified_host_ports[host] = list(global_ports)
            host_ports[host] = set(global_ports)

        if has_target_source:
            prepared["targets"] = {
                "allowed_hosts": list(dict.fromkeys(specified_host_ports.keys())),
                "allowed_subnets": list(dict.fromkeys(subnets)),
                "denied_hosts": list(dict.fromkeys(denied)),
                **unknown_target_keys,
            }

        if explicit_global is not None or specified_host_ports or denied_ports:
            prepared["ports"] = {
                "allowed_ports": global_ports,
                "denied_ports": denied_ports,
            }

        # Deterministic default validity window. Parse and confirm must compute the
        # same digest for the same source document, so an omitted window is anchored
        # to the current UTC day rather than a per-call timestamp.
        if "created_at" not in prepared and "expires_at" not in prepared:
            start = datetime.now(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
            prepared["created_at"] = start.isoformat()
            prepared["expires_at"] = (start + timedelta(days=1)).isoformat()

        final_host_ports = {
            host: sorted(ports)
            for host, ports in host_ports.items()
            if ports is not None
        }
        return prepared, final_host_ports, []

    @classmethod
    def _as_list(cls, value: Any) -> list[Any]:
        if value is None:
            return []
        if isinstance(value, list):
            return value
        if isinstance(value, (tuple, set)):
            return list(value)
        return [value]

    @classmethod
    def parse_yaml_file(cls, path: Path | str) -> ScopeDocument:
        file_path = Path(path)
        if not file_path.exists():
            raise FileNotFoundError(f"Scope file not found at: {file_path}")

        try:
            content = file_path.read_text(encoding="utf-8")
        except Exception as e:
            raise ValueError(f"Failed to read scope file: {e}") from e

        return cls.parse_yaml_string(content)

    @classmethod
    def parse_yaml_string(cls, yaml_content: str) -> ScopeDocument:
        raw_data: Any = None
        yaml_err: Exception | None = None
        try:
            raw_data = yaml.safe_load(yaml_content)
        except yaml.YAMLError as e:
            yaml_err = e

        if not isinstance(raw_data, dict):
            from core.scope.natural_language import resolve_natural_language
            nl_res = resolve_natural_language(yaml_content)
            if nl_res.scope is not None:
                raw_data = nl_res.scope
            else:
                fallback_dict, _, _ = cls._parse_heuristic_prose(yaml_content)
                if fallback_dict is not None:
                    raw_data = fallback_dict
                elif yaml_err is not None:
                    raise ValueError(f"Malformed YAML format: {yaml_err}") from yaml_err
                else:
                    raise TypeError("Scope YAML root must be a dictionary")

        try:
            prepared, _, _ = cls._prepare_strict_scope_data(raw_data)
            return normalize_scope(prepared)
        except ValidationError as e:
            raise ValueError(f"Scope schema validation failed: {e}") from e


    @classmethod
    def derive_autonomous_scope(
        cls,
        target: str,
        ports: list[int] | str | None = None,
        denied_hosts: list[str] | None = None,
        denied_ports: list[int] | None = None,
    ) -> ScopeDocument:
        """Derives a canonical fail-closed ScopeDocument from minimal target input (Spec 13).

        Enforces SEC-01 fail-closed protections:
        - Default denylists: 169.254.169.254, 127.0.0.1 (unless targeted)
        - Denied ports: 22, 25, 445 (unless explicitly permitted in ports)
        - Permitted actions: network_recon, web_crawl, active_template_check
        - Strict same-host redirect policy
        """
        clean = target.strip()
        parsed_hosts: list[str] = []
        parsed_subnets: list[str] = []
        allowed_ports_set: set[int] = set()

        raw_tokens = [tok.strip() for tok in re.split(r"[,;\s\n]+", clean) if tok.strip()]
        for tok in raw_tokens:
            if "/" in tok:
                try:
                    net_obj = ipaddress.ip_network(tok, strict=False)
                    net_str = str(net_obj)
                    if net_str not in parsed_subnets:
                        parsed_subnets.append(net_str)
                    continue
                except ValueError:
                    pass

            if tok.startswith(("http://", "https://")):
                parsed = urllib.parse.urlsplit(tok)
                h = parsed.hostname or ""
                p = parsed.port or (443 if parsed.scheme == "https" else 80)
                if h and h not in parsed_hosts:
                    parsed_hosts.append(h)
                if p and 1 <= p <= 65535:
                    allowed_ports_set.add(p)
            elif ":" in tok and not tok.startswith("[") and tok.count(":") == 1:
                parts = tok.split(":")
                h = parts[0].strip()
                if h and h not in parsed_hosts:
                    parsed_hosts.append(h)
                if parts[1].strip().isdigit():
                    p = int(parts[1].strip())
                    if 1 <= p <= 65535:
                        allowed_ports_set.add(p)
            else:
                if tok and tok not in parsed_hosts:
                    parsed_hosts.append(tok)

        if not parsed_hosts and not parsed_subnets:
            raise ValueError(f"Unable to extract valid target hosts or subnets from target: '{target}'")

        if ports is not None:
            if isinstance(ports, str):
                if ports.strip().lower() == "all":
                    allowed_ports_set.update(range(1, 65536))
                else:
                    for token in re.split(r"[,;\s]+", ports.strip()):
                        token = token.strip()
                        if not token:
                            continue
                        if "-" in token:
                            parts = token.split("-")
                            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                                s, e = int(parts[0]), int(parts[1])
                                if 1 <= s <= 65535 and 1 <= e <= 65535 and s <= e:
                                    allowed_ports_set.update(range(s, e + 1))
                        elif token.isdigit() and 1 <= int(token) <= 65535:
                            allowed_ports_set.add(int(token))
            elif isinstance(ports, (list, tuple, set)):
                for p in ports:
                    if isinstance(p, int) and 1 <= p <= 65535:
                        allowed_ports_set.add(p)
                    elif isinstance(p, str):
                        p_str = p.strip()
                        if p_str.isdigit() and 1 <= int(p_str) <= 65535:
                            allowed_ports_set.add(int(p_str))
                        elif "-" in p_str:
                            parts = p_str.split("-")
                            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                                s, e = int(parts[0]), int(parts[1])
                                if 1 <= s <= 65535 and 1 <= e <= 65535 and s <= e:
                                    allowed_ports_set.update(range(s, e + 1))

        if not allowed_ports_set:
            allowed_ports_set = {80, 443} if clean.startswith(("http://", "https://")) else {80, 443, 8080}

        # Build SEC-01 fail-closed denylists (cloud metadata default-denied; 127.0.0.1 is authorizable for local apps)
        default_denied_hosts = ["169.254.169.254"]
        if denied_hosts:
            for dh in denied_hosts:
                if dh not in default_denied_hosts:
                    default_denied_hosts.append(dh)

        default_denied_ports = [22, 25, 445]
        effective_denied_ports = [
            dp for dp in (denied_ports or default_denied_ports)
            if dp not in allowed_ports_set
        ]

        first_label = parsed_hosts[0] if parsed_hosts else (parsed_subnets[0] if parsed_subnets else "target")
        doc_dict = {
            "schema_version": "1.0",
            "assessment_id": f"asm-auto-{uuid.uuid4().hex[:8]}",
            "name": f"Assessment-{first_label}",
            "targets": {
                "allowed_hosts": sorted(set(parsed_hosts)),
                "allowed_subnets": sorted(set(parsed_subnets)),
                "denied_hosts": default_denied_hosts,
            },
            "ports": {
                "allowed_ports": sorted(allowed_ports_set),
                "denied_ports": sorted(effective_denied_ports),
            },
            "actions": {
                "allowed_categories": [
                    "network_recon",
                    "web_crawl",
                    "active_template_check",
                ],
                "prohibited_categories": [
                    "denial_of_service",
                    "privilege_escalation",
                    "data_exfiltration",
                ],
            },
            "network_policy": {
                "redirect_policy": "strict_same_host",
                "allow_external_dns": False,
            },
        }
        return normalize_scope(doc_dict)

    @classmethod
    def _extract_bare_url_or_host(
        cls,
        text: str,
        ports: str | list[int] | None = None,
    ) -> dict[str, Any] | None:
        """Derives minimal contract if input is a bare URL or single host/port string."""
        clean = text.strip()
        if "\n" in clean or " " in clean:
            return None

        def _resolve_ports(default_port: int | None = None) -> list[int]:
            if ports:
                if isinstance(ports, (list, tuple, set)):
                    parsed_set: set[int] = set()
                    for p in ports:
                        if isinstance(p, int) and 1 <= p <= 65535:
                            parsed_set.add(p)
                        elif isinstance(p, str):
                            if p.strip().lower() == "all":
                                raise ValueError(
                                    "Port specification 'all' is not allowed; "
                                    "list explicit ports or ranges."
                                )
                            p_str = p.strip()
                            if p_str.isdigit() and 1 <= int(p_str) <= 65535:
                                parsed_set.add(int(p_str))
                            elif "-" in p_str:
                                parts = p_str.split("-")
                                if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                                    s, e = int(parts[0]), int(parts[1])
                                    if 1 <= s <= 65535 and 1 <= e <= 65535 and s <= e:
                                        parsed_set.update(range(s, e + 1))
                    if parsed_set:
                        return sorted(parsed_set)
                elif isinstance(ports, str):
                    if ports.strip().lower() == "all":
                        raise ValueError(
                            "Port specification 'all' is not allowed; "
                            "list explicit ports or ranges."
                        )
                    parsed = []
                    for tok in re.split(r"[,;\s]+", ports.strip()):
                        tok = tok.strip()
                        if not tok:
                            continue
                        if "-" in tok:
                            parts = tok.split("-")
                            if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                                s, e = int(parts[0]), int(parts[1])
                                if 1 <= s <= 65535 and 1 <= e <= 65535 and s <= e:
                                    parsed.extend(range(s, e + 1))
                        elif tok.isdigit() and 1 <= int(tok) <= 65535:
                            parsed.append(int(tok))
                    if parsed:
                        return sorted(set(parsed))
            if default_port:
                return [default_port]
            return [80, 8080]

        # Matches http://... or https://...
        if clean.startswith(("http://", "https://")):
            parsed = urllib.parse.urlsplit(clean)
            if not parsed.hostname:
                return None
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            return {
                "schema_version": "1.0",
                "assessment_id": "asm-scope",
                "name": f"Assessment-{parsed.hostname}",
                "targets": {
                    "allowed_hosts": [parsed.hostname],
                    "allowed_subnets": [],
                    "denied_hosts": [],
                },
                "ports": {
                    "allowed_ports": _resolve_ports(port),
                    "denied_ports": [],
                },
                "actions": {
                    "allowed_categories": [
                        "network_recon",
                        "web_crawl",
                        "active_template_check",
                    ]
                },
                "network_policy": {"redirect_policy": "strict_same_host"},
            }

        # Matches host:port
        if ":" in clean and not clean.startswith("[") and clean.count(":") == 1:
            parts = clean.split(":")
            host, port_str = parts[0].strip(), parts[1].strip()
            if port_str.isdigit() and 1 <= int(port_str) <= 65535:
                return {
                    "schema_version": "1.0",
                    "assessment_id": "asm-scope",
                    "name": f"Assessment-{host}",
                    "targets": {
                        "allowed_hosts": [host],
                        "allowed_subnets": [],
                        "denied_hosts": [],
                    },
                    "ports": {
                        "allowed_ports": _resolve_ports(int(port_str)),
                        "denied_ports": [],
                    },
                    "actions": {
                        "allowed_categories": [
                            "network_recon",
                            "web_crawl",
                            "active_template_check",
                        ]
                    },
                }

        # Matches bare IP or single hostname without port (e.g. 192.168.100.5 or target-host.internal)
        if re.match(r"^(?:(?:\d{1,3}\.){3}\d{1,3}|[a-zA-Z0-9.-]+)$", clean):
            return {
                "schema_version": "1.0",
                "assessment_id": "asm-scope",
                "name": f"Assessment-{clean}",
                "targets": {
                    "allowed_hosts": [clean],
                    "allowed_subnets": [],
                    "denied_hosts": [],
                },
                "ports": {
                    "allowed_ports": _resolve_ports(80),
                    "denied_ports": [],
                },
                "actions": {
                    "allowed_categories": [
                        "network_recon",
                        "web_crawl",
                        "active_template_check",
                    ]
                },
                "network_policy": {"redirect_policy": "strict_same_host"},
            }

        return None

    @classmethod
    def _is_negated_marker(cls, lowered: str, start: int) -> bool:
        """True when an authorization marker is negated ("don't assess ...", "do not touch or scan ...")."""
        prefix = lowered[max(0, start - 35) : start]
        return bool(
            re.search(r"\b(?:do\s+not|don'?t|dont|never|avoid|no|without|not)\b", prefix)
            or re.search(r"(?:\bnot\b|\bnever\b|\bavoid\b|n't)\s*$", prefix)
            or prefix.endswith("no ")
        )

    @classmethod
    def _entity_records(cls, text: str) -> list[dict[str, Any]]:
        """Extract host-like entities with their positions in the text.

        Overlapping matches (a host inside a URL, an IP inside a host:port pair)
        are collapsed so one entity is never counted twice.
        """
        records: list[dict[str, Any]] = []

        for match in re.finditer(r"https?://[^\s<>\"'`;,]+", text):
            raw = match.group(0)
            try:
                parsed = urllib.parse.urlsplit(raw)
            except Exception:
                continue
            host = parsed.hostname
            if not host:
                continue
            try:
                port = parsed.port
            except ValueError:
                port = None
            records.append(
                {
                    "kind": "url",
                    "host": host.rstrip(".,;").lower(),
                    "port": port,
                    "scheme": parsed.scheme,
                    "start": match.start(),
                    "end": match.end(),
                }
            )

        for match in re.finditer(
            r"\b((?:\d{1,3}\.){3}\d{1,3}|[a-zA-Z0-9.-]+):(\d{1,5})\b", text
        ):
            port_text = match.group(2)
            port = int(port_text)
            if not 1 <= port <= 65535:
                continue
            records.append(
                {
                    "kind": "host_port",
                    "host": match.group(1).rstrip(".,;").lower(),
                    "port": port,
                    "start": match.start(),
                    "end": match.end(),
                }
            )

        for match in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b", text):
            records.append(
                {
                    "kind": "subnet",
                    "host": match.group(0).rstrip(".,;"),
                    "port": None,
                    "start": match.start(),
                    "end": match.end(),
                }
            )

        for match in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
            records.append(
                {
                    "kind": "ip",
                    "host": match.group(0).rstrip(".,;"),
                    "port": None,
                    "start": match.start(),
                    "end": match.end(),
                }
            )

        for match in re.finditer(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b", text):
            records.append(
                {
                    "kind": "domain",
                    "host": match.group(0).rstrip(".,;").lower(),
                    "port": None,
                    "start": match.start(),
                    "end": match.end(),
                }
            )

        records.sort(key=lambda item: (item["start"], -(item["end"] - item["start"])))
        deduped: list[dict[str, Any]] = []
        for record in records:
            if any(
                previous["start"] <= record["start"] and record["end"] <= previous["end"]
                for previous in deduped
            ):
                continue
            deduped.append(record)
        return deduped

    @classmethod
    def _parse_heuristic_prose(
        cls, text: str
    ) -> tuple[dict[str, Any] | None, list[str], list[str]]:
        """Extract authorized and denied entities from freeform prose or markdown checklists.

        A sentence authorizes an entity only when it carries an explicit authorization
        marker (for example "assess", "in scope", "authorized", or "target"). Hosts that
        are merely mentioned are returned separately under "Not treated as scope" and
        are never authorized.

        An exclusion ("don't touch", "out of scope", ...) denies only the entities named
        inside the same clause, so a phrase such as "assess 10.0.0.5, don't touch
        anything else" still authorizes 10.0.0.5 while keeping the exclusion generic.
        """
        warnings: list[str] = []
        negative_markers = (
            "do not touch",
            "don't touch",
            "dont touch",
            "do not scan",
            "don't scan",
            "dont scan",
            "do not test",
            "don't test",
            "dont test",
            "do not assess",
            "don't assess",
            "dont assess",
            "do not attack",
            "don't attack",
            "dont attack",
            "do not probe",
            "don't probe",
            "dont probe",
            "no scan",
            "never scan",
            "out of scope",
            "exclude",
            "excluded",
            "denied",
            "forbidden",
            "prohibited",
            "skip",
            "avoid",
            "never",
            "not authorized",
            "no action",
            "not in scope",
        )
        authorization_markers = (
            "assess",
            "assessing",
            "assessment",
            "scan",
            "scanning",
            "test",
            "testing",
            "target",
            "targets",
            "in scope",
            "in-scope",
            "authorized",
            "authorised",
            "allow",
            "allowed",
            "permitted",
            "include",
            "included",
            "engagement",
            "entry host",
            "entry-host",
            "focus",
            "explore",
            "exploring",
            "check",
            "checking",
            "audit",
            "auditing",
            "pentest",
            "pentesting",
            "penetration test",
            "investigate",
            "investigating",
            "probe",
            "probing",
            "examine",
            "examining",
            "verify",
            "verifying",
            "analyze",
            "analyzing",
            "inspect",
            "inspecting",
            "review",
            "reviewing",
            "attack",
            "attacking",
            "exploit",
            "exploiting",
        )
        ignored_host_tokens = {
            "schema_version",
            "yaml",
            "json",
            "md",
            "http",
            "https",
            "com",
            "net",
            "org",
        }

        allowed_hosts: set[str] = set()
        denied_hosts: set[str] = set()
        allowed_subnets: set[str] = set()
        allowed_ports: set[int] = set()
        denied_ports: set[int] = set()
        not_treated_as_scope: set[str] = set()

        # Split into sentences or lines. Do not split inside dotted names.
        segments = re.split(r"[\r\n;]+|\.\s+(?=[A-Z])", text)
        found_any = False

        for segment in segments:
            seg = segment.strip()
            if not seg:
                continue

            lower_seg = seg.lower()

            authorization_positions: list[tuple[int, int]] = []
            for marker in authorization_markers:
                for match in re.finditer(re.escape(marker), lower_seg):
                    if cls._is_negated_marker(lower_seg, match.start()):
                        continue
                    authorization_positions.append((match.start(), match.end()))
            authorization_positions.sort()

            exclusion_positions: list[tuple[int, int]] = []
            for marker in negative_markers:
                for match in re.finditer(re.escape(marker), lower_seg):
                    exclusion_positions.append((match.start(), match.end()))
            exclusion_positions.sort()

            is_authorizing = bool(authorization_positions)

            # Check if this line is purely a bare target spec (e.g. "http://128.0.0.1:8088",
            # "128.0.0.1:8088", "- 10.0.0.5")
            is_bare_target_line = bool(
                re.match(
                    r"^[-*•]?\s*(?:https?://\S+|\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b|[a-zA-Z0-9.-]+:\d{1,5})\s*$",
                    seg,
                )
            )
            if is_bare_target_line and not exclusion_positions:
                is_authorizing = True

            # Clause groups are delimited by authorization markers. An exclusion only
            # denies the entities that sit in the same clause as the exclusion itself.
            def _group_of(position: int) -> int:
                group = 0
                for index, (_start, end) in enumerate(authorization_positions):
                    if position >= end:
                        group = index + 1
                return group

            excluded_groups = {_group_of(start) for start, _end in exclusion_positions}

            for record in cls._entity_records(seg):
                host = record["host"]
                if not host or host in ignored_host_tokens:
                    continue
                group = _group_of(record["start"])
                is_denied = group in excluded_groups

                if record["kind"] == "subnet":
                    if is_denied:
                        denied_hosts.add(host)
                    elif is_authorizing:
                        allowed_subnets.add(host)
                    else:
                        not_treated_as_scope.add(host)
                    found_any = True
                    continue

                if is_denied:
                    denied_hosts.add(host)
                    if record.get("port"):
                        denied_ports.add(int(record["port"]))
                elif is_authorizing:
                    allowed_hosts.add(host)
                    if record.get("port"):
                        allowed_ports.add(int(record["port"]))
                    elif record["kind"] == "url":
                        scheme = record.get("scheme")
                        if scheme == "https" and not allowed_ports:
                            allowed_ports.add(443)
                        elif scheme == "http" and not allowed_ports:
                            allowed_ports.add(80)
                else:
                    not_treated_as_scope.add(host)
                found_any = True

            # Ports stated in words. Strip IP literals first so octets are not mistaken
            # for port numbers.
            seg_no_ips = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b", " ", seg)
            if "port" in seg_no_ips.lower():
                port_matches = re.findall(
                    r"(?:ports?)\s*[:#]?\s*([0-9\s,and\-]+)", seg_no_ips, re.IGNORECASE
                )
                chunks = port_matches if port_matches else [seg_no_ips]
                for chunk in chunks:
                    chunk_start = seg_no_ips.find(chunk)
                    group = _group_of(chunk_start if chunk_start >= 0 else 0)
                    is_denied = group in excluded_groups
                    for num in re.findall(r"\b\d{1,5}\b", chunk):
                        val = int(num)
                        if 1 <= val <= 65535:
                            if is_denied:
                                denied_ports.add(val)
                            elif is_authorizing:
                                allowed_ports.add(val)
                            found_any = True

        if not found_any:
            return None, warnings, []

        # Hard safety floor: extract all deterministic denied ports and hosts from operator text
        from core.scope.natural_language import extract_denied_hosts, extract_denied_ports

        for dp in extract_denied_ports(text):
            denied_ports.add(dp)
        for dh in extract_denied_hosts(text):
            dh_clean = dh.strip().lower()
            if dh_clean:
                denied_hosts.add(dh_clean)

        # Strictly exclude denied ports and hosts from authorized sets
        allowed_ports = {p for p in allowed_ports if p not in denied_ports}
        allowed_hosts = {h for h in allowed_hosts if h.lower() not in {d.lower() for d in denied_hosts}}
        allowed_subnets = {s for s in allowed_subnets if s.lower() not in {d.lower() for d in denied_hosts}}

        # Remove entities from not_treated_as_scope if they were authorized or denied
        not_treated_as_scope = (
            not_treated_as_scope - allowed_hosts - denied_hosts - allowed_subnets
        )

        # Objective detection in prose
        raw_obj: dict[str, Any] | None = None
        lower_full = text.lower()
        if "exploit_chain" in lower_full or "rce" in lower_full or "proof" in lower_full:
            proof = MinimumProofType.DATA_EXPOSURE
            if "code_execution" in lower_full or "rce" in lower_full or "command execution" in lower_full:
                proof = MinimumProofType.CODE_EXECUTION
            elif "auth_bypass" in lower_full or "admin login" in lower_full:
                proof = MinimumProofType.AUTH_BYPASS
            elif "canary" in lower_full:
                proof = MinimumProofType.SIMULATED_CANARY
            raw_obj = {
                "type": "exploit_chain",
                "minimum_proof": proof.value,
                "target_asset": sorted(allowed_hosts)[0] if allowed_hosts else None,
            }

        scope_dict: dict[str, Any] = {
            "schema_version": "1.0",
            "assessment_id": "asm-scope",
            "name": "Judge Scope Intake",
            "targets": {
                "allowed_hosts": sorted(allowed_hosts),
                "allowed_subnets": sorted(allowed_subnets),
                "denied_hosts": sorted(denied_hosts),
            },
            "ports": {
                "allowed_ports": sorted(allowed_ports) or list(_DEFAULT_SCOPE_PORTS),
                "denied_ports": sorted(denied_ports),
            },
            "actions": {
                "allowed_categories": [
                    "network_recon",
                    "web_crawl",
                    "passive_vuln_scan",
                    "active_template_check",
                ]
            },
        }
        if raw_obj:
            scope_dict["objective"] = raw_obj

        return scope_dict, warnings, sorted(not_treated_as_scope)

    @classmethod
    def _parse_markdown(
        cls, text: str
    ) -> tuple[dict[str, Any] | None, str, list[str], list[str]]:
        """Parses markdown files, preferring embedded yaml/json code blocks, falling back to heuristics."""
        warnings: list[str] = []

        # Check for fenced code blocks (```yaml ... ``` or ```json ... ```)
        yaml_blocks = re.findall(r"```(?:yaml|yml)\s*\n(.*?)\n```", text, re.DOTALL | re.IGNORECASE)
        for block in yaml_blocks:
            try:
                parsed = yaml.safe_load(block)
                if isinstance(parsed, dict) and any(
                    k in parsed for k in ("targets", "allowed_hosts", "target", "ports")
                ):
                    return parsed, "DETERMINISTIC", warnings, []
            except Exception:
                pass

        json_blocks = re.findall(r"```json\s*\n(.*?)\n```", text, re.DOTALL | re.IGNORECASE)
        for block in json_blocks:
            try:
                parsed = json.loads(block)
                if isinstance(parsed, dict) and any(
                    k in parsed for k in ("targets", "allowed_hosts", "target", "ports")
                ):
                    return parsed, "DETERMINISTIC", warnings, []
            except Exception:
                pass

        # Fallback to heuristic prose / checklist extraction
        extracted, heuristic_warnings, not_treated = cls._parse_heuristic_prose(text)
        warnings.extend(heuristic_warnings)
        return extracted, "HEURISTIC", warnings, not_treated

    @classmethod
    def _resolve_natural_language(
        cls,
        text: str,
        *,
        target: str | None = None,
        ports: str | list[int] | None = None,
    ) -> Any | None:
        from core.scope.natural_language import resolve_natural_language
        return resolve_natural_language(text, target=target, ports=ports)

    @classmethod
    def _dispatch_scope_text(
        cls,
        text: str,
        hint: str,
        *,
        filename: str | None,
        ports: str | list[int] | None,
        target: str | None = None,
    ) -> tuple[
        dict[str, Any] | None,
        str,
        str,
        list[str],
        list[str],
    ]:
        """Route deterministic extracted text through the single strict parser path."""
        warnings: list[str] = []
        not_treated: list[str] = []
        stripped = text.strip()

        def _json_dict(value: str) -> dict[str, Any] | None:
            try:
                parsed = json.loads(value)
            except Exception:
                return None
            if isinstance(parsed, dict):
                return parsed
            if isinstance(parsed, list):
                return {"targets": {"allowed_hosts": parsed}}
            return None

        def _yaml_dict(value: str) -> dict[str, Any] | None:
            try:
                parsed = yaml.safe_load(value)
            except Exception:
                return None
            return parsed if isinstance(parsed, dict) else None

        def _looks_structured(value: str) -> bool:
            parsed = _yaml_dict(value)
            if parsed is None:
                return False
            return bool(
                set(parsed).intersection(
                    {
                        "targets",
                        "allowed_hosts",
                        "allowed_subnets",
                        "denied_hosts",
                        "target",
                        "ports",
                        "allowed_ports",
                        "actions",
                        "schema_version",
                        "assessment_id",
                    }
                )
            )

        # 1. Bare URL / host intake is only valid for unpredictable free text.
        if hint in ("PLAINTEXT", "PDF") and stripped and "\n" not in stripped and " " not in stripped:
            try:
                bare = cls._extract_bare_url_or_host(stripped, ports=ports)
            except ValueError as exc:
                warnings.append(str(exc))
                return None, "UNKNOWN", "DETERMINISTIC", warnings, not_treated
            if bare is not None:
                return bare, "BARE_URL", "DETERMINISTIC", warnings, not_treated

        # 2. JSON by content or declared format.
        if hint == "JSON" or stripped.startswith(("{", "[")):
            parsed = _json_dict(stripped)
            if parsed is not None:
                return parsed, "JSON", "DETERMINISTIC", warnings, not_treated

        # 3. YAML scope document. A decisive YAML hint wins over Markdown-looking
        # comments, because `#` is both a YAML comment and a Markdown heading.
        if hint == "YAML" or _looks_structured(stripped):
            parsed = _yaml_dict(stripped)
            if parsed is not None and _looks_structured(stripped):
                return parsed, "YAML", "DETERMINISTIC", warnings, not_treated

        # 4. Markdown, including fenced YAML/JSON blocks.
        if hint == "MARKDOWN" or re.search(r"^#{1,6}\s+", stripped, re.MULTILINE) or "```" in stripped:
            md_dict, md_conf, md_warn, md_not = cls._parse_markdown(text)
            warnings.extend(md_warn)
            if md_dict is not None:
                return md_dict, "MARKDOWN", md_conf, warnings, md_not
            not_treated.extend(md_not)

        # 5. YAML-looking text that only becomes valid after YAML parsing.
        if ":" in stripped:
            parsed = _yaml_dict(stripped)
            if parsed is not None and _looks_structured(stripped):
                return parsed, "YAML", "DETERMINISTIC", warnings, not_treated

        # 5. Natural-language instruction check (prioritized when text is an operator instruction / prompt)
        from core.scope.natural_language import find_referent, looks_like_natural_language

        if looks_like_natural_language(text) or (find_referent(text) is not None):
            natural = cls._resolve_natural_language(text, target=target, ports=ports)
            if natural is not None and natural.scope is not None and (
                natural.scope.get("targets", {}).get("allowed_hosts")
                or natural.scope.get("targets", {}).get("allowed_subnets")
            ):
                warnings.extend(natural.notes)
                not_treated.extend(natural.not_treated_as_scope)
                return natural.scope, "NATURAL_LANGUAGE", "HEURISTIC", warnings, not_treated

        # 6. Plain prose. Mentions are surfaced, never authorized.
        heuristic_dict, heuristic_warn, heuristic_not = cls._parse_heuristic_prose(text)
        warnings.extend(heuristic_warn)
        not_treated.extend(heuristic_not)

        # 7. Natural-language instruction bound to the operator's own target. This
        #    applies when the prose parser did not already authorize a host.
        heuristic_targets = (heuristic_dict or {}).get("targets") or {}
        heuristic_authorized = bool(heuristic_targets.get("allowed_hosts") or heuristic_targets.get("allowed_subnets"))
        if not heuristic_authorized:
            natural = cls._resolve_natural_language(text, target=target, ports=ports)
            if natural is not None and natural.scope is not None:
                warnings.extend(natural.notes)
                not_treated.extend(natural.not_treated_as_scope)
                return natural.scope, "NATURAL_LANGUAGE", "HEURISTIC", warnings, not_treated

        if heuristic_dict is not None:
            return heuristic_dict, "PLAINTEXT", "HEURISTIC", warnings, not_treated

        return None, "UNKNOWN", "DETERMINISTIC", warnings, not_treated

    @classmethod
    def parse_input(
        cls,
        raw_content: str | bytes,
        filename: str | None = None,
        default_objective: str | dict[str, Any] | None = None,
        ports: str | list[int] | None = None,
        target: str | None = None,
        content_type: str | None = None,
    ) -> ScopeParseResult:
        """Parse any accepted source through one strict, deterministic scope path.

        Intake first records bytes, filename, declared type, size, and SHA-256, then
        only deterministic text formats are read. Unsupported or unsafe input is
        refused with a named reason and never partially parsed.
        """
        content_bytes = (
            raw_content.encode("utf-8") if isinstance(raw_content, str) else bytes(raw_content)
        )
        if not content_bytes.strip() and target:
            content_bytes = target.strip().encode("utf-8")

        intake_sha = hashlib.sha256(content_bytes).hexdigest()
        intake_meta: dict[str, Any] = {
            "sha256": intake_sha,
            "size_bytes": len(content_bytes),
            "filename": filename,
        }

        try:
            intake = read_scope_intake(
                content_bytes,
                filename=filename,
                declared_type=content_type,
            )
        except ScopeIntakeError as exc:
            return ScopeParseResult(
                is_valid=False,
                format_detected="UNKNOWN",
                parsing_confidence="DETERMINISTIC",
                errors=[str(exc)],
                intake_filename=filename,
                intake_size_bytes=len(content_bytes),
                intake_sha256=intake_sha,
                intake_metadata=intake_meta,
            )

        intake_meta.update(
            {
                "sha256": intake.sha256,
                "size_bytes": intake.size_bytes,
                "filename": intake.filename,
                "declared_type": intake.declared_type,
                "file_type": intake.file_type,
            }
        )

        content_str = intake.text
        if not content_str.strip():
            return ScopeParseResult(
                is_valid=False,
                format_detected="EMPTY",
                errors=["Scope content is empty."],
                intake_filename=intake.filename,
                intake_size_bytes=intake.size_bytes,
                intake_sha256=intake.sha256,
                intake_metadata=intake_meta,
            )

        outer_format = intake.file_type
        inner_hint = "PLAINTEXT" if outer_format == "PDF" else outer_format
        parsed_dict, detected, confidence, warnings, not_treated = cls._dispatch_scope_text(
            content_str,
            inner_hint,
            filename=filename,
            ports=ports,
        )

        format_detected = outer_format if outer_format == "PDF" and parsed_dict is not None else detected
        if parsed_dict is not None and outer_format == "PDF":
            format_detected = "PDF"
            confidence = detected == "YAML" and "DETERMINISTIC" or confidence
        errors: list[str] = []

        if parsed_dict is None:
            return ScopeParseResult(
                is_valid=False,
                format_detected="UNKNOWN",
                parsing_confidence=confidence,
                errors=[
                    "Unable to parse scope input into a recognizable targets format."
                ],
                warnings=warnings,
                file_type=outer_format,
                extracted_text=intake.text,
                intake_filename=intake.filename,
                intake_declared_type=intake.declared_type,
                intake_size_bytes=intake.size_bytes,
                intake_sha256=intake.sha256,
                intake_metadata=intake_meta,
            )

        extracted_obj = parsed_dict.get("objective")
        scope_doc: ScopeDocument | None = None
        host_ports: dict[str, list[int]] = {}
        try:
            prepared, host_ports, _ = cls._prepare_strict_scope_data(parsed_dict)
            scope_doc = normalize_scope(prepared)
        except Exception as exc:
            return ScopeParseResult(
                is_valid=False,
                format_detected=format_detected,
                parsing_confidence=confidence,
                errors=[f"Scope schema validation failed: {exc}"],
                warnings=warnings,
                file_type=outer_format,
                extracted_text=intake.text,
                not_treated_as_scope=not_treated,
                intake_filename=intake.filename,
                intake_declared_type=intake.declared_type,
                intake_size_bytes=intake.size_bytes,
                intake_sha256=intake.sha256,
                intake_metadata=intake_meta,
            )

        valid, failure_reason = cls.validate_scope_document(scope_doc, enforce_duration_limit=True)
        if not valid:
            errors.append(failure_reason)

        scope_hash = compute_scope_hash(scope_doc)
        normalized_yaml = yaml.dump(scope_doc.model_dump(mode="json"), sort_keys=False)

        active_objective: dict[str, Any]
        objective_stated = False
        if extracted_obj and isinstance(extracted_obj, dict):
            active_objective = extracted_obj
            objective_stated = True
        elif default_objective and isinstance(default_objective, dict):
            active_objective = default_objective
        elif default_objective and isinstance(default_objective, str):
            active_objective = {"type": default_objective}
        else:
            active_objective = {
                "type": "find_cve",
                "minimum_proof": None,
                "description": "Vulnerability Identification Only (Passive Recon + Active Templates)",
                "requires_operator_upgrade": True,
            }
            warnings.append(
                "No explicit objective found in scope file. Defaulting to vulnerability identification only (find_cve). Operator confirmation required to upgrade to active exploitation."
            )

        ext = Path(filename).suffix.lower() if filename else ""
        is_form_source = (
            format_detected in ("BARE_URL", "PLAINTEXT")
            and not ext.endswith((".yaml", ".yml", ".json"))
        )
        target_source = "form" if is_form_source else "scope_file"
        ports_source = "form" if is_form_source else "scope_file"
        subnets_source = "derived" if is_form_source else "scope_file"
        objective_source = "scope_file" if objective_stated else "derived"

        field_sources = {
            "authorized_targets": target_source,
            "allowed_subnets": subnets_source,
            "permitted_ports": ports_source,
            "objective": objective_source,
        }

        port_conflict = False
        port_conflict_message: str | None = None
        form_ports_list: list[int] = []
        if ports:
            if isinstance(ports, (list, tuple, set)):
                form_ports_list = sorted(
                    set(int(p) for p in ports if str(p).isdigit() and 1 <= int(p) <= 65535)
                )
            elif isinstance(ports, str):
                parsed_p = []
                for tok in re.split(r"[,;\s]+", ports.strip()):
                    if tok.isdigit() and 1 <= int(tok) <= 65535:
                        parsed_p.append(int(tok))
                form_ports_list = sorted(set(parsed_p))

        if ports_source == "scope_file" and form_ports_list:
            scope_ports_list = sorted(set(scope_doc.ports.allowed_ports))
            if form_ports_list != scope_ports_list:
                port_conflict = True
                port_conflict_message = (
                    f"Port conflict: form specifies {form_ports_list} but scope file specifies {scope_ports_list}."
                )

        from core.policy.policy_engine import SEC01_BUILTIN_RULES, verify_policy_engine_suite

        scope_exclusions: list[str] = []
        if scope_doc.targets.denied_hosts:
            scope_exclusions.extend(scope_doc.targets.denied_hosts)
        if scope_doc.ports.denied_ports:
            scope_exclusions.extend([f"Port {p}" for p in scope_doc.ports.denied_ports])

        builtin_rules = list(SEC01_BUILTIN_RULES)
        policy_engine_verified = verify_policy_engine_suite()

        host_table: list[dict[str, Any]] = []
        for host in scope_doc.targets.allowed_hosts:
            ports_for_host = host_ports.get(host, scope_doc.ports.allowed_ports)
            host_table.append(
                {
                    "host": host,
                    "ports": sorted(set(ports_for_host)),
                    "source": "scope document",
                }
            )
        for subnet in scope_doc.targets.allowed_subnets:
            ports_for_subnet = host_ports.get(subnet, scope_doc.ports.allowed_ports)
            host_table.append(
                {
                    "host": subnet,
                    "ports": sorted(set(ports_for_subnet)),
                    "source": "authorized subnet",
                }
            )

        summary_data = ScopeReadBackSummaryData(
            authorized_targets=scope_doc.targets.allowed_hosts,
            allowed_subnets=scope_doc.targets.allowed_subnets,
            denied_boundaries=list(
                dict.fromkeys(
                    scope_doc.targets.denied_hosts
                    + [str(p) for p in scope_doc.ports.denied_ports]
                    + ["169.254.169.254"]
                )
            ),
            permitted_ports=scope_doc.ports.allowed_ports,
            permitted_actions=scope_doc.actions.allowed_categories,
            multi_host_pivoting=scope_doc.authorized_chain.enabled,
            objective=active_objective,
            budget=ScopeReadBackBudget(
                max_iterations=8,
                max_duration_minutes=(
                    scope_doc.max_duration_seconds // 60
                    if scope_doc.max_duration_seconds
                    else 30
                ),
            ),
            sources=field_sources,
            builtin_safety_rules=builtin_rules,
            excluded_by_scope=scope_exclusions,
            policy_engine_verified=policy_engine_verified,
            objective_stated_in_scope=objective_stated,
            port_conflict=port_conflict,
            port_conflict_message=port_conflict_message,
            form_ports=form_ports_list,
            host_table=host_table,
            not_treated_as_scope=list(dict.fromkeys(not_treated)),
        )

        read_back_summary = ScopeReadBackSummary(
            assessment_name=scope_doc.name,
            scope_hash=scope_hash,
            parsed_format=format_detected,
            parsing_confidence=confidence,
            summary=summary_data,
            sources=field_sources,
            warnings=warnings,
        )

        return ScopeParseResult(
            is_valid=valid,
            scope_hash=scope_hash,
            format_detected=format_detected,
            parsing_confidence=confidence,
            scope_document=scope_doc if valid else None,
            read_back=read_back_summary,
            normalized_yaml=normalized_yaml,
            errors=errors,
            warnings=warnings,
            host_ports=host_ports,
            not_treated_as_scope=list(dict.fromkeys(not_treated)),
            file_type=outer_format,
            extracted_text=intake.text,
            intake_filename=intake.filename,
            intake_declared_type=intake.declared_type,
            intake_size_bytes=intake.size_bytes,
            intake_sha256=intake.sha256,
            intake_metadata=intake_meta,
        )

    @classmethod
    def validate_scope_document(
        cls, scope: ScopeDocument, enforce_duration_limit: bool = False
    ) -> tuple[bool, str]:
        """Check semantic validity, such as authorization expiry, conflicts, and default-denied infrastructure."""
        now = datetime.now(UTC)
        expires_at = scope.expires_at

        # Ensure timezone comparison is safe
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)

        created_at = scope.created_at
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=UTC)

        if created_at > now + timedelta(seconds=60):
            return (
                False,
                f"Scope authorization window starts in the future ({created_at.isoformat()}); "
                f"future-dated windows are refused (current UTC: {now.isoformat()})",
            )

        if now > expires_at:
            return (
                False,
                f"Scope authorization expired at {expires_at.isoformat()} (current UTC: {now.isoformat()})",
            )

        if not scope.targets.allowed_hosts and not scope.targets.allowed_subnets:
            return False, "Scope document contains no authorized hosts or subnets"

        if not scope.ports.allowed_ports:
            return False, "Scope document specifies no allowed ports"

        if not scope.actions.allowed_categories:
            return False, "Scope document defines no allowed action categories"

        # SEC-01 Collision Invariants: allowed vs denied overlap = Ambiguity REJECT
        conflicting_hosts = set(scope.targets.allowed_hosts).intersection(
            set(scope.targets.denied_hosts)
        )
        if conflicting_hosts:
            conflict = sorted(conflicting_hosts)[0]
            return (
                False,
                f"Ambiguity detected: Host '{conflict}' appears in both allowed_hosts and denied_hosts.",
            )

        conflicting_ports = set(scope.ports.allowed_ports).intersection(
            set(scope.ports.denied_ports)
        )
        if conflicting_ports:
            conflict_port = sorted(conflicting_ports)[0]
            return (
                False,
                f"Ambiguity detected: Port {conflict_port} appears in both allowed_ports and denied_ports.",
            )

        # Check allowed_hosts for prohibited infrastructure (SEC-01) and self-attack (SELF-01)
        for host in scope.targets.allowed_hosts:
            lowered = host.lower()
            try:
                parsed_ip = ipaddress.ip_address(lowered)
            except ValueError:
                parsed_ip = None

            is_loopback = (
                lowered in ("localhost", "localhost.localdomain", "::1")
                or (parsed_ip is not None and parsed_ip.is_loopback)
            )
            if is_loopback:
                # Protect Argus internal ports from self-attack
                for p in scope.ports.allowed_ports:
                    if p in (3000, 8000, 8080):
                        return (
                            False,
                            f"SELF-01 self-attack prevention: targeting Argus's own system service on port {p} (API/Dashboard/Bifrost) is prohibited.",
                        )
                # Loopback host itself is permitted for pentesting local applications!
                continue

            if parsed_ip is not None:
                if parsed_ip.is_link_local:
                    if str(parsed_ip) == "169.254.169.254":
                        return (
                            False,
                            "Scope attempts to authorize default-denied host '169.254.169.254': cloud metadata is prohibited.",
                        )
                    return (
                        False,
                        f"Scope attempts to authorize default-denied link-local host '{host}': "
                        "link-local and metadata addresses are prohibited.",
                    )
                if parsed_ip.is_multicast:
                    return (
                        False,
                        f"Scope attempts to authorize default-denied multicast host '{host}': "
                        "multicast addresses are prohibited.",
                    )
                if parsed_ip.is_unspecified:
                    return (
                        False,
                        f"Scope attempts to authorize default-denied unspecified host '{host}': "
                        "unspecified addresses are prohibited.",
                    )

        # Prohibit default-denied infrastructure from allowed_subnets (cloud metadata and multicast)
        default_denied_v4: list[ipaddress.IPv4Network] = [
            ipaddress.IPv4Network("169.254.0.0/16"),
            ipaddress.IPv4Network("224.0.0.0/4"),
        ]
        default_denied_v6: list[ipaddress.IPv6Network] = [
            ipaddress.IPv6Network("fe80::/10"),
        ]
        loopback_v4 = ipaddress.IPv4Network("127.0.0.0/8")
        loopback_v6 = ipaddress.IPv6Network("::1/128")
        for s in scope.targets.allowed_subnets:
            try:
                net = ipaddress.ip_network(s, strict=False)
                if isinstance(net, ipaddress.IPv4Network):
                    if net.subnet_of(loopback_v4) or loopback_v4.subnet_of(net):
                        if net.prefixlen < 32:
                            return (
                                False,
                                f"Scope attempts to authorize default-denied infrastructure '{s}': "
                                "broad loopback subnet ranges are prohibited; specify discrete host target 127.0.0.1.",
                            )
                        for p in scope.ports.allowed_ports:
                            if p in (3000, 8000, 8080):
                                return (
                                    False,
                                    f"SELF-01 self-attack prevention: targeting Argus's own system service on port {p} (API/Dashboard/Bifrost) is prohibited.",
                                )
                        continue
                    for denied_net in default_denied_v4:
                        if net.subnet_of(denied_net) or denied_net.subnet_of(net):
                            return (
                                False,
                                f"Scope attempts to authorize default-denied infrastructure '{s}': "
                                "cloud metadata and multicast are prohibited.",
                            )
                elif isinstance(net, ipaddress.IPv6Network):
                    if net.subnet_of(loopback_v6) or loopback_v6.subnet_of(net):
                        if net.prefixlen < 128:
                            return (
                                False,
                                f"Scope attempts to authorize default-denied infrastructure '{s}': "
                                "broad loopback subnet ranges are prohibited.",
                            )
                        for p in scope.ports.allowed_ports:
                            if p in (3000, 8000, 8080):
                                return (
                                    False,
                                    f"SELF-01 self-attack prevention: targeting Argus's own system service on port {p} (API/Dashboard/Bifrost) is prohibited.",
                                )
                        continue
                    for denied_net_v6 in default_denied_v6:
                        if net.subnet_of(denied_net_v6) or denied_net_v6.subnet_of(net):
                            return (
                                False,
                                f"Scope attempts to authorize default-denied infrastructure '{s}': "
                                "link-local and multicast are prohibited.",
                            )
            except ValueError:
                return False, f"Invalid subnet format in scope: '{s}'"

        # Pivot Edge Referential Integrity
        if scope.authorized_chain and scope.authorized_chain.pivots:
            allowed_entry = set(scope.targets.allowed_hosts)
            known_pivot_destinations = {p.to_host for p in scope.authorized_chain.pivots}
            for p in scope.authorized_chain.pivots:
                if (
                    p.from_host not in allowed_entry
                    and p.from_host not in known_pivot_destinations
                ):
                    return (
                        False,
                        f"Pivot rule from_host '{p.from_host}' has no authorized entry point or foothold origin in scope.",
                    )

        # Temporal limit: max 7 days duration (Spec 12)
        if enforce_duration_limit and (expires_at - created_at) > timedelta(days=7, hours=1):
            return False, "Scope authorization duration cannot exceed 7 days"

        return True, "Scope document is valid and active"
