"""Scope Contract Definitions for ARGUS.

Defines the immutable Pydantic schema for authorized assessment scopes.
Enforces strict typing, input validation at boundaries, and extra field rejection.
"""

import hashlib
import ipaddress
import json
import urllib.parse
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class TargetConfig(BaseModel):
    """Host and IP range permissions."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed_hosts: list[str] = Field(
        ..., description="Explicit hostnames or IP addresses authorized for assessment"
    )
    allowed_subnets: list[str] = Field(
        default_factory=list,
        description="CIDR notation subnets authorized for assessment (e.g. 192.168.100.0/28)",
    )
    denied_hosts: list[str] = Field(
        default_factory=list,
        description="Explicit hostnames or IPs prohibited from any interaction",
    )

    @field_validator("allowed_subnets")
    @classmethod
    def validate_subnets(cls, subnets: list[str]) -> list[str]:
        for subnet in subnets:
            try:
                ipaddress.ip_network(subnet, strict=False)
            except ValueError as e:
                raise ValueError(f"Invalid CIDR subnet format '{subnet}': {e}") from e
        return subnets


class PortConfig(BaseModel):
    """Port access permissions."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed_ports: list[int] = Field(..., description="List of authorized TCP/UDP ports")
    denied_ports: list[int] = Field(default_factory=list, description="Explicitly prohibited ports")

    @field_validator("allowed_ports", "denied_ports", mode="before")
    @classmethod
    def parse_and_expand_ports(cls, v: Any) -> list[int]:
        """Expands port ranges ('8000-8100') and comma-separated port strings into integer lists."""
        if v is None:
            return []
        items = v if isinstance(v, list) else [v]
        expanded: set[int] = set()
        for item in items:
            if isinstance(item, int):
                expanded.add(item)
            elif isinstance(item, str):
                item_str = item.strip()
                if "-" in item_str:
                    parts = item_str.split("-")
                    if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                        start, end = int(parts[0]), int(parts[1])
                        if start > end or (end - start) > 1000:
                            raise ValueError(
                                f"Invalid or excessively broad port range '{item_str}' (max 1000 ports)"
                            )
                        expanded.update(range(start, end + 1))
                    else:
                        raise ValueError(f"Invalid port range format '{item_str}'")
                elif "," in item_str:
                    for sub in item_str.split(","):
                        sub = sub.strip()
                        if not sub.isdigit():
                            raise ValueError(
                                f"Invalid port specification '{item_str}' "
                                f"(offending token: '{sub or '<empty>'}')"
                            )
                        expanded.add(int(sub))
                elif item_str.isdigit():
                    expanded.add(int(item_str))
                else:
                    raise ValueError(f"Unrecognized port specification '{item}'")
            else:
                raise TypeError(f"Unsupported port type: {type(item)}")
        return sorted(expanded)

    @field_validator("allowed_ports", "denied_ports")
    @classmethod
    def validate_ports(cls, ports: list[int]) -> list[int]:
        for p in ports:
            if not (1 <= p <= 65535):
                raise ValueError(f"Port {p} is out of valid range (1-65535)")
        return ports


class ProtocolConfig(BaseModel):
    """Permitted network transport protocols."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed: list[str] = Field(default=["http", "https", "tcp"])
    denied: list[str] = Field(default=["udp", "icmp", "dns-zone-transfer"])


CANONICAL_ACTION_CATEGORIES: frozenset[str] = frozenset({
    "network_recon",
    "web_crawl",
    "service_fingerprint",
    "active_template_check",
    "content_discovery",
    "passive_vuln_scan",
    "verification_replay",
})

CATEGORY_ALIASES: dict[str, str] = {
    "recon": "network_recon",
    "port_scan": "network_recon",
    "crawler": "web_crawl",
    "crawl": "web_crawl",
    "fingerprint": "service_fingerprint",
    "active_scan": "active_template_check",
    "nuclei": "active_template_check",
    "fuzz": "content_discovery",
    "fuzzing": "content_discovery",
    "dirbust": "content_discovery",
    "dir_bust": "content_discovery",
    "passive_scan": "passive_vuln_scan",
    "passive": "passive_vuln_scan",
    "verify": "verification_replay",
    "replay": "verification_replay",
}


class ActionConfig(BaseModel):
    """Categorized tool and action permissions."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed_categories: list[str] = Field(
        ...,
        description="Action categories permitted by scope, e.g. network_recon, web_crawl, active_template_check",
    )
    prohibited_categories: list[str] = Field(
        default=[
            "denial_of_service",
            "brute_force_credentials",
            "arbitrary_command_injection",
            "lateral_movement",
            "privilege_escalation",
        ],
        description="Action categories strictly prohibited from execution",
    )

    @field_validator("allowed_categories", "prohibited_categories", mode="before")
    @classmethod
    def normalize_categories(cls, v: Any) -> list[str]:
        """Normalizes action category aliases to canonical category names (TR-05)."""
        if not v:
            return []
        items = v if isinstance(v, list) else [v]
        normalized: list[str] = []
        for item in items:
            item_str = str(item).strip().lower()
            canon = CATEGORY_ALIASES.get(item_str, item_str)
            normalized.append(canon)
        return normalized


class RateLimitsConfig(BaseModel):
    """Operational throttles and timeouts."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_requests_per_second: int = Field(default=20, ge=1, le=100)
    max_concurrency: int = Field(default=2, ge=1, le=10)
    tool_timeout_seconds: int = Field(default=180, ge=10, le=600)


class NetworkPolicyConfig(BaseModel):
    """Network-level routing constraints."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    redirect_policy: str = Field(
        default="strict_same_host",
        description="Policy for following HTTP redirects: strict_same_host, in_scope_only, block_all",
    )
    allow_external_dns: bool = Field(
        default=False, description="Whether to permit DNS resolution against non-local servers"
    )


class ChainStepConfig(BaseModel):
    """One explicitly authorized step in a bounded multi-step chain (L-04)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    action_category: str = Field(..., description="Action category permitted for this step")
    allowed_hosts: list[str] = Field(
        default_factory=list,
        description="Hosts this step may target; empty means any globally in-scope host",
    )
    allowed_ports: list[int] = Field(
        default_factory=list,
        description="Ports this step may use; empty means any globally allowed port",
    )


class PivotRule(BaseModel):
    """Explicit directed edge representing an authorized lateral movement pivot."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    from_host: str = Field(..., description="Source host where a verified foothold must exist")
    to_host: str = Field(..., description="Destination target host authorized by this pivot")
    allowed_ports: list[int] = Field(
        default_factory=list,
        description="Authorized destination ports (empty means all scope-allowed ports)",
    )
    allowed_categories: list[str] = Field(
        default_factory=lambda: ["network_recon", "active_template_check"],
        description="Action categories permitted through this pivot",
    )
    requires_verified_foothold: bool = Field(
        default=True,
        description="Whether active foothold evidence on from_host is required",
    )
    min_severity: str = Field(
        default="HIGH",
        description="Minimum finding severity on from_host",
    )

    @property
    def requires_foothold(self) -> bool:
        """Deprecated backward-compatible alias for requires_verified_foothold."""
        return self.requires_verified_foothold

    @model_validator(mode="before")
    @classmethod
    def _map_legacy_requires_foothold(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "requires_foothold" in data and "requires_verified_foothold" not in data:
                data = dict(data)
                data["requires_verified_foothold"] = data.pop("requires_foothold")
        return data


class ChainConfig(BaseModel):
    """Unified chain and pivot configuration for multi-host assessment movement."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enabled: bool = Field(
        default=False,
        description="Whether the scope explicitly authorizes multi-step chain/pivot actions",
    )
    entry_hosts: list[str] = Field(
        default_factory=list,
        description="Authorized initial entry hosts from which chains and pivots originate",
    )
    pivots: list[PivotRule] = Field(
        default_factory=list,
        description="Explicit directed pivot edges for authorized multi-host movement",
    )
    max_steps: int = Field(default=3, ge=1, le=10)
    allowed_steps: list[ChainStepConfig] = Field(
        default_factory=list,
        description="[DEPRECATED] Legacy step config, maintained for backward compatibility",
    )


class ScopeDocument(BaseModel):
    """Complete, immutable scope document for an assessment."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = Field(default="1.0")
    assessment_id: str
    name: str = Field(default="Authorized Security Assessment")
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime = Field(default_factory=lambda: datetime.now(UTC) + timedelta(days=1))
    targets: TargetConfig
    ports: PortConfig
    protocols: ProtocolConfig = Field(default_factory=ProtocolConfig)
    actions: ActionConfig
    chain: ChainConfig = Field(
        default_factory=ChainConfig,
        description="Unified chain and pivot configuration (Step 1 Track A Challenge 03)",
    )
    authorized_chain: ChainConfig = Field(
        default_factory=ChainConfig,
        description="[DEPRECATED] Alias for chain, maintained for backward compatibility",
    )
    rate_limits: RateLimitsConfig = Field(default_factory=RateLimitsConfig)
    network_policy: NetworkPolicyConfig = Field(default_factory=NetworkPolicyConfig)
    notes: str | None = None
    credentials_ref: str | None = Field(
        default=None, description="Reference to authorized credentials vault or secret key"
    )
    max_duration_seconds: int | None = Field(
        default=None, description="Scope-specified execution time limit in seconds"
    )
    tool_timeouts: dict[str, int] = Field(
        default_factory=dict, description="Per-tool execution timeout overrides"
    )

    @model_validator(mode="after")
    def _validate_entry_hosts_and_sync_chain(self) -> "ScopeDocument":
        """Enforces Option (b): ChainConfig.entry_hosts MUST be a validated subset of targets."""
        # 1. Synchronize chain and authorized_chain
        active_chain = self.chain
        if not active_chain.pivots and not active_chain.entry_hosts and (self.authorized_chain.pivots or self.authorized_chain.entry_hosts):
            active_chain = self.authorized_chain
            object.__setattr__(self, "chain", active_chain)
        else:
            object.__setattr__(self, "authorized_chain", active_chain)

        # 2. Default entry_hosts to targets.allowed_hosts if omitted/empty
        resolved_entry_hosts = list(active_chain.entry_hosts)
        if not resolved_entry_hosts and self.targets.allowed_hosts:
            resolved_entry_hosts = list(self.targets.allowed_hosts)

        chain_enabled = active_chain.enabled

        if resolved_entry_hosts != active_chain.entry_hosts:
            updated_chain = active_chain.model_copy(
                update={"entry_hosts": resolved_entry_hosts, "enabled": chain_enabled}
            )
            object.__setattr__(self, "chain", updated_chain)
            object.__setattr__(self, "authorized_chain", updated_chain)
            active_chain = updated_chain

        # 3. Validate every entry_host against targets.allowed_hosts and targets.allowed_subnets
        allowed_hosts_set = set(self.targets.allowed_hosts)
        subnets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for s in self.targets.allowed_subnets:
            try:
                subnets.append(ipaddress.ip_network(s, strict=False))
            except ValueError:
                pass

        for entry_host in active_chain.entry_hosts:
            clean_entry = entry_host.strip()
            # Direct match
            if clean_entry in allowed_hosts_set:
                continue
            # Wildcard domain match
            if any(
                allowed.startswith("*.") and clean_entry.endswith(allowed[1:])
                for allowed in allowed_hosts_set
            ):
                continue
            # IP within subnet or allowed_hosts
            try:
                ip_val = ipaddress.ip_address(clean_entry)
                in_sub = any(ip_val in net for net in subnets)
                in_hosts = str(ip_val) in allowed_hosts_set
                if in_sub or in_hosts:
                    continue
            except ValueError:
                pass

            raise ValueError(
                f"Scope validation error: entry_host '{clean_entry}' is not authorized in targets "
                f"(not found in allowed_hosts {sorted(allowed_hosts_set)} or allowed_subnets {self.targets.allowed_subnets}). "
                "All entry_hosts must be an independently authorized subset of targets."
            )

        return self


_HARMLESS_SCOPE_EXTRAS = frozenset(
    {
        "annotations",
        "comments",
        "description",
        "environment",
        "harness",
        "judge",
        "lab",
        "metadata",
        "objective",
        "organization",
        "owner",
        "scope_name",
        "tags",
        "version",
    }
)
_SCOPE_FIELDS = frozenset(ScopeDocument.model_fields)


def _as_list(value: Any) -> list[Any]:
    """Wraps scalar aliases into a list without treating strings as iterables."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, (tuple, set)):
        return list(value)
    return [value]


def _extract_targets(items: list[Any]) -> tuple[list[str], list[str], list[int]]:
    """Extracts hosts, CIDRs, and referenced ports from flexible target entries."""
    allowed_hosts: list[str] = []
    allowed_subnets: list[str] = []
    extracted_ports: list[int] = []

    for item in items:
        explicit_port: Any = None
        if isinstance(item, dict):
            s_val = str(item.get("value") or item.get("host") or item.get("url") or "").strip()
            explicit_port = item.get("port")
        else:
            s_val = str(item).strip()

        if explicit_port is not None:
            try:
                extracted_ports.append(int(explicit_port))
            except (TypeError, ValueError):
                pass

        if not s_val:
            continue

        # CIDR notation is only a subnet when it actually parses as a network.
        if "/" in s_val and not s_val.startswith(("http://", "https://")):
            try:
                ipaddress.ip_network(s_val, strict=False)
                allowed_subnets.append(s_val)
                continue
            except ValueError:
                pass

        if "://" in s_val:
            parsed = urllib.parse.urlsplit(s_val)
            if parsed.hostname:
                allowed_hosts.append(parsed.hostname)
            if parsed.port:
                extracted_ports.append(parsed.port)
            elif parsed.scheme.lower() == "http":
                extracted_ports.append(80)
            elif parsed.scheme.lower() == "https":
                extracted_ports.append(443)
        elif s_val.startswith("["):
            # IPv6 literal with optional port and path: [2001:db8::1]:8080/path
            if "]:" in s_val:
                host_part, port_part = s_val.split("]:", 1)
                allowed_hosts.append(host_part.lstrip("["))
                port_token = port_part.split("/", 1)[0]
                if port_token.isdigit():
                    extracted_ports.append(int(port_token))
            else:
                allowed_hosts.append(s_val.strip("[]").split("/", 1)[0])
        elif ":" in s_val:
            # Bare IPv6 address, or host:port[/path].
            try:
                ip_obj = ipaddress.ip_address(s_val)
                allowed_hosts.append(str(ip_obj))
            except ValueError:
                host_part, port_part = s_val.rsplit(":", 1)
                allowed_hosts.append(host_part)
                port_token = port_part.split("/", 1)[0]
                if port_token.isdigit():
                    extracted_ports.append(int(port_token))
        else:
            # Scheme-less hostname with optional path.
            allowed_hosts.append(s_val.split("/", 1)[0])

    return (
        list(dict.fromkeys(allowed_hosts)),
        list(dict.fromkeys(allowed_subnets)),
        extracted_ports,
    )


def _normalize_nested_aliases(
    data: dict[str, Any], aliases: dict[str, str], list_fields: tuple[str, ...]
) -> dict[str, Any]:
    """Renames nested aliases and ensures list-typed fields are lists."""
    normalized = dict(data)
    for old, new in aliases.items():
        if old in normalized and new not in normalized:
            normalized[new] = normalized.pop(old)
    for field in list_fields:
        if field in normalized:
            normalized[field] = _as_list(normalized[field])
    return normalized


def normalize_scope(raw_scope_data: dict[str, Any] | ScopeDocument | str) -> ScopeDocument:
    """Normalizes raw judge-supplied or unstructured scope specifications into ScopeDocument (L-02).

    Supports:
    - scalar, list, or dict `targets` (URLs, host:port, CIDRs, IPv6 literals)
    - top-level `target` / `allowed_hosts` / `allowed_subnets` aliases
    - `allowed_actions` / `permitted_actions` / `action_categories` aliases
    - `allowed_ports` / `target_ports` aliases and port ranges
    - harmless metadata fields that are not part of the security contract
    """
    import yaml

    if isinstance(raw_scope_data, ScopeDocument):
        return raw_scope_data

    if isinstance(raw_scope_data, str):
        parsed = yaml.safe_load(raw_scope_data)
        if not isinstance(parsed, dict):
            raise TypeError("Parsed scope YAML must produce a dictionary")
        data = dict(parsed)
    elif isinstance(raw_scope_data, dict):
        data = dict(raw_scope_data)
    else:
        raise TypeError(f"Unsupported scope input format: {type(raw_scope_data)}")

    # Normalize common camelCase aliases
    camel_map = {
        "assessmentId": "assessment_id",
        "schemaVersion": "schema_version",
        "allowedHosts": "allowed_hosts",
        "allowedSubnets": "allowed_subnets",
        "deniedHosts": "denied_hosts",
        "allowedPorts": "allowed_ports",
        "deniedPorts": "denied_ports",
        "allowedActions": "allowed_actions",
        "permittedActions": "permitted_actions",
        "actionCategories": "action_categories",
    }
    for camel, snake in camel_map.items():
        if camel in data and snake not in data:
            data[snake] = data.pop(camel)

    # 0. Drop harmless metadata before strict scope-field validation.
    for key in list(data):
        if key not in _SCOPE_FIELDS and key in _HARMLESS_SCOPE_EXTRAS:
            data.pop(key)

    # 1. Normalize top-level target aliases.
    top_hosts = data.pop("allowed_hosts", None) or data.pop("entry_hosts", None)
    top_subnets = data.pop("allowed_subnets", None)
    top_denied = data.pop("denied_hosts", None)
    top_target = data.pop("target", None)
    has_top_targets = any(
        value is not None for value in (top_hosts, top_subnets, top_denied, top_target)
    )
    if "targets" in data and has_top_targets:
        raise ValueError(
            "Specify targets either under 'targets' or as top-level "
            "'target'/'allowed_hosts'/'allowed_subnets'/'denied_hosts', not both."
        )
    if "targets" not in data:
        if top_target is not None:
            data["targets"] = top_target
        elif has_top_targets:
            data["targets"] = {
                "allowed_hosts": _as_list(top_hosts),
                "allowed_subnets": _as_list(top_subnets),
                "denied_hosts": _as_list(top_denied),
            }

    extracted_ports: list[int] = []

    # 2. Normalize targets (dict, scalar, or list).
    raw_targets = data.get("targets")
    if isinstance(raw_targets, dict):
        data["targets"] = _normalize_nested_aliases(
            raw_targets,
            {
                "hosts": "allowed_hosts",
                "subnets": "allowed_subnets",
                "denied": "denied_hosts",
                "entry_hosts": "allowed_hosts",
            },
            ("allowed_hosts", "allowed_subnets", "denied_hosts"),
        )
        nested = data["targets"]
        nested.setdefault("allowed_hosts", [])
        nested.setdefault("allowed_subnets", [])
        nested.setdefault("denied_hosts", [])
    elif raw_targets is not None:
        hosts, subnets, extracted_ports = _extract_targets(_as_list(raw_targets))
        data["targets"] = {
            "allowed_hosts": hosts,
            "allowed_subnets": subnets,
            "denied_hosts": [],
        }

    # 3. Normalize action aliases.
    action_aliases = [
        data.pop(name, None)
        for name in ("allowed_actions", "permitted_actions", "action_categories")
    ]
    alias_actions = next((value for value in action_aliases if value is not None), None)
    raw_actions = data.get("actions")
    if raw_actions is not None and alias_actions is not None:
        raise ValueError("Specify actions either under 'actions' or via an alias, not both.")
    if raw_actions is None:
        data["actions"] = {"allowed_categories": _as_list(alias_actions) or ["network_recon"]}
    elif isinstance(raw_actions, list):
        data["actions"] = {"allowed_categories": raw_actions}
    elif isinstance(raw_actions, dict):
        normalized_actions = _normalize_nested_aliases(
            raw_actions,
            {
                "allowed": "allowed_categories",
                "permitted": "allowed_categories",
                "denied": "prohibited_categories",
                "prohibited": "prohibited_categories",
                "blocked": "prohibited_categories",
                "forbidden": "prohibited_categories",
                "denied_categories": "prohibited_categories",
                "blocked_categories": "prohibited_categories",
                "forbidden_categories": "prohibited_categories",
                "disallowed_categories": "prohibited_categories",
            },
            ("allowed_categories", "prohibited_categories"),
        )
        normalized_actions.setdefault("allowed_categories", ["network_recon"])
        data["actions"] = normalized_actions

    # 4. Normalize port aliases.
    allowed_ports_alias = data.pop("allowed_ports", None)
    target_ports_alias = data.pop("target_ports", None)
    alias_ports = allowed_ports_alias if allowed_ports_alias is not None else target_ports_alias
    raw_ports = data.get("ports")
    if raw_ports is not None and alias_ports is not None:
        raise ValueError("Specify ports either under 'ports' or via an alias, not both.")
    if raw_ports is None:
        if alias_ports is not None:
            data["ports"] = {"allowed_ports": alias_ports}
        elif extracted_ports:
            data["ports"] = {"allowed_ports": extracted_ports}
        else:
            data["ports"] = {"allowed_ports": [80, 443]}
    elif isinstance(raw_ports, (list, str, int)):
        data["ports"] = {"allowed_ports": raw_ports}
    elif isinstance(raw_ports, dict):
        normalized_ports = _normalize_nested_aliases(
            raw_ports,
            {"allowed": "allowed_ports", "denied": "denied_ports"},
            ("allowed_ports", "denied_ports"),
        )
        normalized_ports.setdefault("allowed_ports", [80, 443])
        data["ports"] = normalized_ports

    # 5. Normalize chain aliases.
    alias_chain = (
        data.pop("multi_step", None)
        or data.pop("lateral_movement", None)
        or data.pop("pivots", None)
    )
    if alias_chain is not None:
        if "chain" in data or "authorized_chain" in data:
            raise ValueError(
                "Specify multi-step authorization either under 'chain' / 'authorized_chain' "
                "or via an alias, not both."
            )
        if isinstance(alias_chain, bool):
            chain_dict = {"enabled": alias_chain}
        elif isinstance(alias_chain, dict):
            c_dict = dict(alias_chain)
            if "allowed_pivots" in c_dict and "pivots" not in c_dict:
                c_dict["pivots"] = c_dict.pop("allowed_pivots")
            chain_dict = c_dict
        else:
            chain_dict = alias_chain
        data["chain"] = chain_dict
        data["authorized_chain"] = chain_dict
    elif "chain" in data and "authorized_chain" not in data:
        data["authorized_chain"] = data["chain"]
    elif "authorized_chain" in data and "chain" not in data:
        data["chain"] = data["authorized_chain"]

    # 6. Default assessment ID if omitted. Deterministic so parse and confirm
    # compute the same digest for the same source document.
    if "assessment_id" not in data:
        data["assessment_id"] = "asm-scope"

    # 7. Reject unknown fields rather than silently dropping security-relevant input.
    unknown = sorted(key for key in data if key not in _SCOPE_FIELDS)
    if unknown:
        raise ValueError(
            f"Unsupported scope field(s): {', '.join(unknown)}. "
            "Remove them or place non-security metadata under 'metadata'."
        )

    # 8. Build and validate ScopeDocument.
    return ScopeDocument.model_validate(data)


def compute_scope_hash(scope_data: ScopeDocument | dict[str, Any] | str) -> str:
    """Computes deterministic SHA-256 digest of canonical sorted JSON ScopeDocument (Spec 12)."""
    if isinstance(scope_data, ScopeDocument):
        raw_dict = scope_data.model_dump(mode="json")
    elif isinstance(scope_data, str):
        doc = normalize_scope(scope_data)
        raw_dict = doc.model_dump(mode="json")
    elif isinstance(scope_data, dict):
        raw_dict = scope_data
    else:
        raise TypeError(f"Unsupported scope data type: {type(scope_data)}")

    canonical = json.dumps(raw_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"

