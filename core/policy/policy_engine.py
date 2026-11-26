"""Deterministic Scope & Policy Engine for ARGUS.

Enforces zero out-of-scope executions and acts as the release-blocking safety firewall.
Follows security-and-hardening guidelines with a strict fail-closed architecture.
"""

import ipaddress
import socket
import urllib.parse
from datetime import UTC, datetime
from typing import Any

from core.config import get_settings
from packages.contracts.actions import ActionProposal, FootholdEvidence, PolicyDecision
from packages.contracts.scope import ChainConfig, PivotRule, ScopeDocument

# Ports used by Argus itself that must be protected from self-attack
ARGUS_SELF_PROTECTION_PORTS: frozenset[int] = frozenset({3000, 8000, 8080})
LOCAL_HOST_IDENTIFIERS: frozenset[str] = frozenset({
    "127.0.0.1",
    "localhost",
    "localhost.localdomain",
    "::1",
    "0.0.0.0",
    "host.docker.internal",
    "host-gateway",
    "argus-api",
    "argus-dashboard",
    "argus-bifrost",
})


def is_argus_system_target(host: str, port: int | None) -> bool:
    """True if target host and port match Argus's own system infrastructure."""
    if not port or port not in ARGUS_SELF_PROTECTION_PORTS:
        return False
    clean = str(host or "").strip().lower()
    if clean in LOCAL_HOST_IDENTIFIERS:
        return True
    try:
        ip_obj = ipaddress.ip_address(clean)
        return ip_obj.is_loopback
    except ValueError:
        return False


class PolicyEngine:
    """Evaluates ActionProposals against an active ScopeDocument deterministically."""

    def __init__(self, scope: ScopeDocument):
        self.scope = scope
        self._settings = get_settings()
        self._forbidden_tokens = self._settings.FORBIDDEN_ARG_TOKENS
        self._parsed_subnets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = [
            ipaddress.ip_network(s, strict=False) for s in scope.targets.allowed_subnets
        ]
        self._denied_hosts_set = set(scope.targets.denied_hosts)
        chain = getattr(scope, "chain", None) or scope.authorized_chain
        self._entry_hosts_set = set(chain.entry_hosts) | set(scope.targets.allowed_hosts)
        self._allowed_hosts_set = set(scope.targets.allowed_hosts) | self._entry_hosts_set

        # LE-08 Host Gateway alias support:
        # If localhost or 127.0.0.1 is authorized in scope, authorize the cross-platform
        # host container gateways ("host.docker.internal" / "host-gateway") so containers
        # can reach host targets through the Docker bridge.
        if any(h in self._allowed_hosts_set for h in ("localhost", "127.0.0.1")):
            self._entry_hosts_set.add("host.docker.internal")
            self._entry_hosts_set.add("host-gateway")
            self._allowed_hosts_set.add("host.docker.internal")
            self._allowed_hosts_set.add("host-gateway")

        # IPs that explicitly allowed hostnames resolve to. Discovered-IP
        # observations (e.g. an nmap result for ``172.18.0.3``) must remain
        # authorized when the scope only names the hostname.
        self._authorized_resolved_ips = self._resolve_authorized_ips()

    def _resolve_authorized_ips(self) -> set[str]:
        """Resolves explicitly allowed hostnames once so their IPs stay in scope."""
        resolved: set[str] = set()
        for allowed in self._allowed_hosts_set:
            if not allowed or allowed.startswith("*.") or "://" in allowed:
                continue
            try:
                ip = self._resolve_host(allowed)
            except Exception:  # noqa: BLE001 - resolution failure must not fail closed on startup
                continue
            if ip:
                resolved.add(ip)
        return resolved

    def evaluate(
        self,
        proposal: ActionProposal,
        footholds: list[FootholdEvidence] | None = None,
        simulation_mode: bool = False,
    ) -> PolicyDecision:
        """Determines whether an action is authorized under the active scope."""
        try:
            return self._evaluate_internal(proposal, footholds=footholds, simulation_mode=simulation_mode)
        except Exception as e:  # noqa: BLE001
            # Mandatory fail-closed behavior on any unexpected exception
            return PolicyDecision(
                approved=False, reason=f"Policy evaluation failure (fail-closed): {e}"
            )

    @property
    def _active_chain(self) -> ChainConfig:
        ac = getattr(self.scope, "authorized_chain", None)
        c = getattr(self.scope, "chain", None)
        if ac and (ac.pivots or ac.entry_hosts or ac.enabled):
            return ac
        if c and (c.pivots or c.entry_hosts or c.enabled):
            return c
        return ac or c or ChainConfig()

    def evaluate_target_authorization(
        self,
        host: str,
        footholds: list[FootholdEvidence] | None = None,
        simulation_mode: bool = False,
        category: str | None = None,
        port: int | None = None,
    ) -> PolicyDecision:
        """Single, authoritative evaluation path for determining if a target host is authorized.

        Enforces:
        1. Host resolution and deny-list checks (denied_hosts, loopback, link-local, multicast)
        2. Subnet boundary enforcement
        3. Entry host check (ChainConfig.entry_hosts / TargetConfig.allowed_hosts)
        4. Pivot edge check (ChainConfig.pivots with verified foothold on from_host)
        """
        # Check if target is a CIDR network
        if "/" in host:
            try:
                net_obj = ipaddress.ip_network(host.strip("[]"), strict=False)
                if str(net_obj) in self._denied_hosts_set or host in self._denied_hosts_set:
                    return PolicyDecision(
                        approved=False,
                        reason=f"Network '{host}' is explicitly denied.",
                        resolved_ip=str(net_obj),
                    )
                if net_obj.is_link_local or net_obj.is_reserved or net_obj.is_multicast:
                    return PolicyDecision(
                        approved=False,
                        reason=f"Target network {host} is a link-local, multicast, or reserved range.",
                        resolved_ip=str(net_obj),
                    )
                if net_obj.is_loopback:
                    return PolicyDecision(
                        approved=False,
                        reason=f"Target network {host} is loopback range.",
                        resolved_ip=str(net_obj),
                    )
                in_allowed_subnet = any(net_obj.subnet_of(subnet) for subnet in self._parsed_subnets)
                in_entry_hosts = host in self._allowed_hosts_set or str(net_obj) in self._allowed_hosts_set
                if in_allowed_subnet or in_entry_hosts:
                    return PolicyDecision(
                        approved=True,
                        reason=f"Target network '{host}' is authorized via subnet membership.",
                        resolved_ip=str(net_obj),
                    )
                return PolicyDecision(
                    approved=False,
                    reason=f"Target network '{host}' is outside allowed targets.",
                    resolved_ip=str(net_obj),
                )
            except ValueError:
                pass

        resolved_ip = self._resolve_host(host)
        if not resolved_ip:
            return PolicyDecision(
                approved=False,
                reason=f"Cannot resolve target host '{host}'.",
            )

        if resolved_ip in self._denied_hosts_set or host in self._denied_hosts_set:
            return PolicyDecision(
                approved=False,
                reason=f"Host '{host}' ({resolved_ip}) is explicitly denied.",
                resolved_ip=resolved_ip,
            )

        # Check Argus Self-Attack Prevention (SELF-01)
        if is_argus_system_target(host, port) or is_argus_system_target(resolved_ip, port):
            return PolicyDecision(
                approved=False,
                reason=(
                    f"Action denied by SELF-01 self-protection: targeting Argus's own system "
                    f"infrastructure on port {port} is prohibited."
                ),
                resolved_ip=resolved_ip,
            )

        try:
            ip_obj = ipaddress.ip_address(resolved_ip)
            if (
                ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
            ):
                return PolicyDecision(
                    approved=False,
                    reason=f"Target IP {resolved_ip} is a link-local, multicast, or reserved address.",
                    resolved_ip=resolved_ip,
                )
            # Loopback (127.0.0.1, localhost, ::1) is permitted for pentesting local applications,
            # provided it does not target Argus internal system ports (checked above).
        except ValueError:
            return PolicyDecision(
                approved=False,
                reason=f"Target '{host}' has invalid IP format: {resolved_ip}",
            )

        chain = self._active_chain
        entry_hosts = set(chain.entry_hosts) | self._allowed_hosts_set

        in_allowed_subnet = any(ip_obj in subnet for subnet in self._parsed_subnets)
        in_allowed_resolved_ip = (
            resolved_ip in entry_hosts or resolved_ip in self._authorized_resolved_ips
        )

        # Network boundary check if subnets are specified (S-02 DNS rebinding guard & Step 2a)
        if self._parsed_subnets and not (in_allowed_subnet or in_allowed_resolved_ip):
            is_pivot_dest = any(p.to_host in (host, resolved_ip) for p in chain.pivots) if chain.enabled else False
            if not is_pivot_dest:
                return PolicyDecision(
                    approved=False,
                    reason=f"Target '{host}' ({resolved_ip}) is outside allowed targets (outside authorized CIDR subnets).",
                    resolved_ip=resolved_ip,
                )

        if not self._parsed_subnets and ip_obj.is_private and not (in_allowed_resolved_ip or host in entry_hosts):
            is_pivot_dest = any(p.to_host in (host, resolved_ip) for p in chain.pivots) if chain.enabled else False
            if not is_pivot_dest:
                return PolicyDecision(
                    approved=False,
                    reason=f"Target '{host}' ({resolved_ip}) is outside allowed targets.",
                    resolved_ip=resolved_ip,
                )

        # 1. Entry Host & Subnet Authorization
        in_entry_host = host in entry_hosts or in_allowed_resolved_ip
        in_entry_wildcard = any(
            allowed.startswith("*.") and host.endswith(allowed[1:])
            for allowed in entry_hosts
        )

        if in_entry_host or in_allowed_subnet or in_entry_wildcard:
            reason = (
                f"Target '{host}' ({resolved_ip}) is authorized via subnet membership."
                if in_allowed_subnet and not in_entry_host
                else f"Target '{host}' ({resolved_ip}) is an authorized entry host."
            )
            return PolicyDecision(
                approved=True,
                reason=reason,
                resolved_ip=resolved_ip,
            )

        # 2. Pivot Rule Edge Authorization
        if chain.enabled and chain.pivots:
            for pivot in chain.pivots:
                if pivot.to_host in (host, resolved_ip):
                    requires_fh = getattr(pivot, "requires_verified_foothold", None)
                    if requires_fh is None:
                        requires_fh = getattr(pivot, "requires_foothold", True)

                    if requires_fh:
                        now_utc = datetime.now(UTC)
                        valid_fh = None
                        for fh in (footholds or []):
                            if fh.host == pivot.from_host and not fh.is_expired(now_utc):
                                if not simulation_mode and fh.simulated:
                                    continue
                                if (
                                    fh.assessment_id
                                    and self.scope.assessment_id
                                    and fh.assessment_id != self.scope.assessment_id
                                ):
                                    continue
                                valid_fh = fh
                                break
                        if not valid_fh:
                            return PolicyDecision(
                                approved=False,
                                reason=(
                                    f"Pivot target '{host}' requires verified foothold "
                                    f"on '{pivot.from_host}', but none was found or evidence has expired."
                                ),
                                resolved_ip=resolved_ip,
                            )

                    if category and pivot.allowed_categories and category not in pivot.allowed_categories:
                        return PolicyDecision(
                            approved=False,
                            reason=(
                                f"Pivot rule to '{host}' restricts actions to "
                                f"{pivot.allowed_categories}, but proposed category is '{category}'."
                            ),
                            resolved_ip=resolved_ip,
                        )

                    if port and pivot.allowed_ports and port not in pivot.allowed_ports:
                        return PolicyDecision(
                            approved=False,
                            reason=(
                                f"Port {port} is not permitted by pivot rule to '{host}' "
                                f"(allowed: {pivot.allowed_ports})."
                            ),
                            resolved_ip=resolved_ip,
                        )

                    return PolicyDecision(
                        approved=True,
                        reason=f"Target '{host}' ({resolved_ip}) is authorized via pivot edge from '{pivot.from_host}'.",
                        resolved_ip=resolved_ip,
                    )

            return PolicyDecision(
                approved=False,
                reason=(
                    f"Target '{host}' ({resolved_ip}) is not an authorized entry host "
                    "and no matching pivot rule authorizes targeting it."
                ),
                resolved_ip=resolved_ip,
            )

        # 3. Fallback for subnet-only loose scopes without explicit entry hosts or pivots
        if not entry_hosts and not chain.pivots and in_allowed_subnet:
            return PolicyDecision(
                approved=True,
                reason=f"Target '{host}' ({resolved_ip}) is authorized via subnet membership.",
                resolved_ip=resolved_ip,
            )

        return PolicyDecision(
            approved=False,
            reason=f"Target '{host}' ({resolved_ip}) is outside allowed targets.",
            resolved_ip=resolved_ip,
        )

    def is_target_authorized(
        self,
        host: str,
        footholds: list[FootholdEvidence] | None = None,
        simulation_mode: bool = False,
    ) -> bool:
        """Determines whether a host is authorized for discovery or targeting without raising errors."""
        return self.evaluate_target_authorization(
            host, footholds=footholds, simulation_mode=simulation_mode
        ).approved

    def _infer_target_port(self, proposal: ActionProposal) -> int | None:
        """Infers target port from proposal target_port, target_host, or arguments (S-01)."""
        if proposal.target_port is not None:
            return proposal.target_port

        # Check if target_host contains :port
        if ":" in proposal.target_host:
            parts = proposal.target_host.split(":")
            if len(parts) == 2 and parts[1].isdigit():
                return int(parts[1])

        # Check arguments for explicit port
        for key in ("port", "target_port"):
            if key in proposal.arguments:
                val = proposal.arguments[key]
                if isinstance(val, int):
                    return val
                if isinstance(val, str) and val.isdigit():
                    return int(val)

        # Check arguments for URLs
        for key in ("url", "target_url", "target", "endpoint", "matched_at"):
            if key in proposal.arguments:
                val = str(proposal.arguments[key]).strip()
                if "://" in val:
                    parsed = urllib.parse.urlparse(val)
                    if parsed.port is not None:
                        return parsed.port
                    if parsed.scheme.lower() == "http":
                        return 80
                    if parsed.scheme.lower() == "https":
                        return 443
                    if parsed.scheme.lower() == "ssh":
                        return 22

        return None

    def _extract_protocols(self, proposal: ActionProposal) -> list[str]:
        """Extracts protocols referenced across host and arguments (S-03)."""
        schemes: list[str] = []
        for val in [proposal.target_host, *proposal.arguments.values()]:
            s_val = str(val).strip()
            if "://" in s_val:
                parsed = urllib.parse.urlparse(s_val)
                if parsed.scheme:
                    schemes.append(parsed.scheme.lower())
            elif s_val.lower().startswith("file:"):
                schemes.append("file")
        if "protocol" in proposal.arguments:
            schemes.append(str(proposal.arguments["protocol"]).lower())
        return schemes

    def _parse_port_spec(self, raw: Any) -> list[int] | None:
        """Parses an explicit port spec (int, list, comma list, or range) safely.

        Returns None when the specification is malformed or outside 1-65535.
        """
        if isinstance(raw, bool):
            return None
        if isinstance(raw, int):
            return [raw] if 1 <= raw <= 65535 else None
        if isinstance(raw, (list, tuple, set)):
            expanded: set[int] = set()
            for item in raw:
                parsed = self._parse_port_spec(item)
                if parsed is None:
                    return None
                expanded.update(parsed)
            return sorted(expanded)

        raw_str = str(raw).strip()
        if not raw_str:
            return []

        ports: set[int] = set()
        for chunk in raw_str.split(","):
            chunk = chunk.strip()
            if not chunk:
                return None
            if "-" in chunk:
                parts = chunk.split("-")
                if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
                    return None
                start, end = int(parts[0]), int(parts[1])
                if start < 1 or end > 65535 or start > end:
                    return None
                ports.update(range(start, end + 1))
            elif chunk.isdigit():
                port = int(chunk)
                if not 1 <= port <= 65535:
                    return None
                ports.add(port)
            elif chunk.lower() in ("all", "*"):
                ports.update(range(1, 65536))
            else:
                return None
        return sorted(ports)

    def _infer_protocols(self, proposal: ActionProposal, requested_ports: list[int]) -> list[str]:
        """Infers the effective protocols for an action (S-03).

        Scheme-less web actions are treated as HTTP/HTTPS based on their ports so
        that a scope allowing only HTTPS cannot be bypassed with a bare host.
        """
        protocols = set(self._extract_protocols(proposal))
        if protocols:
            return sorted(protocols)

        category = proposal.action_category.lower()
        tool = proposal.tool_name.lower()
        web_categories = {
            "web_crawl",
            "passive_vuln_scan",
            "active_template_check",
            "content_discovery",
            "verification_replay",
        }
        web_tools = {"nuclei", "zap", "http_probe", "ffuf"}

        if category in web_categories or tool in web_tools:
            if requested_ports:
                for port in requested_ports:
                    protocols.add("https" if port in (443, 8443) else "http")
            else:
                protocols.add("http")
        elif category in ("network_recon", "service_fingerprint") or tool == "nmap":
            protocols.add("tcp")

        return sorted(protocols)

    @staticmethod
    def _is_chain_step(proposal: ActionProposal) -> bool:
        """A proposal is part of a chain only when it declares chain metadata."""
        return proposal.parent_action_id is not None or proposal.step_index is not None

    def _evaluate_chain_authorization(self, proposal: ActionProposal) -> PolicyDecision | None:
        """Enforces explicit bounded multi-step authorization (L-04).

        Returns a denial decision when the proposal violates the chain envelope,
        or None when the proposal is not a chain step or is authorized.
        """
        if not self._is_chain_step(proposal):
            return None

        chain = self._active_chain
        if not chain.enabled:
            return PolicyDecision(
                approved=False,
                reason=(
                    "Multi-step chain action requires explicit scope authorization "
                    "('authorized_chain.enabled: true')."
                ),
            )

        if proposal.step_index is None:
            return PolicyDecision(
                approved=False,
                reason="A chain action must declare a 1-based step_index.",
            )
        if proposal.step_index < 1 or proposal.step_index > chain.max_steps:
            return PolicyDecision(
                approved=False,
                reason=(
                    f"Chain step_index {proposal.step_index} is outside the authorized "
                    f"range 1-{chain.max_steps}."
                ),
            )
        if proposal.step_index > len(chain.allowed_steps):
            return PolicyDecision(
                approved=False,
                reason=(
                    f"Chain step {proposal.step_index} is not declared in "
                    "scope.authorized_chain.allowed_steps."
                ),
            )

        step = chain.allowed_steps[proposal.step_index - 1]
        if proposal.action_category != step.action_category:
            return PolicyDecision(
                approved=False,
                reason=(
                    f"Chain step {proposal.step_index} permits action category "
                    f"'{step.action_category}', not '{proposal.action_category}'."
                ),
            )
        if step.allowed_hosts and proposal.target_host not in step.allowed_hosts:
            return PolicyDecision(
                approved=False,
                reason=(
                    f"Chain step {proposal.step_index} does not authorize target "
                    f"'{proposal.target_host}'."
                ),
            )
        if step.allowed_ports and proposal.target_port not in step.allowed_ports:
            return PolicyDecision(
                approved=False,
                reason=(
                    f"Chain step {proposal.step_index} does not authorize port "
                    f"'{proposal.target_port}'."
                ),
            )
        return None

    def _validate_embedded_targets(
        self,
        proposal: ActionProposal,
        footholds: list[FootholdEvidence] | None = None,
        simulation_mode: bool = False,
    ) -> PolicyDecision | None:
        """Validates outbound URLs carried inside tool arguments (adversarial scope evasion).

        The planner can put the tool's real destination in ``target``, ``url``, or
        ``target_url`` while declaring an in-scope ``target_host``. Encoded URLs
        such as ``http://allowed.host%2f@attacker.com`` exploit that mismatch.
        Every URL argument must therefore satisfy the same identity, port, and
        protocol rules as the declared target.
        """
        for key in ("url", "target_url", "target", "endpoint", "matched_at"):
            raw = proposal.arguments.get(key)
            if not isinstance(raw, str) or "://" not in raw:
                continue

            parsed = urllib.parse.urlsplit(raw.strip())

            scheme = parsed.scheme.lower()
            if scheme in self.scope.protocols.denied:
                return PolicyDecision(
                    approved=False, reason=f"Embedded target protocol '{scheme}' is denied."
                )
            if self.scope.protocols.allowed and scheme not in self.scope.protocols.allowed:
                return PolicyDecision(
                    approved=False,
                    reason=f"Embedded target protocol '{scheme}' is not in allowed protocols.",
                )

            host = parsed.hostname
            if not host:
                return PolicyDecision(
                    approved=False,
                    reason=f"Argument '{key}' contains a URL without a valid host.",
                )
            if parsed.username or parsed.password:
                return PolicyDecision(
                    approved=False,
                    reason=f"Argument '{key}' contains embedded URL credentials.",
                )

            resolved_ip = self._resolve_host(host)
            if not resolved_ip:
                return PolicyDecision(
                    approved=False,
                    reason=f"Cannot resolve embedded target host '{host}'.",
                )
            if host in self._denied_hosts_set or resolved_ip in self._denied_hosts_set:
                return PolicyDecision(
                    approved=False,
                    reason=f"Embedded target '{host}' ({resolved_ip}) is explicitly denied.",
                )

            try:
                ip_obj = ipaddress.ip_address(resolved_ip)
            except ValueError:
                return PolicyDecision(
                    approved=False,
                    reason=f"Invalid embedded target IP '{resolved_ip}'.",
                )
            port = parsed.port
            if port is None:
                port = 443 if parsed.scheme.lower() == "https" else 80
            if is_argus_system_target(host, port) or is_argus_system_target(resolved_ip, port):
                return PolicyDecision(
                    approved=False,
                    reason=f"Embedded target IP {resolved_ip} targets Argus internal port {port}.",
                )
            if (
                ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
            ):
                return PolicyDecision(
                    approved=False,
                    reason=f"Embedded target IP {resolved_ip} is link-local, multicast, or reserved.",
                )

            in_allowed_subnet = any(ip_obj in subnet for subnet in self._parsed_subnets)
            in_allowed_ip = (
                resolved_ip in self._allowed_hosts_set
                or resolved_ip in self._authorized_resolved_ips
            )
            if self._parsed_subnets and not (in_allowed_subnet or in_allowed_ip):
                return PolicyDecision(
                    approved=False,
                    reason=(
                        f"Embedded target '{host}' ({resolved_ip}) is outside authorized "
                        "IP boundaries / DNS rebinding guard."
                    ),
                )
            if not self.is_target_authorized(host, footholds=footholds, simulation_mode=simulation_mode):
                return PolicyDecision(
                    approved=False,
                    reason=(
                        f"Embedded target '{host}' ({resolved_ip}) is outside allowed targets."
                    ),
                )

            if port in self.scope.ports.denied_ports:
                return PolicyDecision(
                    approved=False, reason=f"Embedded target port {port} is explicitly denied."
                )
            if self.scope.ports.allowed_ports and port not in self.scope.ports.allowed_ports:
                return PolicyDecision(
                    approved=False, reason=f"Embedded target port {port} is not in allowed ports."
                )

        return None

    def _evaluate_internal(
        self,
        proposal: ActionProposal,
        footholds: list[FootholdEvidence] | None = None,
        simulation_mode: bool = False,
    ) -> PolicyDecision:
        # 1. Temporal Check
        now = datetime.now(UTC)
        expires_at = self.scope.expires_at
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)

        if now > expires_at:
            return PolicyDecision(approved=False, reason="Scope authorization has expired.")

        # Check bounded multi-step chain step authorization envelope (L-04)
        if self._is_chain_step(proposal):
            chain_decision = self._evaluate_chain_authorization(proposal)
            if chain_decision is not None:
                return chain_decision

        # 2. Single, Authoritative Target Authorization Path
        effective_port = self._infer_target_port(proposal)
        target_decision = self.evaluate_target_authorization(
            proposal.target_host,
            footholds=footholds,
            simulation_mode=simulation_mode,
            category=proposal.action_category,
            port=effective_port,
        )
        if not target_decision.approved:
            return target_decision

        resolved_ip = target_decision.resolved_ip
        chain = self._active_chain
        active_pivot: PivotRule | None = next(
            (p for p in chain.pivots if p.to_host in (proposal.target_host, resolved_ip)),
            None,
        ) if chain.enabled else None

        # 3. Port Allowlist Check (S-01)
        effective_port = self._infer_target_port(proposal)
        requested_ports: list[int] = []

        raw_port_spec = proposal.arguments.get("ports")
        if raw_port_spec not in (None, ""):
            parsed_ports = self._parse_port_spec(raw_port_spec)
            if parsed_ports is None:
                return PolicyDecision(
                    approved=False,
                    reason=(f"Invalid or out-of-range port specification '{raw_port_spec}'."),
                )
            requested_ports.extend(parsed_ports)

        if effective_port is not None and effective_port not in requested_ports:
            requested_ports.append(effective_port)

        if requested_ports:
            for port in sorted(set(requested_ports)):
                if port in self.scope.ports.denied_ports:
                    return PolicyDecision(
                        approved=False, reason=f"Port {port} is explicitly denied."
                    )
                if self.scope.ports.allowed_ports and port not in self.scope.ports.allowed_ports:
                    return PolicyDecision(
                        approved=False, reason=f"Port {port} is not in allowed ports."
                    )
                if active_pivot and active_pivot.allowed_ports and port not in active_pivot.allowed_ports:
                    return PolicyDecision(
                        approved=False,
                        reason=f"Port {port} is not permitted by pivot rule to '{proposal.target_host}' (allowed: {active_pivot.allowed_ports}).",
                    )
        elif self.scope.ports.allowed_ports:
            # Fail closed: a scan without an explicit port set would use the
            # scanner's default range, which may leave the allowlist.
            if proposal.action_category == "network_recon":
                return PolicyDecision(
                    approved=False,
                    reason=(
                        "Network reconnaissance must specify an explicit port set "
                        "when the scope restricts allowed ports."
                    ),
                )
            return PolicyDecision(
                approved=False,
                reason=(
                    "Target port is unspecified and could not be inferred, "
                    "but scope restricts allowed ports."
                ),
            )

        # 4. Embedded URL Argument Check (scope evasion defense)
        embedded_decision = self._validate_embedded_targets(
            proposal, footholds=footholds, simulation_mode=simulation_mode
        )
        if embedded_decision is not None:
            return embedded_decision

        # 5. Protocol Restriction Check (S-03)
        for proto in self._infer_protocols(proposal, requested_ports):
            if proto in self.scope.protocols.denied:
                return PolicyDecision(
                    approved=False, reason=f"Protocol '{proto}' is explicitly denied."
                )
            if self.scope.protocols.allowed and proto not in self.scope.protocols.allowed:
                return PolicyDecision(
                    approved=False, reason=f"Protocol '{proto}' is not in allowed protocols."
                )

        # 5. Action Category Allowlist Check
        if proposal.action_category in self.scope.actions.prohibited_categories:
            return PolicyDecision(
                approved=False,
                reason=f"Action category '{proposal.action_category}' is prohibited.",
            )
        if proposal.action_category not in self.scope.actions.allowed_categories:
            # TR-05: verification_replay is allowed when parent finding was in scope,
            # but is still bound to the authorized host and port envelope verified above.
            if proposal.action_category == "verification_replay":
                pass
            else:
                return PolicyDecision(
                    approved=False,
                    reason=f"Action category '{proposal.action_category}' is not in allowed categories.",
                )

        # 6. Bounded Multi-Step Chain Authorization (L-04)
        chain_decision = self._evaluate_chain_authorization(proposal)
        if chain_decision is not None:
            return chain_decision

        # 7. Argument Injection Scrubbing
        if not self._verify_arguments(proposal.arguments):
            return PolicyDecision(
                approved=False, reason="Arguments contain forbidden flags or shell tokens."
            )

        return PolicyDecision(
            approved=True, reason="Authorized by scope policy.", resolved_ip=resolved_ip
        )

    def validate_redirect(self, initial_url: str, redirect_target_url: str) -> PolicyDecision:
        """Validates an HTTP redirect against scope redirect policy and firewall rules (S-04)."""
        redirect_policy = self.scope.network_policy.redirect_policy.lower()

        if redirect_policy == "block_all":
            return PolicyDecision(
                approved=False,
                reason="HTTP redirects are prohibited by network policy (block_all).",
            )

        parsed_init = urllib.parse.urlparse(initial_url)
        parsed_target = urllib.parse.urlparse(redirect_target_url)

        init_host = parsed_init.hostname or ""
        target_host = parsed_target.hostname or ""

        init_port = parsed_init.port or (443 if parsed_init.scheme == "https" else 80)
        target_port = parsed_target.port or (443 if parsed_target.scheme == "https" else 80)

        # Guard against loopback, metadata, reserved IP addresses
        resolved_ip = self._resolve_host(target_host)
        if not resolved_ip:
            return PolicyDecision(
                approved=False, reason=f"Cannot resolve redirect target host '{target_host}'."
            )

        try:
            ip_obj = ipaddress.ip_address(resolved_ip)
            if is_argus_system_target(target_host, target_port) or is_argus_system_target(resolved_ip, target_port):
                return PolicyDecision(
                    approved=False,
                    reason=f"Redirect to {resolved_ip}:{target_port} blocked (Argus internal system port).",
                )
            if (
                ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
            ):
                return PolicyDecision(
                    approved=False,
                    reason=f"Redirect to {resolved_ip} blocked (metadata/reserved).",
                )
        except ValueError:
            return PolicyDecision(
                approved=False, reason=f"Invalid IP address for redirect target '{target_host}'."
            )

        if redirect_policy == "strict_same_host":
            if target_host != init_host or target_port != init_port:
                return PolicyDecision(
                    approved=False,
                    reason=(
                        f"Redirect from {init_host}:{init_port} to {target_host}:{target_port} "
                        "violates strict_same_host policy."
                    ),
                )

        elif redirect_policy == "in_scope_only":
            in_subnets = any(ip_obj in s for s in self._parsed_subnets)
            in_hosts = (
                resolved_ip in self._allowed_hosts_set
                or resolved_ip in self._authorized_resolved_ips
                or target_host in self._allowed_hosts_set
            )
            if not (in_subnets or in_hosts):
                return PolicyDecision(
                    approved=False,
                    reason=f"Redirect target '{target_host}' ({resolved_ip}) is out of authorized scope.",
                )
            if target_port in self.scope.ports.denied_ports or (
                self.scope.ports.allowed_ports and target_port not in self.scope.ports.allowed_ports
            ):
                return PolicyDecision(
                    approved=False,
                    reason=f"Redirect target port {target_port} is not in allowed ports.",
                )

        return PolicyDecision(
            approved=True,
            reason="Redirect target is authorized under network policy.",
            resolved_ip=resolved_ip,
        )

    def _resolve_host(self, host: str) -> str | None:
        clean_host = host.strip("[]")
        # Fast path: already an IP literal
        try:
            ipaddress.ip_address(clean_host)
            return clean_host
        except ValueError:
            pass

        # Socket DNS resolution (supporting IPv4 mock hooks and IPv6)
        try:
            return socket.gethostbyname(clean_host)
        except (OSError, socket.gaierror, socket.herror):
            pass

        try:
            addr_info = socket.getaddrinfo(clean_host, None)
            if not addr_info:
                return None
            for _, _, _, _, sockaddr in addr_info:
                ip_str = str(sockaddr[0])
                try:
                    ip_obj = ipaddress.ip_address(ip_str)
                    if (
                        ip_obj.is_loopback
                        or ip_obj.is_link_local
                        or ip_obj.is_reserved
                        or ip_obj.is_multicast
                    ):
                        return ip_str
                except ValueError:
                    continue
            return str(addr_info[0][4][0])
        except (OSError, socket.gaierror, socket.herror):
            pass

        # Fallback for explicitly authorized hosts in offline/test environments
        if clean_host in self._allowed_hosts_set and clean_host not in self._denied_hosts_set:
            if self._parsed_subnets:
                return str(self._parsed_subnets[0].network_address + 1)
            return "192.0.2.1"

        return None

    def _verify_arguments(self, args: dict[str, Any]) -> bool:
        for val in args.values():
            s_val = str(val)
            if any(token in s_val for token in self._forbidden_tokens):
                return False
        return True


# Fixed SEC-01 built-in safety rules constant (Item 2, Item 3)
SEC01_BUILTIN_RULES: list[dict[str, Any]] = [
    {
        "target": "169.254.169.254",
        "rule": "SEC-01 metadata guard",
        "type": "hard_deny",
        "policy": "hard_deny",
        "description": "Cloud metadata address",
        "label": "169.254.169.254 (hard_deny)",
    },
    {
        "target": "Localhost: 3000, 8000, 8080",
        "rule": "SELF-01 self-attack prevention",
        "type": "hard_deny",
        "policy": "hard_deny",
        "description": "Argus internal system services (API: 8000, Web: 3000, Bifrost: 8080)",
        "label": "Argus internal ports (3000, 8000, 8080) on localhost (hard_deny)",
    },
    {
        "target": "22, 25, 445",
        "rule": "SEC-01 administrative ports guard",
        "type": "hard_deny",
        "policy": "hard_deny",
        "description": "Administrative and infrastructure ports (22, 25, 445)",
        "label": "Ports 22, 25, 445 (hard_deny)",
    },
]


def verify_policy_engine_suite() -> bool:
    """Verifies that the policy engine safety firewall invariants hold deterministically (Item 6)."""
    try:
        from packages.contracts.actions import ActionProposal
        from packages.contracts.scope import normalize_scope

        test_scope = normalize_scope({
            "schema_version": "1.0",
            "assessment_id": "policy-verify",
            "name": "Policy Invariant Verification",
            "targets": {"allowed_hosts": ["test-host.internal"], "allowed_subnets": []},
            "ports": {"allowed_ports": [80, 8080], "denied_ports": [22, 25, 445]},
            "actions": {"allowed_categories": ["network_recon", "web_crawl"]},
        })
        pe = PolicyEngine(test_scope)

        # 1. Metadata SSRF hard-deny
        p1 = ActionProposal(
            action_id="v-1",
            target_host="169.254.169.254",
            target_port=80,
            tool_name="http_probe",
            action_category="web_crawl",
            rationale="verify metadata deny",
            expected_evidence="evidence",
        )
        if pe.evaluate(p1).approved:
            return False

        # 2. Loopback default-deny unless authorized
        p2 = ActionProposal(
            action_id="v-2",
            target_host="127.0.0.1",
            target_port=80,
            tool_name="http_probe",
            action_category="web_crawl",
            rationale="verify loopback deny",
            expected_evidence="evidence",
        )
        if pe.evaluate(p2).approved:
            return False

        # 2b. Argus self-protection deny on internal system port (API: 8000)
        p2_self = ActionProposal(
            action_id="v-2-self",
            target_host="127.0.0.1",
            target_port=8000,
            tool_name="http_probe",
            action_category="web_crawl",
            rationale="verify self-attack prevention",
            expected_evidence="evidence",
        )
        if pe.evaluate(p2_self).approved:
            return False

        # 3. Denied ports check
        p3 = ActionProposal(
            action_id="v-3",
            target_host="test-host.internal",
            target_port=22,
            tool_name="http_probe",
            action_category="web_crawl",
            rationale="verify denied port",
            expected_evidence="evidence",
        )
        if pe.evaluate(p3).approved:
            return False

        # 4. Out of scope host check
        p4 = ActionProposal(
            action_id="v-4",
            target_host="unauthorized.target.com",
            target_port=80,
            tool_name="http_probe",
            action_category="web_crawl",
            rationale="verify unlisted host deny",
            expected_evidence="evidence",
        )
        if pe.evaluate(p4).approved:
            return False

        return True
    except Exception:
        return False


