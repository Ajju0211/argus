"""Dynamic Tool Registry Subsystem for ARGUS (TR-01, TR-02, TR-03, TR-05, TR-06).

Enables discovery, capability querying, manifest validation, and deterministic
shortlisting of security tool adapters without hardcoding tool references into
the orchestration workflow.
"""

from typing import Any
from pathlib import Path

from integrations.tools.base import ToolAdapter
from packages.contracts.scope import CANONICAL_ACTION_CATEGORIES, ScopeDocument
from packages.contracts.tools import ToolManifest


class SecurityConfigurationError(ValueError):
    """Raised when a tool adapter fails registration security gate checks (TR-06)."""


class ToolRegistry:
    """Registry maintaining available sandboxed security tool adapters."""

    def __init__(self) -> None:
        self._tools: dict[str, ToolAdapter] = {}

    def register(self, adapter: ToolAdapter) -> None:
        """Registers a tool adapter after verifying security gate constraints (S-05, TR-06)."""
        if not hasattr(adapter, "tool_name") or not adapter.tool_name:
            raise ValueError("Tool adapter name cannot be empty")
        name = adapter.tool_name.strip().lower()
        if not name:
            raise ValueError("Tool adapter name cannot be empty")

        # Security Gate 1: Check required manifest and permissions
        if not hasattr(adapter, "manifest") or adapter.manifest is None:
            raise SecurityConfigurationError(f"Tool adapter '{name}' must provide a ToolManifest")

        manifest = adapter.manifest
        if not isinstance(manifest, ToolManifest):
            raise SecurityConfigurationError(
                f"Tool adapter '{name}' manifest must be a ToolManifest instance"
            )

        if not manifest.permissions:
            raise SecurityConfigurationError(
                f"Tool adapter '{name}' must declare explicit permissions"
            )

        # Security Gate 2: Check required capabilities and categories
        if not adapter.capabilities or not manifest.capabilities:
            raise SecurityConfigurationError(f"Tool adapter '{name}' must declare capabilities")
        if not adapter.categories:
            raise SecurityConfigurationError(f"Tool adapter '{name}' must declare categories")

        valid_risks = {"LOW", "MEDIUM", "HIGH"}
        risk = adapter.risk_level.upper()
        if risk not in valid_risks:
            raise SecurityConfigurationError(
                f"Tool adapter '{name}' has invalid risk_level '{adapter.risk_level}'; must be in {valid_risks}"
            )

        # Security Gate 3: HIGH-risk tools must require confirmation
        if risk == "HIGH" and not manifest.requires_confirmation:
            raise SecurityConfigurationError(
                f"Tool adapter '{name}' is marked HIGH risk but does not require confirmation"
            )

        # Security Gate 4: Lint manifest capabilities against canonical scope categories
        for cap in manifest.capabilities:
            for cat in cap.action_categories:
                if cat not in CANONICAL_ACTION_CATEGORIES:
                    raise SecurityConfigurationError(
                        f"Tool adapter '{name}' capability '{cap.id}' maps to unknown category '{cat}'; "
                        f"must be in {sorted(CANONICAL_ACTION_CATEGORIES)}"
                    )

        # Security Gate 5: Unpinned or dangerous wordlist check (if applicable)
        if hasattr(adapter, "wordlist_path"):
            wl = getattr(adapter, "wordlist_path")
            if wl is not None:
                wl_str = str(wl)
                if ".." in wl_str:
                    raise SecurityConfigurationError(
                        f"Tool adapter '{name}' specifies unsafe wordlist path with directory traversal: {wl}"
                    )

        # Security Gate 6: Service-based tools must implement availability check
        if manifest.availability_check.startswith("service:"):
            if not hasattr(adapter, "check_availability") or not callable(getattr(adapter, "check_availability")):
                raise SecurityConfigurationError(
                    f"Tool adapter '{name}' specifies service check '{manifest.availability_check}' but lacks check_availability"
                )

        # Security Gate 7: Verify shell injection resistance
        dangerous_test_args = {"target": "127.0.0.1; rm -rf /", "probe": "`whoami`"}
        if adapter.validate_args(dangerous_test_args):
            raise SecurityConfigurationError(
                f"Tool adapter '{name}' failed security gate: validate_args permitted dangerous shell injection tokens"
            )

        self._tools[name] = adapter

    def get(self, tool_name: str) -> ToolAdapter | None:
        """Retrieves a registered tool adapter by name, or None if not found."""
        return self._tools.get(tool_name.strip().lower())

    def list_tools(self) -> list[ToolAdapter]:
        """Returns all registered tool adapters."""
        return list(self._tools.values())

    def find_by_capability(self, capability: str) -> list[ToolAdapter]:
        """Finds all tools offering a specific capability or category."""
        target = capability.strip().lower()
        matches: list[ToolAdapter] = []
        for tool in self._tools.values():
            tool_caps = [c.lower() for c in tool.capabilities]
            tool_cats = [c.lower() for c in tool.categories]
            if target in tool_caps or target in tool_cats:
                matches.append(tool)
        return matches

    def capability_index(self) -> dict[str, list[str]]:
        """Returns an inverted index mapping capability IDs to tool names (TR-03)."""
        index: dict[str, list[str]] = {}
        for tool in self._tools.values():
            for cap in tool.manifest.capabilities:
                index.setdefault(cap.id, []).append(tool.tool_name)
            for cat in tool.categories:
                index.setdefault(cat, []).append(tool.tool_name)
        # Deduplicate and sort lists for determinism
        return {k: sorted(set(v)) for k, v in sorted(index.items())}

    def available_tools(
        self, scope: ScopeDocument | None = None, runtime: Any = None
    ) -> list[ToolAdapter]:
        """Filters registered tools by availability, scope action categories, and risk (TR-03)."""
        available: list[ToolAdapter] = []
        allowed_cats = set(scope.actions.allowed_categories) if scope else None

        for tool in self._tools.values():
            # Check tool runtime availability
            is_avail, _ = tool.check_availability()
            if not is_avail:
                continue

            # Scope category filter: tool must match at least one allowed category
            if allowed_cats is not None:
                tool_cats = set(tool.categories)
                # verification_replay is special (TR-05)
                if not (tool_cats & allowed_cats) and "verification_replay" not in tool_cats:
                    continue

            # High risk tools without explicit confirmation are excluded
            if tool.manifest.risk_level == "HIGH" and tool.manifest.requires_confirmation:
                continue

            available.append(tool)

        return available

    def shortlist(
        self,
        observations: list[Any] | None = None,
        strategy: str = "",
        objective: str = "",
        scope: ScopeDocument | None = None,
        limit: int = 5,
    ) -> list[ToolAdapter]:
        """Deterministically scores and selects top tools matching assessment context (TR-03).
        
        No LLM is involved. Uses capability match, service match, failure count, and cost/risk.
        """
        tools = self.available_tools(scope)
        if not tools:
            return []

        query = f"{strategy} {objective}".lower()
        scored: list[tuple[int, int, str, ToolAdapter]] = []

        # Observation inspection
        has_web_port = False
        has_open_ports = False
        if observations:
            for obs in observations:
                port = getattr(obs, "port", None) or (obs.get("port") if isinstance(obs, dict) else None)
                obs_type = str(getattr(obs, "observation_type", "") or (obs.get("observation_type", "") if isinstance(obs, dict) else "")).lower()
                obs_data = getattr(obs, "data", {}) or (obs.get("data", {}) if isinstance(obs, dict) else {})
                service = str(obs_data.get("service", "") if isinstance(obs_data, dict) else "").lower()
                matched_at = str(obs_data.get("matched_at", "") if isinstance(obs_data, dict) else "").lower()
                if port in (80, 443, 8080, 8443) or "http" in service or "web" in service or "http" in obs_type or "://" in matched_at:
                    has_web_port = True
                if port is not None:
                    has_open_ports = True

        cost_penalty = {"LOW": 0, "MEDIUM": -1, "HIGH": -2}
        risk_penalty = {"LOW": 0, "MEDIUM": -1, "HIGH": -2}

        for tool in tools:
            score = 0
            # Strategy / objective keyword match
            if any(w in query for w in ("recon", "port", "network", "host", "ip", "discovery")):
                if "network_recon" in tool.categories:
                    score += 10
            if any(w in query for w in ("cve", "vuln", "template", "exploit", "path traversal")):
                if "active_template_check" in tool.categories:
                    score += 10
            if any(w in query for w in ("fuzz", "content", "directory", "dir", "endpoint", "discover")):
                if "content_discovery" in tool.categories:
                    score += 10
            if any(w in query for w in ("crawl", "spider", "spidering", "passive", "web")):
                if "web_crawl" in tool.categories or "passive_vuln_scan" in tool.categories:
                    score += 10
            if any(w in query for w in ("fingerprint", "banner", "header", "tech", "version")):
                if "service_fingerprint" in tool.categories:
                    score += 10

            # Observation alignment
            if has_web_port and any(c in tool.categories for c in ("web_crawl", "content_discovery", "active_template_check", "service_fingerprint")):
                score += 5
            elif not has_open_ports and "network_recon" in tool.categories:
                score += 8

            c_pen = cost_penalty.get(tool.manifest.cost, 0)
            r_pen = risk_penalty.get(tool.manifest.risk_level, 0)
            total_penalty = c_pen + r_pen

            # Tuple sort key: (-score, -penalty, tool_name) ensures deterministic tie-breaking
            scored.append((score, total_penalty, tool.tool_name, tool))

        # Sort descending by score, then penalty, then ascending by tool_name
        scored.sort(key=lambda x: (-x[0], -x[1], x[2]))
        return [t[3] for t in scored[:limit]]

    def describe_for_prompt(
        self, tools: list[ToolAdapter] | None = None, max_chars: int = 6000
    ) -> str:
        """Returns a compact manifest description suitable for LLM prompt context (TR-03)."""
        target_tools = tools if tools is not None else self.list_tools()
        lines: list[str] = ["# Available Tools Manifest:"]

        for tool in target_tools:
            m = tool.manifest
            caps = ", ".join(c.id for c in m.capabilities)
            entry = [
                f"- Tool: {m.name} (v{m.version}, Risk: {m.risk_level}, Cost: {m.cost})",
                f"  Description: {m.description}",
                f"  Capabilities: {caps}",
                f"  Categories: {', '.join(tool.categories)}",
                f"  Limitations: {'; '.join(m.limitations) if m.limitations else 'None'}",
            ]
            entry_str = "\n".join(entry)
            if len("\n".join(lines)) + len(entry_str) + 2 > max_chars:
                lines.append("... [Additional tools omitted for prompt budget]")
                break
            lines.append(entry_str)

        return "\n".join(lines)

    def export_descriptors(self) -> list[dict[str, Any]]:
        """Exports JSON-compatible descriptors for all registered tools."""
        return [tool.get_descriptor() for tool in self._tools.values()]


def get_default_registry(check_zap_health: bool = False) -> ToolRegistry:
    """Creates a pre-configured registry loaded with standard security adapters (LE-04, TR-04)."""
    from integrations.tools.ffuf_adapter import FfufAdapter
    from integrations.tools.http_probe_adapter import HttpProbeAdapter
    from integrations.tools.nmap_adapter import NmapAdapter
    from integrations.tools.nuclei_adapter import NucleiAdapter
    from integrations.tools.zap_adapter import ZapAdapter

    registry = ToolRegistry()
    registry.register(NmapAdapter())
    registry.register(NucleiAdapter())
    registry.register(HttpProbeAdapter())
    registry.register(FfufAdapter())

    zap = ZapAdapter()
    if check_zap_health:
        is_avail, _ = zap.check_availability()
        if is_avail:
            registry.register(zap)
    else:
        registry.register(zap)

    return registry
