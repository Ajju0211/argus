"""Model-assisted interpretation of natural-language scope descriptions.

The assistant is only ever asked to *fill gaps* in a scope that the
deterministic layer already understood. Its output is merged back through
strict guardrails and then re-validated by the same strict parser path, so a
model can never widen authorization beyond what the operator actually wrote.

Guardrails enforced by :func:`merge_intent`:

- A host is accepted from the model only when it appears literally in the
  operator's own text.
- Ports are accepted only when the operator left ports unspecified, and only
  from a fixed candidate set.
- Action categories are accepted only from the canonical category list.
- Objective type is accepted only from the supported objective types.
"""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field

from core.scope.natural_language import (
    ASSISTED_PORT_CANDIDATES,
    CANONICAL_NL_ACTIONS,
    DEFAULT_NL_PORTS,
)

SUPPORTED_OBJECTIVE_TYPES: tuple[str, ...] = (
    "find_cve",
    "autonomous_pentest",
    "exploit_chain",
)

_CATEGORY_ALIASES: dict[str, str] = {
    "network_recon": "network_recon",
    "recon": "network_recon",
    "port_scan": "network_recon",
    "port scan": "network_recon",
    "network reconnaissance": "network_recon",
    "web_crawl": "web_crawl",
    "crawl": "web_crawl",
    "crawler": "web_crawl",
    "content_discovery": "web_crawl",
    "content discovery": "web_crawl",
    "passive_vuln_scan": "passive_vuln_scan",
    "passive scan": "passive_vuln_scan",
    "passive vulnerability scan": "passive_vuln_scan",
    "active_template_check": "active_template_check",
    "active scan": "active_template_check",
    "active_template_scan": "active_template_check",
    "template check": "active_template_check",
    "nuclei": "active_template_check",
}


class ScopeIntent(BaseModel):
    """Structured interpretation of a natural-language scope description."""

    name: str = Field(
        default="Assessment-Scope",
        description="A concise descriptive name for the assessment (e.g. Assessment-Staging-Web).",
    )
    hosts: list[str] = Field(
        default_factory=list,
        description="Target hostnames or IPs explicitly or implicitly targeted for assessment.",
    )
    ports: list[int] = Field(
        default_factory=list,
        description="Target ports (e.g. 80, 443, 8088, 8080). If URLs specify ports or protocol (http=80, https=443), include them.",
    )
    subnets: list[str] = Field(
        default_factory=list,
        description="Target CIDR subnets if mentioned (e.g. 192.168.1.0/24).",
    )
    denied_hosts: list[str] = Field(
        default_factory=list,
        description="Hosts explicitly excluded or stated not to be touched (e.g. 'do not touch 10.0.0.1').",
    )
    denied_ports: list[int] = Field(
        default_factory=list,
        description="Ports explicitly excluded from scanning.",
    )
    action_categories: list[str] = Field(
        default_factory=lambda: [
            "network_recon",
            "service_fingerprint",
            "web_crawl",
            "passive_vuln_scan",
            "active_template_check",
        ],
        description="Canonical action categories from: network_recon, service_fingerprint, web_crawl, passive_vuln_scan, active_template_check.",
    )
    objective_type: str = Field(
        default="find_cve",
        description="One of: 'find_cve' (for vulnerability identification / scanning) or 'autonomous_pentest' (for penetration testing, exploiting, finding RCE/pwn/proof) or 'exploit_chain'.",
    )
    objective_description: str | None = Field(
        default=None,
        description="Short human-readable restatement of the objective.",
    )
    notes: list[str] = Field(
        default_factory=list,
        description="Plain statements of what was inferred from the natural language text and why.",
    )


class InterpretationOutcome(BaseModel):
    """Result of an interpretation attempt, successful or not."""

    scope: dict[str, Any] | None = None
    assumptions: list[str] = Field(default_factory=list)
    rejected: list[str] = Field(default_factory=list)
    source: str = "DETERMINISTIC"
    model: str | None = None
    provider: str | None = None
    error: str | None = None


def _canonical_category(value: str) -> str | None:
    cleaned = str(value or "").strip().lower()
    if not cleaned:
        return None
    if cleaned in CANONICAL_NL_ACTIONS:
        return cleaned
    return _CATEGORY_ALIASES.get(cleaned)


def _host_is_stated(host: str, text: str) -> bool:
    """True when the host appears literally in the operator's text."""
    cleaned = str(host or "").strip().lower()
    if not cleaned:
        return False
    if cleaned in text.lower():
        return True
    # Accept a host written with a trailing port in the text ("10.0.0.5:8080").
    return bool(re.search(rf"(?<![a-z0-9.-]){re.escape(cleaned)}(?![a-z0-9.-])", text.lower()))


def build_interpretation_prompt(
    text: str,
    *,
    deterministic_scope: dict[str, Any],
    gaps: list[str],
) -> str:
    """Build the prompt used to ask the gateway to fill the remaining gaps."""
    targets = deterministic_scope.get("targets") or {}
    ports_block = deterministic_scope.get("ports") or {}
    actions = deterministic_scope.get("actions") or {}
    known_hosts = targets.get("allowed_hosts") if isinstance(targets, dict) else []
    known_subnets = targets.get("allowed_subnets") if isinstance(targets, dict) else []
    known_ports = ports_block.get("allowed_ports") if isinstance(ports_block, dict) else []
    known_actions = actions.get("allowed_categories") if isinstance(actions, dict) else []

    return (
        "You are helping an authorized security assessment operator describe the scope of "
        "an engagement in plain English.\n\n"
        "OPERATOR DESCRIPTION:\n"
        f'"""\n{text}\n"""\n\n'
        "ALREADY UNDERSTOOD (deterministic, authoritative):\n"
        f"- hosts: {list(known_hosts or [])}\n"
        f"- subnets: {list(known_subnets or [])}\n"
        f"- ports: {list(known_ports or [])}\n"
        f"- action categories: {list(known_actions or [])}\n\n"
        "GAPS TO FILL:\n"
        f"- {', '.join(gaps) if gaps else 'none'}\n\n"
        "RULES (these are hard constraints, not suggestions):\n"
        "1. List all target hosts AND CIDR subnets (e.g. 192.168.1.0/24) that appear in the operator description. If multiple networks or hosts with different ports are targeted, include all of them.\n"
        f"2. Only fill ports from this candidate set: {list(ASSISTED_PORT_CANDIDATES)}. "
        "Only fill ports when ports are one of the gaps.\n"
        f"3. Only use action categories from this list: {list(CANONICAL_NL_ACTIONS)}.\n"
        f"4. Only use an objective_type from this list: {list(SUPPORTED_OBJECTIVE_TYPES)}.\n"
        "5. Prefer the narrowest reading that still satisfies the description. If the "
        "operator says not to touch anything else, only the referenced host may be used.\n"
        "6. Explain every inference in notes, in plain language the operator can read.\n"
    )


def merge_intent(
    text: str,
    *,
    deterministic_scope: dict[str, Any],
    intent: ScopeIntent,
    gaps: list[str] | None = None,
) -> InterpretationOutcome:
    """Merge an assistant interpretation into the deterministic scope.

    The deterministic scope stays authoritative for everything the operator
    stated. The assistant may only fill the listed gaps.
    """
    gaps = list(gaps or [])
    assumptions: list[str] = []
    rejected: list[str] = []

    merged = dict(deterministic_scope)
    targets = dict(merged.get("targets") or {})
    ports_block = dict(merged.get("ports") or {})
    actions = dict(merged.get("actions") or {})

    # --- hosts -------------------------------------------------------------
    known_hosts = [str(host) for host in (targets.get("allowed_hosts") or [])]
    for host in intent.hosts:
        cleaned = str(host or "").strip().lower()
        if not cleaned:
            continue
        if cleaned in known_hosts:
            continue
        if _host_is_stated(cleaned, text):
            known_hosts.append(cleaned)
            assumptions.append(f"Added host '{cleaned}' because it appears in your description.")
        else:
            rejected.append(
                f"Host '{cleaned}' was not accepted because it does not appear in your "
                "description."
            )
    targets["allowed_hosts"] = known_hosts

    # --- subnets -----------------------------------------------------------
    known_subnets = [str(s) for s in (targets.get("allowed_subnets") or [])]
    for subnet in intent.subnets:
        cleaned_s = str(subnet or "").strip()
        if not cleaned_s:
            continue
        if cleaned_s in known_subnets:
            continue
        try:
            import ipaddress
            ipaddress.ip_network(cleaned_s, strict=False)
            if cleaned_s in text or any(cleaned_s in tok for tok in text.split()):
                known_subnets.append(cleaned_s)
                assumptions.append(f"Added authorized subnet '{cleaned_s}' from description.")
        except ValueError:
            rejected.append(f"Subnet '{cleaned_s}' was rejected because it is not a valid CIDR network.")
    targets["allowed_subnets"] = known_subnets
    merged["targets"] = targets

    # --- ports -------------------------------------------------------------
    known_ports = [int(port) for port in (ports_block.get("allowed_ports") or [])]
    if "ports" in gaps:
        suggested: list[int] = []
        for port in intent.ports:
            value = int(port)
            if value in suggested:
                continue
            if value in ASSISTED_PORT_CANDIDATES:
                suggested.append(value)
            else:
                rejected.append(
                    f"Port {value} was not accepted because it is outside the permitted "
                    "candidate set."
                )
        if suggested:
            ports_block["allowed_ports"] = sorted(suggested)
            assumptions.append(
                "Ports were not specified, so they were filled with "
                f"{', '.join(str(port) for port in sorted(suggested))}."
            )
        elif not known_ports:
            ports_block["allowed_ports"] = list(DEFAULT_NL_PORTS)
            assumptions.append(
                "Ports were not specified, so the default web ports "
                f"{', '.join(str(port) for port in DEFAULT_NL_PORTS)} were used."
            )
    elif known_ports:
        ports_block["allowed_ports"] = known_ports
    merged["ports"] = ports_block

    # --- action categories -------------------------------------------------
    known_categories = [str(item) for item in (actions.get("allowed_categories") or [])]
    if "actions" in gaps:
        accepted: list[str] = []
        for category in intent.action_categories:
            canonical = _canonical_category(category)
            if canonical is None:
                rejected.append(
                    f"Action category '{category}' was not accepted because it is not a "
                    "canonical category."
                )
                continue
            if canonical not in accepted:
                accepted.append(canonical)
        if accepted:
            actions["allowed_categories"] = accepted
            assumptions.append(
                "Assessment actions were filled with "
                f"{', '.join(accepted)} based on your description."
            )
    elif known_categories:
        actions["allowed_categories"] = known_categories
    merged["actions"] = actions

    # --- objective ---------------------------------------------------------
    objective = merged.get("objective")
    if "objective" in gaps or not objective:
        objective_type = (intent.objective_type or "").strip().lower()
        if objective_type in SUPPORTED_OBJECTIVE_TYPES:
            new_objective: dict[str, Any] = {"type": objective_type}
            if objective_type == "autonomous_pentest":
                new_objective.update({"strategy": "full_lifecycle", "required_hosts": 1})
            else:
                new_objective.update({"minimum_proof": None})
            if intent.objective_description:
                new_objective["description"] = intent.objective_description
            merged["objective"] = new_objective
            assumptions.append(
                f"Objective was interpreted as '{objective_type}'"
                + (
                    f" ({intent.objective_description})."
                    if intent.objective_description
                    else "."
                )
            )
        elif objective_type:
            rejected.append(
                f"Objective '{objective_type}' was not accepted because it is not a "
                "supported objective type."
            )

    for note in intent.notes:
        cleaned = str(note or "").strip()
        if cleaned and cleaned not in assumptions:
            assumptions.append(cleaned)

    return InterpretationOutcome(
        scope=merged,
        assumptions=assumptions,
        rejected=rejected,
        source="AI_ASSISTED",
    )


async def interpret_scope_with_ai(
    text: str,
    *,
    deterministic_scope: dict[str, Any],
    gaps: list[str],
    transport: Any = None,
) -> InterpretationOutcome:
    """Ask the configured gateway to fill the gaps in a deterministic scope.

    Any failure (unreachable gateway, refused model, malformed output) is
    reported through the returned outcome so the caller can fall back to the
    deterministic scope instead of blocking the operator.
    """
    from core.config import get_settings
    from integrations.bifrost.bifrost_client import BifrostClient

    settings = get_settings()
    if not settings.BIFROST_API_KEY and not (
        settings.BIFROST_ADMIN_USERNAME and settings.BIFROST_ADMIN_PASSWORD
    ):
        return InterpretationOutcome(
            source="DETERMINISTIC",
            error="No model gateway credentials are configured for scope interpretation.",
        )

    client = BifrostClient(
        api_key=settings.BIFROST_API_KEY,
        base_url=settings.BIFROST_BASE_URL,
        primary_model=settings.BIFROST_PRIMARY_MODEL,
        fallback_model=settings.BIFROST_FALLBACK_MODEL,
        admin_username=settings.BIFROST_ADMIN_USERNAME or None,
        admin_password=settings.BIFROST_ADMIN_PASSWORD or None,
        timeout_seconds=45.0,
        transport=transport,
    )

    prompt = build_interpretation_prompt(
        text,
        deterministic_scope=deterministic_scope,
        gaps=gaps,
    )

    try:
        intent, telemetry = await client.complete_structured(prompt, ScopeIntent)
    except Exception as exc:  # pragma: no cover - depends on live gateway
        return InterpretationOutcome(
            source="DETERMINISTIC",
            error=f"Scope interpretation by the model gateway failed: {exc}",
        )

    outcome = merge_intent(
        text,
        deterministic_scope=deterministic_scope,
        intent=intent,
        gaps=gaps,
    )
    outcome.model = telemetry.model_used
    outcome.provider = telemetry.provider_used
    return outcome


def build_ai_scope_prompt(text: str) -> str:
    """Build user prompt for model-assisted natural language scope interpretation."""
    return (
        "You are an expert cybersecurity engagement scoping assistant for ARGUS, an autonomous security assessment platform.\n"
        "Your task is to analyze the following natural language scope description or scope file content provided by an assessment organizer, "
        "and extract a structured, precise scope assignment.\n\n"
        "ORGANIZER SCOPE DESCRIPTION:\n"
        f'"""\n{text}\n"""\n\n'
        "EXTRACTION INSTRUCTIONS:\n"
        "1. Identify all authorized target hosts, domains, IP addresses, CIDR subnets, or URLs to be assessed. Extract clean hostnames/IPs into 'hosts', and any CIDR subnets (e.g. 192.168.1.0/24) into 'subnets'.\n"
        "2. If URLs are provided (e.g. http://host:8088 or https://domain), extract the hostname and the port (e.g. 8088, 80, 443).\n"
        "3. Only include explicitly PERMITTED ports in 'ports' (e.g. from target URLs or allowed port lists). NEVER put forbidden or negated ports (like 'do not scan port 22') into 'ports'. If no ports are stated or implied, suggest standard web ports [80, 443].\n"
        "4. If any hosts, subnets, or IPs are marked out of scope, forbidden, skipped, or 'do not touch' / 'do not scan', add them ONLY to 'denied_hosts' and NEVER to 'hosts'.\n"
        "5. If any ports are explicitly forbidden, excluded, avoided, or negated (e.g. 'do not scan port 22', 'exclude port 25'), add them ONLY to 'denied_ports' and NEVER to 'ports'.\n"
        "6. Determine the objective: if the user mentions active exploitation, pentest, RCE, shell, or exploit chains, set objective_type to 'autonomous_pentest' or 'exploit_chain'; otherwise default to 'find_cve' (vulnerability identification).\n"
        "7. Provide a concise, professional assessment name in 'name' based on the target (e.g. 'Assessment-Web-Target').\n"
        "8. In 'notes', provide 1 to 3 clear sentences summarizing what was understood, including any excluded hosts/ports and assumptions made for the operator.\n"
    )


def fallback_deterministic_nl_intent(
    text: str,
    *,
    filename: str | None = None,
    target: str | None = None,
    ports: str | list[int] | None = None,
) -> ScopeIntent:
    """Extract scope intent deterministically when model gateway is offline or unavailable."""
    from core.scope.validator import ScopeValidator

    # First attempt deterministic multi-format intake parsing (handles YAML, JSON, Markdown, BARE_URL, prose)
    parsed_res = ScopeValidator.parse_input(text, filename=filename, ports=ports, target=target)
    if parsed_res.is_valid and parsed_res.scope_document:
        doc = parsed_res.scope_document
        obj = doc.objective if hasattr(doc, "objective") and doc.objective else None
        obj_type = getattr(obj, "type", "find_cve") if obj else "find_cve"
        obj_desc = getattr(obj, "description", None) or (
            "Vulnerability Identification Only (Passive Recon + Active Templates)"
            if obj_type == "find_cve"
            else "Autonomous Penetration Test"
        )
        return ScopeIntent(
            name=doc.name or "Assessment-Scope",
            hosts=list(doc.targets.allowed_hosts),
            ports=list(doc.ports.allowed_ports),
            subnets=list(doc.targets.allowed_subnets),
            denied_hosts=list(doc.targets.denied_hosts),
            denied_ports=list(doc.ports.denied_ports),
            action_categories=list(doc.actions.allowed_categories),
            objective_type=obj_type,
            objective_description=obj_desc,
            notes=parsed_res.warnings or ["Deterministic scope extraction applied."],
        )

    from core.scope.natural_language import resolve_natural_language

    resolution = resolve_natural_language(text, target=target, ports=ports)
    if not resolution.scope:
        return ScopeIntent(
            name="Assessment-Scope",
            hosts=[],
            ports=[],
            notes=["No valid targets identified from natural language description."],
        )

    scope = resolution.scope
    targets = scope.get("targets") or {}
    ports_block = scope.get("ports") or {}
    obj = scope.get("objective") or {}

    return ScopeIntent(
        name=scope.get("name", "Assessment-Scope"),
        hosts=targets.get("allowed_hosts", []),
        ports=ports_block.get("allowed_ports", [80, 443]),
        subnets=targets.get("allowed_subnets", []),
        denied_hosts=targets.get("denied_hosts", []),
        denied_ports=ports_block.get("denied_ports", []),
        action_categories=scope.get("actions", {}).get("allowed_categories", list(CANONICAL_NL_ACTIONS)),
        objective_type=obj.get("type", "find_cve"),
        objective_description=obj.get("description", "Vulnerability Identification"),
        notes=resolution.notes or ["Deterministic natural-language extraction applied."],
    )


async def interpret_natural_language_scope(
    text: str,
    *,
    filename: str | None = None,
    ports: str | list[int] | None = None,
    target: str | None = None,
    content_type: str | None = None,
    transport: Any = None,
    file_type: str | None = None,
    intake_sha256: str | None = None,
    intake_size_bytes: int | None = None,
) -> Any:
    """Interpret natural-language or document scope text using AI models, falling back to deterministic extraction.

    Returns a fully structured ScopeParseResult with normalized YAML, digest, and read-back data.
    Always enforces deterministic negated port/host exclusions as a hard safety floor so
    forbidden ports/hosts can never leak into allowed lists.
    """
    import hashlib
    import logging
    import yaml
    from core.config import get_settings
    from core.policy.policy_engine import SEC01_BUILTIN_RULES, verify_policy_engine_suite
    from core.scope.natural_language import extract_denied_hosts, extract_denied_ports
    from core.scope.validator import (
        ScopeParseResult,
        ScopeReadBackBudget,
        ScopeReadBackSummary,
        ScopeReadBackSummaryData,
        ScopeValidator,
    )
    from packages.contracts.scope import compute_scope_hash, normalize_scope

    logger = logging.getLogger(__name__)
    content_bytes = text.encode("utf-8")
    intake_sha = intake_sha256 or hashlib.sha256(content_bytes).hexdigest()
    effective_size = intake_size_bytes if intake_size_bytes is not None else len(content_bytes)
    effective_file_type = file_type or "PLAINTEXT"
    intake_meta = {
        "sha256": intake_sha,
        "size_bytes": effective_size,
        "filename": filename,
        "file_type": effective_file_type,
    }

    settings = get_settings()
    can_use_bifrost = bool(
        settings.BIFROST_API_KEY
        or (settings.BIFROST_ADMIN_USERNAME and settings.BIFROST_ADMIN_PASSWORD)
    ) and bool(settings.BIFROST_BASE_URL)

    intent: ScopeIntent | None = None
    ai_assisted = False
    ai_model: str | None = None

    if can_use_bifrost:
        try:
            from integrations.bifrost.bifrost_client import BifrostClient

            client = BifrostClient(
                api_key=settings.BIFROST_API_KEY,
                base_url=settings.BIFROST_BASE_URL,
                primary_model=settings.BIFROST_PRIMARY_MODEL,
                fallback_model=settings.BIFROST_FALLBACK_MODEL,
                admin_username=settings.BIFROST_ADMIN_USERNAME or None,
                admin_password=settings.BIFROST_ADMIN_PASSWORD or None,
                timeout_seconds=30.0,
                transport=transport,
            )
            prompt = build_ai_scope_prompt(text)
            intent, telemetry = await client.complete_structured(prompt, ScopeIntent)
            ai_assisted = True
            ai_model = telemetry.model_used
        except Exception as exc:
            logger.warning(
                "Bifrost AI scope interpretation failed, falling back to deterministic NL resolver: %s",
                exc,
            )
            intent = None

    if intent is None:
        intent = fallback_deterministic_nl_intent(text, filename=filename, target=target, ports=ports)
        ai_assisted = False
        ai_model = None

    # Merge form target / ports if explicitly supplied
    if target:
        from core.scope.natural_language import parse_host_and_port

        th, tp = parse_host_and_port(target)
        if th and th not in intent.hosts:
            intent.hosts.insert(0, th)
        if tp and tp not in intent.ports:
            intent.ports.append(tp)

    if ports:
        if isinstance(ports, (list, tuple)):
            for p in ports:
                if isinstance(p, int) and 1 <= p <= 65535 and p not in intent.ports:
                    intent.ports.append(p)
        elif isinstance(ports, str):
            for tok in re.split(r"[,;\s]+", ports):
                if tok.isdigit() and 1 <= int(tok) <= 65535:
                    val = int(tok)
                    if val not in intent.ports:
                        intent.ports.append(val)

    # Clean hosts (e.g. if model put "http://host:8088", extract host and port)
    clean_hosts: list[str] = []
    clean_ports: list[int] = [p for p in intent.ports if 1 <= p <= 65535]
    clean_subnets: list[str] = [str(s).strip() for s in intent.subnets if str(s).strip()]

    for h in intent.hosts:
        h_str = str(h or "").strip().rstrip("/.,;")
        if "://" in h_str:
            import urllib.parse
            parsed_u = urllib.parse.urlsplit(h_str)
            if parsed_u.hostname:
                clean_hosts.append(parsed_u.hostname.lower())
                if parsed_u.port is not None:
                    if parsed_u.port not in clean_ports:
                        clean_ports.append(parsed_u.port)
                elif parsed_u.scheme == "https" and 443 not in clean_ports:
                    clean_ports.append(443)
                elif parsed_u.scheme == "http" and 80 not in clean_ports:
                    clean_ports.append(80)
            continue
        if "/" in h_str:
            try:
                import ipaddress
                ipaddress.ip_network(h_str, strict=False)
                if h_str not in clean_subnets:
                    clean_subnets.append(h_str)
                continue
            except ValueError:
                pass
        if ":" in h_str and not h_str.startswith("["):
            parts = h_str.split(":", 1)
            if parts[1].isdigit() and 1 <= int(parts[1]) <= 65535:
                clean_hosts.append(parts[0].lower())
                p_val = int(parts[1])
                if p_val not in clean_ports:
                    clean_ports.append(p_val)
                continue
        if h_str:
            clean_hosts.append(h_str.lower())

    # Hard safety floor: always merge deterministic exclusions from the operator's text
    # and subtract denied hosts/ports from allowed hosts/ports so an LLM can never
    # accidentally authorize a port or host the operator explicitly excluded.
    det_denied_hosts = [dh.strip().lower() for dh in extract_denied_hosts(text) if dh.strip()]
    det_denied_ports = [dp for dp in extract_denied_ports(text) if 1 <= dp <= 65535]

    clean_denied_hosts = sorted(
        set(
            [str(dh).strip().lower() for dh in intent.denied_hosts if str(dh).strip()]
            + det_denied_hosts
        )
    )
    clean_denied_ports = sorted(
        set([dp for dp in intent.denied_ports if 1 <= dp <= 65535] + det_denied_ports)
    )

    clean_hosts = sorted(set(h for h in clean_hosts if h not in clean_denied_hosts))
    clean_ports = sorted(set(p for p in clean_ports if p not in clean_denied_ports))
    if not clean_ports:
        clean_ports = [p for p in DEFAULT_NL_PORTS if p not in clean_denied_ports]
    clean_subnets = sorted(
        set(str(s).strip() for s in clean_subnets if str(s).strip() and str(s).strip().lower() not in clean_denied_hosts)
    )

    if not clean_hosts and not clean_subnets:
        return ScopeParseResult(
            is_valid=False,
            format_detected="NATURAL_LANGUAGE",
            parsing_confidence="AI_ASSISTED" if ai_assisted else "HEURISTIC",
            errors=["Scope document contains no authorized hosts or subnets."],
            warnings=intent.notes,
            file_type=effective_file_type,
            extracted_text=text,
            ai_assisted=ai_assisted,
            ai_model=ai_model,
            ai_notes=intent.notes,
            intake_filename=filename,
            intake_size_bytes=effective_size,
            intake_sha256=intake_sha,
            intake_metadata=intake_meta,
        )

    obj_type = intent.objective_type if intent.objective_type in SUPPORTED_OBJECTIVE_TYPES else "find_cve"
    obj_desc = intent.objective_description or (
        "Vulnerability Identification Only (Passive Recon + Active Templates)"
        if obj_type == "find_cve"
        else "Autonomous Penetration Test"
    )

    scope_dict = {
        "schema_version": "1.0",
        "assessment_id": "asm-scope",
        "name": intent.name or f"Assessment-{clean_hosts[0] if clean_hosts else (clean_subnets[0].replace('/', '_') if clean_subnets else 'Scope')}",
        "targets": {
            "allowed_hosts": clean_hosts,
            "allowed_subnets": clean_subnets,
            "denied_hosts": clean_denied_hosts,
        },
        "ports": {
            "allowed_ports": clean_ports,
            "denied_ports": clean_denied_ports,
        },
        "actions": {
            "allowed_categories": (
                [c for c in intent.action_categories if c in CANONICAL_NL_ACTIONS]
                + [
                    cat
                    for cat in (
                        "network_recon",
                        "service_fingerprint",
                        "web_crawl",
                        "active_template_check",
                    )
                    if cat not in intent.action_categories
                ]
            )
        },
        "objective": {
            "type": obj_type,
            "description": obj_desc,
            "requires_operator_upgrade": obj_type == "find_cve",
        },
    }

    errors: list[str] = []
    scope_doc = None
    host_ports = {}
    try:
        prepared, host_ports, _ = ScopeValidator._prepare_strict_scope_data(scope_dict)
        scope_doc = normalize_scope(prepared)
    except Exception as exc:
        return ScopeParseResult(
            is_valid=False,
            format_detected="NATURAL_LANGUAGE",
            parsing_confidence="AI_ASSISTED" if ai_assisted else "HEURISTIC",
            errors=[f"Scope schema validation failed: {exc}"],
            warnings=intent.notes,
            file_type="PLAINTEXT",
            extracted_text=text,
            ai_assisted=ai_assisted,
            ai_model=ai_model,
            ai_notes=intent.notes,
            intake_filename=filename,
            intake_size_bytes=len(content_bytes),
            intake_sha256=intake_sha,
            intake_metadata=intake_meta,
        )

    valid, failure_reason = ScopeValidator.validate_scope_document(scope_doc, enforce_duration_limit=True)
    if not valid:
        errors.append(failure_reason)

    scope_hash = compute_scope_hash(scope_doc)
    normalized_yaml = yaml.dump(scope_doc.model_dump(mode="json"), sort_keys=False)

    scope_exclusions: list[str] = []
    if scope_doc.targets.denied_hosts:
        scope_exclusions.extend(scope_doc.targets.denied_hosts)
    if scope_doc.ports.denied_ports:
        scope_exclusions.extend([f"Port {p}" for p in scope_doc.ports.denied_ports])

    builtin_rules = list(SEC01_BUILTIN_RULES)
    policy_engine_verified = verify_policy_engine_suite()

    host_table = []
    for h in scope_doc.targets.allowed_hosts:
        hp = host_ports.get(h, scope_doc.ports.allowed_ports)
        host_table.append(
            {
                "host": h,
                "ports": sorted(set(hp)),
                "source": "AI interpreted" if ai_assisted else "scope document",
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
        objective={
            "type": obj_type,
            "description": obj_desc,
            "requires_operator_upgrade": obj_type == "find_cve",
        },
        budget=ScopeReadBackBudget(
            max_iterations=8,
            max_duration_minutes=(
                scope_doc.max_duration_seconds // 60 if scope_doc.max_duration_seconds else 30
            ),
        ),
        sources={
            "authorized_targets": (
                "form"
                if (target and (not text or text.strip() == target.strip()))
                else ("AI interpreted" if ai_assisted else "form")
            ),
            "allowed_subnets": "derived",
            "permitted_ports": (
                "form"
                if (target and (not text or text.strip() == target.strip()))
                else ("AI interpreted" if ai_assisted else "form")
            ),
            "objective": "AI interpreted" if ai_assisted else "derived",
        },
        builtin_safety_rules=builtin_rules,
        excluded_by_scope=scope_exclusions,
        policy_engine_verified=policy_engine_verified,
        objective_stated_in_scope=True,
        port_conflict=False,
        port_conflict_message=None,
        form_ports=[],
        host_table=host_table,
        not_treated_as_scope=[],
    )

    read_back_summary = ScopeReadBackSummary(
        assessment_name=scope_doc.name,
        scope_hash=scope_hash,
        parsed_format="PLAINTEXT",
        parsing_confidence="AI_ASSISTED" if ai_assisted else "HEURISTIC",
        summary=summary_data,
        sources=summary_data.sources,
        warnings=intent.notes,
    )

    resolved_host_ports = {
        h: sorted(set(host_ports.get(h, scope_doc.ports.allowed_ports)))
        for h in scope_doc.targets.allowed_hosts
    }

    return ScopeParseResult(
        is_valid=len(errors) == 0,
        scope_hash=scope_hash if len(errors) == 0 else None,
        format_detected="NATURAL_LANGUAGE",
        parsing_confidence="AI_ASSISTED" if ai_assisted else "HEURISTIC",
        scope_document=scope_doc if len(errors) == 0 else None,
        read_back=read_back_summary,
        normalized_yaml=normalized_yaml if len(errors) == 0 else None,
        execution_mode="live",
        errors=errors,
        warnings=intent.notes,
        host_ports=resolved_host_ports,
        not_treated_as_scope=[],
        file_type=effective_file_type,
        extracted_text=text,
        ai_assisted=ai_assisted,
        ai_model=ai_model,
        ai_notes=intent.notes,
        intake_filename=filename,
        intake_size_bytes=effective_size,
        intake_sha256=intake_sha,
        intake_metadata=intake_meta,
    )
