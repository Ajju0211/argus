"""Deterministic natural-language scope resolution.

This module is network-free and side-effect free. It only recognises how an
operator talks about an assessment in plain English (for example "I have this
host, explore it, and don't touch other things") and proposes a scope that the
strict validator then re-validates through the single strict parser path.

Nothing here widens authorization on its own:

- A host is only ever proposed from an explicit target value or from a host
  that literally appears in the operator's own words.
- Ports are only proposed from ports the operator stated, or from the fixed
  default set when the operator said nothing about ports.
- Everything produced here is re-validated by ``ScopeValidator`` before it can
  be confirmed, digested, or used to create an assessment.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from typing import Any

from pydantic import BaseModel, Field

# Phrases that point back at the single system the operator is describing.
REFERENT_PHRASES: tuple[str, ...] = (
    "this host",
    "the host",
    "this machine",
    "the machine",
    "this server",
    "the server",
    "this box",
    "the box",
    "this system",
    "the system",
    "this target",
    "the target",
    "this website",
    "the website",
    "this site",
    "the site",
    "this app",
    "the app",
    "this application",
    "the application",
    "this asset",
    "the asset",
    "this endpoint",
    "the endpoint",
    "this instance",
    "the instance",
    "this device",
    "the device",
    "my host",
    "my server",
    "my machine",
)

# Phrases that restrict the assessment to the referent and nothing else.
EXCLUSION_PHRASES: tuple[str, ...] = (
    "don't touch",
    "do not touch",
    "dont touch",
    "nothing else",
    "anything else",
    "no other",
    "not other",
    "other things",
    "other hosts",
    "other systems",
    "other servers",
    "only this",
    "only that",
    "just this",
    "just that",
    "solely",
)

# Verbs that mark an explicit instruction to assess something.
AUTHORIZATION_VERBS: tuple[str, ...] = (
    "assess",
    "assessment",
    "scan",
    "test",
    "target",
    "in scope",
    "authorized",
    "authorised",
    "allowed",
    "permitted",
    "explore",
    "check",
    "audit",
    "pentest",
    "investigate",
    "probe",
    "examine",
    "verify",
    "analyze",
    "inspect",
    "review",
    "attack",
    "exploit",
)

# Canonical action categories that may be granted by a natural-language scope.
CANONICAL_NL_ACTIONS: tuple[str, ...] = (
    "network_recon",
    "service_fingerprint",
    "web_crawl",
    "passive_vuln_scan",
    "active_template_check",
)

# Ports that may be filled in when the operator did not state any.
DEFAULT_NL_PORTS: tuple[int, ...] = (80, 443)

# Ports an assistant may propose when filling a gap. Anything outside this set
# has to be stated by the operator in their own words.
ASSISTED_PORT_CANDIDATES: tuple[int, ...] = (
    80,
    443,
    8080,
    8443,
    8000,
    8001,
    8081,
    3000,
    5000,
)

_OBJECTIVE_FIND_CVE = {
    "type": "find_cve",
    "minimum_proof": None,
    "description": "Vulnerability Identification Only (Passive Recon + Active Templates)",
    "requires_operator_upgrade": True,
}

_OBJECTIVE_AUTONOMOUS = {
    "type": "autonomous_pentest",
    "strategy": "full_lifecycle",
    "required_hosts": 1,
}


class NaturalLanguageResolution(BaseModel):
    """Outcome of the deterministic natural-language scope resolution."""

    is_natural_language: bool = False
    scope: dict[str, Any] | None = None
    referent: str | None = None
    resolved_host: str | None = None
    resolved_subnets: list[str] = Field(default_factory=list)
    resolved_ports: list[int] = Field(default_factory=list)
    excluded_only: bool = False
    gaps: list[str] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    denied_hosts: list[str] = Field(default_factory=list)
    denied_ports: list[int] = Field(default_factory=list)
    not_treated_as_scope: list[str] = Field(default_factory=list)
    objective: dict[str, Any] | None = None


def find_referent(text: str) -> str | None:
    """Return the referent phrase used by the operator, if any."""
    lowered = text.lower()
    best: tuple[int, str] | None = None
    for phrase in REFERENT_PHRASES:
        index = lowered.find(phrase)
        if index == -1:
            continue
        # Prefer the longest phrase at the earliest position ("this server"
        # wins over a bare "server" style substring elsewhere in the text).
        candidate = (index, phrase)
        if best is None or (candidate[0], -len(candidate[1])) < (best[0], -len(best[1])):
            best = candidate
    return best[1] if best else None


def has_exclusion_intent(text: str) -> bool:
    """True when the operator restricts the assessment to the referent only."""
    lowered = text.lower()
    return any(phrase in lowered for phrase in EXCLUSION_PHRASES)


def looks_like_natural_language(text: str) -> bool:
    """True when the text reads like an operator instruction rather than a document."""
    if find_referent(text) is not None:
        return True
    lowered = text.lower()
    has_verb = any(verb in lowered for verb in AUTHORIZATION_VERBS)
    has_host = bool(
        re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
        or re.search(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b", text)
    )
    return has_verb and not has_host


def parse_host_and_port(value: str) -> tuple[str | None, int | None]:
    """Parse a target value into (host, port) without validating the host.

    Validation stays with the strict validator; this helper only recognises the
    shape of a target so a referent can be bound to it.
    """
    clean = (value or "").strip().rstrip(".,;:!?)")
    if not clean:
        return None, None

    if "://" in clean:
        parsed = urllib.parse.urlsplit(clean)
        host = parsed.hostname
        port: int | None = None
        try:
            port = parsed.port
        except ValueError:
            port = None
        if port is None:
            if parsed.scheme == "https":
                port = 443
            elif parsed.scheme == "http":
                port = 80
        return (host.lower() if host else None), port

    if clean.startswith("[") and "]" in clean:
        host_part, _, remainder = clean.partition("]")
        host = host_part.lstrip("[")
        port = None
        if remainder.startswith(":") and remainder[1:].isdigit():
            port = int(remainder[1:])
        return host.lower(), port

    if clean.count(":") == 1:
        host_part, _, port_part = clean.partition(":")
        if port_part.isdigit():
            return host_part.strip().lower(), int(port_part)
        return clean.lower(), None

    if "/" in clean:
        try:
            network = ipaddress.ip_network(clean, strict=False)
        except ValueError:
            return None, None
        return str(network), None

    return clean.lower(), None


_PORT_LIST_FRAGMENT = r"([0-9]{1,5}(?:\s*(?:,\s*(?:and|or)\b|,|/|-|\band\b|\bor\b)\s*(?:ports?\s*[:#]?\s*)?[0-9]{1,5})*)"

_DENIED_VERBS = r"(?:scan(?:ning)?|touch(?:ing)?|test(?:ing)?|probe|probing|check(?:ing)?|attack(?:ing)?|target(?:ing)?|assess(?:ing)?|hit(?:ting)?|access(?:ing)?)"

_DENIED_PORT_PREFIX_RE = re.compile(
    r"\b(?:do\s+not|don'?t|dont|never|avoid|skip|exclude|excluding|except|without|forbid|prohibit|deny|no)"
    r"(?:\s+(?:" + _DENIED_VERBS + r"\s*(?:or|and|,)?\s*)+)?"
    r"\s+(?:ports?)\s*[:#]?\s*" + _PORT_LIST_FRAGMENT,
    re.IGNORECASE,
)

_DENIED_PORT_SUFFIX_RE = re.compile(
    r"\b(?:ports?)\s*[:#]?\s*" + _PORT_LIST_FRAGMENT +
    r"\s+(?:are|is|should\s+be|must\s+be)?\s*(?:out\s+of\s+scope|excluded|forbidden|denied|prohibited|disallowed|off[\s-]?limits)\b",
    re.IGNORECASE,
)

_DENIED_HOST_PREFIX_RE = re.compile(
    r"\b(?:do\s+not|don'?t|dont|never|avoid|skip|exclude|excluding|except|out\s+of\s+scope)"
    r"(?:\s+(?:touch(?:ing)?|scan(?:ning)?|test(?:ing)?|attack(?:ing)?|target(?:ing)?|assess(?:ing)?))?"
    r"\s*[:#]?\s*((?:(?!\.\s|\n|;).)+)",
    re.IGNORECASE,
)


def extract_denied_ports(text: str) -> list[int]:
    """Return ports explicitly excluded or forbidden by the operator's wording."""
    denied: set[int] = set()
    without_ips = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b", " ", text or "")

    for pattern in (_DENIED_PORT_PREFIX_RE, _DENIED_PORT_SUFFIX_RE):
        for chunk in pattern.findall(without_ips):
            for token in re.findall(r"\b\d{1,5}\b", chunk):
                value = int(token)
                if 1 <= value <= 65535:
                    denied.add(value)

    return sorted(denied)


def extract_denied_hosts(text: str) -> list[str]:
    """Return IP addresses or subnets explicitly excluded by the operator's wording."""
    denied: list[str] = []
    for chunk in _DENIED_HOST_PREFIX_RE.findall(text or ""):
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b", chunk):
            if ip not in denied:
                denied.append(ip)
    return denied


def extract_explicit_ports(text: str) -> list[int]:
    """Return ports the operator stated in their own words (excluding negated ports)."""
    denied = set(extract_denied_ports(text))
    ports: set[int] = set()
    without_ips = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b", " ", text)
    # Strip negated port clauses before extracting allowed port references.
    cleaned = _DENIED_PORT_PREFIX_RE.sub(" ", without_ips)
    cleaned = _DENIED_PORT_SUFFIX_RE.sub(" ", cleaned)

    for chunk in re.findall(
        r"(?:ports?)\s*[:#]?\s*([0-9\s,and\-]+)", cleaned, re.IGNORECASE
    ):
        for token in re.findall(r"\b\d{1,5}\b", chunk):
            value = int(token)
            if 1 <= value <= 65535 and value not in denied:
                ports.add(value)

    for host, port_text in re.findall(
        r"\b((?:\d{1,3}\.){3}\d{1,3}|[a-zA-Z0-9.-]+):(\d{1,5})\b", text
    ):
        value = int(port_text)
        if 1 <= value <= 65535 and value not in denied:
            ports.add(value)

    return sorted(ports)


def infer_objective(text: str) -> dict[str, Any]:
    """Infer the objective the operator described, defaulting to find_cve."""
    lowered = text.lower()
    if any(
        marker in lowered
        for marker in (
            "exploit",
            "pwn",
            "penetrate",
            "compromise",
            "take over",
            "escalate",
            "rce",
            "remote code execution",
            "shell",
        )
    ):
        return dict(_OBJECTIVE_AUTONOMOUS)
    return dict(_OBJECTIVE_FIND_CVE)


def infer_action_categories(text: str) -> list[str]:
    """Map the operator's words onto canonical action categories."""
    lowered = text.lower()
    categories = list(CANONICAL_NL_ACTIONS)

    if re.search(r"\bonly\s+(?:do\s+)?(?:a\s+)?(?:port\s+)?scan\b", lowered) or re.search(
        r"\bonly\s+(?:do\s+)?recon\b", lowered
    ):
        return ["network_recon"]

    if re.search(r"\bonly\s+(?:web\s+)?(?:crawl|content discovery)\b", lowered):
        return ["web_crawl"]

    if re.search(r"\bonly\s+(?:passive|check for known vulnerabilities)\b", lowered):
        return ["passive_vuln_scan"]

    return categories


def resolve_natural_language(
    text: str,
    *,
    target: str | None = None,
    ports: str | list[int] | None = None,
) -> NaturalLanguageResolution:
    """Deterministic natural-language scope resolver.

    Extracts explicit targets, ports, exclusions, and objectives from plain English
    when structured format was not provided.
    """
    clean_text = (text or "").strip()
    if not clean_text and not target:
        return NaturalLanguageResolution(is_natural_language=False)

    referent = find_referent(clean_text)
    has_auth_verb = any(v in clean_text.lower() for v in AUTHORIZATION_VERBS)
    is_nl = referent is not None or has_auth_verb or looks_like_natural_language(clean_text)

    if not target and not (referent is not None or has_auth_verb):
        return NaturalLanguageResolution(is_natural_language=False)

    hosts: list[str] = []
    subnets: list[str] = []
    found_ports: list[int] = []
    notes: list[str] = []
    denied_hosts: list[str] = []
    denied_ports: list[int] = []

    # If explicit target was supplied from form (support multiple comma/space/newline separated)
    if target:
        target_tokens = [tok.strip() for tok in re.split(r"[,;\s\n]+", str(target).strip()) if tok.strip()]
        for t_tok in target_tokens:
            if "/" in t_tok:
                try:
                    net_obj = ipaddress.ip_network(t_tok, strict=False)
                    net_str = str(net_obj)
                    if net_str not in subnets:
                        subnets.append(net_str)
                    continue
                except ValueError:
                    pass
            h, p = parse_host_and_port(t_tok)
            if h and h not in hosts:
                hosts.append(h)
            if p and p not in found_ports:
                found_ports.append(p)

    # Extract CIDR subnets from text
    for subnet_candidate in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b", clean_text):
        try:
            net_obj = ipaddress.ip_network(subnet_candidate, strict=False)
            net_str = str(net_obj)
            if net_str not in subnets:
                subnets.append(net_str)
        except ValueError:
            pass

    # Extract URLs from text
    for u in re.findall(r"https?://[^\s<>\"'`;,]+", clean_text):
        h, p = parse_host_and_port(u)
        if h and h not in hosts:
            hosts.append(h)
        if p and p not in found_ports:
            found_ports.append(p)

    # Extract host:port from text
    for h, p in re.findall(r"\b((?:\d{1,3}\.){3}\d{1,3}|[a-zA-Z0-9.-]+):(\d{1,5})\b", clean_text):
        p_int = int(p)
        if 1 <= p_int <= 65535 and h.lower() not in {"http", "https"}:
            if h.lower() not in hosts:
                hosts.append(h.lower())
            if p_int not in found_ports:
                found_ports.append(p_int)

    # Extract IP addresses (avoiding duplicate network IPs of subnets)
    for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", clean_text):
        # If this IP is a subnet prefix already in subnets, don't treat it as a host
        is_subnet_ip = any(ip == s.split("/")[0] for s in subnets)
        if not is_subnet_ip and ip not in hosts:
            hosts.append(ip)

    # Extract explicit ports from text
    for ep in extract_explicit_ports(clean_text):
        if ep not in found_ports:
            found_ports.append(ep)

    # If form ports supplied
    if ports:
        if isinstance(ports, (list, tuple)):
            for p in ports:
                if isinstance(p, int) and 1 <= p <= 65535 and p not in found_ports:
                    found_ports.append(p)
        elif isinstance(ports, str):
            for token in re.split(r"[,;\s]+", ports):
                if token.isdigit() and 1 <= int(token) <= 65535:
                    val = int(token)
                    if val not in found_ports:
                        found_ports.append(val)

    if not hosts and not subnets:
        return NaturalLanguageResolution(is_natural_language=is_nl)

    # Check for exclusions (hosts/subnets and ports)
    for ip in extract_denied_hosts(clean_text):
        if ip in hosts:
            hosts.remove(ip)
        if ip in subnets:
            subnets.remove(ip)
        if ip not in denied_hosts:
            denied_hosts.append(ip)

    for dp in extract_denied_ports(clean_text):
        if dp in found_ports:
            found_ports.remove(dp)
        if dp not in denied_ports:
            denied_ports.append(dp)

    denied_ports = sorted(set(denied_ports))
    found_ports = [p for p in found_ports if p not in denied_ports]

    effective_ports = (
        sorted(set(found_ports))
        if found_ports
        else [p for p in DEFAULT_NL_PORTS if p not in denied_ports]
    )
    effective_objective = infer_objective(clean_text)
    effective_actions = infer_action_categories(clean_text)

    first_target_label = hosts[0] if hosts else (subnets[0] if subnets else "Scope")
    scope = {
        "schema_version": "1.0",
        "assessment_id": "asm-scope",
        "name": f"Assessment-{first_target_label}",
        "targets": {
            "allowed_hosts": sorted(set(hosts)),
            "allowed_subnets": sorted(set(subnets)),
            "denied_hosts": sorted(set(denied_hosts)),
        },
        "ports": {
            "allowed_ports": effective_ports,
            "denied_ports": denied_ports,
        },
        "actions": {
            "allowed_categories": effective_actions,
        },
        "objective": effective_objective,
    }

    if hosts:
        notes.append(f"Interpreted target host(s) {', '.join(hosts)} from natural language description.")
    if subnets:
        notes.append(f"Interpreted authorized subnet(s) {', '.join(subnets)} from natural language description.")
    if denied_ports:
        notes.append(f"Excluded port(s) {', '.join(str(p) for p in denied_ports)} per operator instruction.")

    return NaturalLanguageResolution(
        is_natural_language=True,
        scope=scope,
        referent=referent,
        resolved_host=hosts[0] if hosts else None,
        resolved_subnets=sorted(set(subnets)),
        resolved_ports=effective_ports,
        notes=notes,
        denied_hosts=sorted(set(denied_hosts)),
        denied_ports=denied_ports,
        objective=effective_objective,
    )
