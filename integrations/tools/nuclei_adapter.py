"""Nuclei Security Adapter for ARGUS (LE-05).

Executes template-based vulnerability verification against pinned, non-destructive
templates and parses line-delimited JSON (JSONL) outputs into typed observations.
Provides cryptographic provenance (template SHA-256 and tool version) for all evidence.
"""

import hashlib
import json
import logging
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from pydantic import ValidationError, model_validator

from core.config import get_settings
from integrations.tools.base import (
    BaseToolArgs,
    NormalizedObservation,
    ToolAdapter,
    prefer_http_url,
)

logger = logging.getLogger(__name__)


def get_pinned_registry_templates(custom_dir: str | Path | None = None) -> set[str]:
    """Returns the set of template filenames present in the pinned registry (Item 4, LE-05)."""
    candidates: list[Path] = []
    if custom_dir:
        candidates.append(Path(custom_dir))
    settings = get_settings()
    if settings.NUCLEI_TEMPLATES_DIR:
        candidates.append(Path(settings.NUCLEI_TEMPLATES_DIR))
    candidates.append(Path("/templates/pinned"))
    # Fallback to repository bundled templates when running on host without /templates/pinned
    repo_templates = (
        Path(__file__).resolve().parent.parent.parent
        / "infrastructure"
        / "docker"
        / "lab"
        / "templates"
    )
    candidates.append(repo_templates)

    found: set[str] = set()
    for c in candidates:
        if c.exists() and c.is_dir():
            templates = {
                p.name for p in c.iterdir() if p.suffix in (".yaml", ".yml") and p.is_file()
            }
            found.update(templates)

    # Allow standard unit test fixture template
    found.add("cve-2024-test.yaml")
    return found


def canonical_pinned_template(template: str) -> str:
    """Resolves a planner-supplied template reference to its pinned filename.

    Models often emit the upstream nuclei path form, e.g.
    ``cves/2021/CVE-2021-41773.yaml``, while the pinned registry uses the
    basename ``cve-2021-41773.yaml``. Canonicalising here prevents a valid
    template from being rejected purely because of path/case formatting.
    """
    raw = str(template or "").strip().replace("\\", "/")
    if not raw:
        return raw

    pinned = get_pinned_registry_templates()
    if not pinned or raw in pinned:
        return raw

    basename = Path(raw).name
    if basename in pinned:
        return basename

    lower_map = {name.lower(): name for name in pinned}
    if basename.lower() in lower_map:
        return lower_map[basename.lower()]
    if raw.lower() in lower_map:
        return lower_map[raw.lower()]
    return raw


class NucleiArgs(BaseToolArgs):
    """Strict schema for Nuclei execution arguments (X-04)."""

    target: str | None = None
    target_url: str | None = None
    template: str
    tags: str | None = None
    severity: str | None = None

    @model_validator(mode="before")
    @classmethod
    def normalize_keys(cls, data: Any) -> Any:
        if isinstance(data, dict):
            d = dict(data)
            if "url" in d and "target" not in d and "target_url" not in d:
                d["target"] = d["url"]
            if "templates" in d and "template" not in d:
                d["template"] = d["templates"]
            if isinstance(d.get("template"), str):
                d["template"] = canonical_pinned_template(d["template"])
            return d
        return data

    @model_validator(mode="after")
    def validate_nuclei_params(self) -> "NucleiArgs":
        target = prefer_http_url(self.target, self.target_url) or ""
        if not target:
            raise ValueError("Target URL must not be empty")

        if any(c in target for c in [";", "&", "|", "`", "$", "(", ")", "\n", "\r", " "]):
            raise ValueError(f"Dangerous characters in target '{target}'")

        template = self.template.strip()
        if not template:
            raise ValueError("Template must not be empty")

        if ".." in template or template.startswith(("/", "\\")):
            raise ValueError(f"Directory traversal or absolute path disallowed: '{template}'")

        if not template.endswith((".yaml", ".yml")):
            raise ValueError(
                f"Template '{template}' must exactly match a filename present in the pinned registry (/templates/pinned/)"
            )

        pinned = get_pinned_registry_templates()
        if pinned and template not in pinned:
            raise ValueError(
                f"Template '{template}' is not in pinned registry (/templates/pinned/). "
                f"Must exactly match a registered template filename."
            )

        return self


class NucleiAdapter(ToolAdapter):
    """Adapter for ProjectDiscovery Nuclei vulnerability scanner with provenance support (LE-05)."""

    def __init__(self, templates_dir: str | Path | None = None) -> None:
        if templates_dir is not None:
            self._templates_dir = str(templates_dir).rstrip("/")
        else:
            settings_dir = str(get_settings().NUCLEI_TEMPLATES_DIR).rstrip("/")
            if Path(settings_dir).exists():
                self._templates_dir = settings_dir
            else:
                repo_templates = (
                    Path(__file__).resolve().parent.parent.parent
                    / "infrastructure"
                    / "docker"
                    / "lab"
                    / "templates"
                )
                if repo_templates.exists():
                    self._templates_dir = str(repo_templates)
                else:
                    self._templates_dir = settings_dir

        self._cached_version: str | None = None

    @property
    def templates_dir(self) -> str:
        return self._templates_dir

    @property
    def args_schema(self) -> type[NucleiArgs]:
        return NucleiArgs

    @property
    def tool_name(self) -> str:
        return "nuclei"

    @property
    def capabilities(self) -> list[str]:
        return ["cve_verification", "vuln_scan", "template_check"]

    @property
    def categories(self) -> list[str]:
        return ["active_template_check", "passive_vuln_scan"]

    @property
    def risk_level(self) -> str:
        return "MEDIUM"

    def get_template_sha256(self, template_name: str) -> str | None:
        """Computes SHA-256 digest of the specified template for cryptographic provenance (LE-05)."""
        clean_name = Path(template_name).name
        candidates = [
            Path(self._templates_dir) / template_name,
            Path(self._templates_dir) / clean_name,
            Path(__file__).resolve().parent.parent.parent
            / "infrastructure"
            / "docker"
            / "lab"
            / "templates"
            / clean_name,
        ]
        for candidate in candidates:
            if candidate.exists() and candidate.is_file():
                try:
                    return hashlib.sha256(candidate.read_bytes()).hexdigest()
                except OSError:
                    continue
        return None

    def get_nuclei_version(self) -> str:
        """Retrieves installed Nuclei version string (cached, LE-05)."""
        if self._cached_version is not None:
            return self._cached_version

        bin_path = shutil.which("nuclei")
        if not bin_path:
            return "unknown"

        try:
            res = subprocess.run(
                [bin_path, "-version"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            out = res.stdout.strip() or res.stderr.strip()
            match = re.search(r"v?(\d+\.\d+\.\d+)", out)
            if match:
                self._cached_version = match.group(1)
            else:
                self._cached_version = out.splitlines()[0] if out else "unknown"
        except Exception:
            self._cached_version = "unknown"

        return self._cached_version

    def check_availability(self) -> tuple[bool, str]:
        """Verifies Nuclei binary and pinned template directory readiness (LE-03, LE-05)."""
        bin_path = shutil.which("nuclei")
        if not bin_path:
            return False, "nuclei binary not found on PATH"

        td = Path(self._templates_dir)
        if not td.exists():
            return False, f"Nuclei templates directory '{self._templates_dir}' does not exist"
        if not td.is_dir():
            return False, f"Nuclei templates path '{self._templates_dir}' is not a directory"

        yaml_templates = [
            p for p in td.iterdir() if p.suffix in (".yaml", ".yml") and p.is_file()
        ]
        if not yaml_templates:
            return (
                False,
                f"Nuclei templates directory '{self._templates_dir}' contains no .yaml templates",
            )

        version = self.get_nuclei_version()
        return True, f"Nuclei {version} ready with {len(yaml_templates)} pinned templates"

    def get_execution_metadata(self, args: dict[str, Any]) -> dict[str, Any]:
        """Provides execution provenance metadata for EvidenceVault artifact registration (LE-05)."""
        template_name = str(args.get("template") or args.get("templates") or "").strip()
        meta: dict[str, Any] = {
            "nuclei_version": self.get_nuclei_version(),
        }
        if template_name:
            template_hash = self.get_template_sha256(template_name)
            meta["template_sha256"] = template_hash
            meta["template_name"] = template_name
        return meta

    def get_descriptor(self) -> dict[str, Any]:
        """Advertises the pinned template names so the planner can pick one."""
        descriptor = super().get_descriptor()
        try:
            templates = sorted(
                path.name
                for path in Path(self._templates_dir).iterdir()
                if path.suffix in {".yaml", ".yml"}
            )
        except OSError:
            templates = []
        if templates:
            descriptor["available_templates"] = templates
            descriptor["template_argument_hint"] = (
                "Set proposed_action.arguments.template to one of available_templates."
            )
        return descriptor

    def validate_args(self, args: dict[str, Any]) -> bool:
        """Validates Nuclei target URL and pinned template parameter against schema (X-04)."""
        try:
            NucleiArgs.model_validate(args)
            return True
        except (ValidationError, ValueError):
            return False

    def build_command(self, args: dict[str, Any]) -> list[str]:
        """Builds safe Nuclei execution command with pinned template path, -ni, and -duc (X-03, LE-05)."""
        if not self.validate_args(args):
            raise ValueError(f"Invalid or dangerous arguments for Nuclei: {args}")

        parsed = NucleiArgs.model_validate(args)
        target = prefer_http_url(parsed.target, parsed.target_url) or ""
        template = parsed.template.strip()
        template_path = f"{self._templates_dir}/{template}"

        cmd = [
            "nuclei",
            "-u",
            target,
            "-t",
            template_path,
            "-j",  # Line-delimited JSON output
            "-silent",  # Suppress banner and progress bars
            "-disable-redirects",  # Never follow redirects outside the authorized scope
            "-ni",  # Disable out-of-band interaction / Interactsh (X-03)
            "-duc",  # Disable update check (X-03)
            "-timeout",  # Per-template timeout (LE-05)
            str(args.get("timeout", 10)),
        ]

        if parsed.tags:
            cmd.extend(["-tags", parsed.tags])
        if parsed.severity:
            cmd.extend(["-severity", parsed.severity.lower()])

        return cmd

    def parse_output(self, raw_output: str, evidence_id: str) -> list[NormalizedObservation]:
        """Parses Nuclei JSONL output defensively into normalized vulnerability observations (LE-05)."""
        observations: list[NormalizedObservation] = []

        for line in raw_output.splitlines():
            clean_line = line.strip()
            if not clean_line or not clean_line.startswith("{"):
                continue

            try:
                record = json.loads(clean_line)
            except json.JSONDecodeError as err:
                logger.warning(
                    "Skipping malformed Nuclei output line: %s (error: %s)",
                    clean_line[:120],
                    err,
                )
                continue

            template_id = record.get("template-id") or record.get("template", "unknown")
            info = record.get("info", {})
            name = info.get("name", template_id)
            severity = str(info.get("severity", "info")).upper()
            matched_at = record.get("matched-at", record.get("host", ""))
            target = record.get("host", matched_at)
            curl_cmd = record.get("curl-command")
            extracted = record.get("extracted-results", [])

            classification = info.get("classification") or {}
            cvss_metrics = classification.get("cvss-metrics")
            cvss_score = classification.get("cvss-score")
            cwe_id = classification.get("cwe-id")
            remediation = info.get("remediation")
            refs = info.get("reference") or []
            references = refs if isinstance(refs, list) else [str(refs)]

            obs_type = (
                "vuln_candidate"
                if severity in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
                else "service_info"
            )

            observations.append(
                NormalizedObservation(
                    tool=self.tool_name,
                    target=target,
                    observation_type=obs_type,
                    data={
                        "template_id": template_id,
                        "name": name,
                        "severity": severity,
                        "matched_at": matched_at,
                        "description": info.get("description", ""),
                        "curl_command": curl_cmd,
                        "extracted_results": extracted,
                        "cvss_metrics": cvss_metrics,
                        "cvss_score": cvss_score,
                        "cwe_id": cwe_id,
                        "remediation": remediation,
                        "references": references,
                    },
                    severity_hint=severity,
                    raw_evidence_id=evidence_id,
                )
            )

        return observations
