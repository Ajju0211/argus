"""OWASP ZAP Security Adapter for ARGUS (D-03, LE-04).

Executes web crawling and passive security scans via the OWASP ZAP daemon sidecar API
and parses structured JSON reports into normalized vulnerability and configuration candidate observations.
"""

import json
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
from integrations.tools.zap_api_client import ZapApiClient


class ZapArgs(BaseToolArgs):
    """Strict schema for OWASP ZAP execution arguments (X-04)."""

    target: str | None = None
    target_url: str | None = None
    report_path: str | None = None
    max_crawl_minutes: int = 5

    @model_validator(mode="before")
    @classmethod
    def normalize_zap_keys(cls, data: Any) -> Any:
        if isinstance(data, dict):
            d = dict(data)
            if "url" in d and "target" not in d and "target_url" not in d:
                d["target"] = d["url"]
            return d
        return data

    @model_validator(mode="after")
    def validate_zap_params(self) -> "ZapArgs":
        target = prefer_http_url(self.target, self.target_url) or ""
        if not target:
            raise ValueError("Target URL must not be empty")

        if any(c in target for c in [";", "&", "|", "`", "$", "(", ")", "\n", "\r", " "]):
            raise ValueError(f"Dangerous characters in target '{target}'")

        if not target.startswith(("http://", "https://")):
            raise ValueError("Target must use http:// or https:// scheme")

        if self.report_path:
            p = str(self.report_path)
            if any(c in p for c in [";", "&", "|", "`", "$", "(", ")", "\n", "\r", " "]):
                raise ValueError(f"Dangerous characters in report path '{p}'")

        if not (1 <= self.max_crawl_minutes <= 60):
            raise ValueError("max_crawl_minutes must be between 1 and 60")

        return self


class ZapAdapter(ToolAdapter):
    """Adapter for OWASP ZAP Web Application Security Scanner using Daemon API (D-03, LE-04)."""

    def __init__(
        self,
        client: ZapApiClient | None = None,
        api_url: str | None = None,
        api_key: str | None = None,
    ) -> None:
        if client is not None:
            self._client = client
        else:
            settings = get_settings()
            url = api_url or settings.ZAP_API_URL
            key = api_key or settings.ZAP_API_KEY
            self._client = ZapApiClient(base_url=url, api_key=key)

    @property
    def client(self) -> ZapApiClient:
        return self._client

    @property
    def args_schema(self) -> type[ZapArgs]:
        return ZapArgs

    @property
    def tool_name(self) -> str:
        return "zap"

    @property
    def capabilities(self) -> list[str]:
        return ["web_crawl", "passive_vuln_scan", "header_audit"]

    @property
    def categories(self) -> list[str]:
        return ["web_crawl", "passive_vuln_scan"]

    @property
    def risk_level(self) -> str:
        return "LOW"

    def check_availability(self) -> tuple[bool, str]:
        """Verifies if OWASP ZAP daemon sidecar is running and responding (LE-03, LE-04)."""
        return self._client.check_health()

    def get_execution_metadata(self, args: dict[str, Any]) -> dict[str, Any]:
        """Provides ZAP version and API endpoint metadata for EvidenceVault artifact provenance (LE-04)."""
        return {
            "zap_version": self._client.get_version() or "unknown",
            "zap_api_url": self._client.base_url,
        }

    def validate_args(self, args: dict[str, Any]) -> bool:
        """Validates target URL and parameters for ZAP scan against schema (X-04)."""
        try:
            ZapArgs.model_validate(args)
            return True
        except (ValidationError, ValueError):
            return False

    def execute(self, args: dict[str, Any]) -> tuple[int, str, str]:
        """Executes real web crawl and passive vulnerability scanning via ZAP daemon API (D-03, LE-04)."""
        if not self.validate_args(args):
            return 1, "", f"Invalid or dangerous arguments for ZAP: {args}"

        is_avail, reason = self.check_availability()
        if not is_avail:
            return 127, "", f"ZAP daemon unavailable: {reason}"

        parsed = ZapArgs.model_validate(args)
        target_url = prefer_http_url(parsed.target, parsed.target_url) or ""

        try:
            scan_id = self._client.spider(
                target_url=target_url,
                max_children=min(parsed.max_crawl_minutes * 10, 50),
            )
            # Wait for spider crawl to finish
            self._client.wait_for_spider(
                scan_id=scan_id,
                max_wait_seconds=min(parsed.max_crawl_minutes * 60, 30),
            )
            # Allow passive scanner to process spidered records
            self._client.wait_for_passive_scan(max_wait_seconds=15)

            report = self._client.generate_report_json(target_url=target_url)
            return 0, json.dumps(report), ""
        except Exception as err:
            return 1, "", f"ZAP execution error: {err}"

    def build_command(self, args: dict[str, Any]) -> list[str]:
        """Builds safe command representation for ZAP execution (X-02, X-04)."""
        if not self.validate_args(args):
            raise ValueError(f"Invalid or dangerous arguments for ZAP: {args}")

        parsed = ZapArgs.model_validate(args)
        target = prefer_http_url(parsed.target, parsed.target_url) or ""
        report_file = parsed.report_path or "report.json"

        return [
            "zap",
            "--api",
            self._client.base_url,
            "-t",
            target,
            "-J",
            report_file,
            "-m",
            str(parsed.max_crawl_minutes),
        ]

    def collect_report_to_vault(
        self,
        report_path: Path | str,
        vault: Any,
        assessment_id: str,
        target: str = "",
        cleanup: bool = True,
    ) -> tuple[str, list[NormalizedObservation]]:
        """Reads ZAP JSON report from filesystem, stores directly into vault, and parses observations (X-02).

        Guarantees deterministic cleanup of local temporary report files in finally block.
        """
        path_obj = Path(report_path)
        if not path_obj.exists():
            raise FileNotFoundError(f"ZAP report file not found at: {path_obj}")

        try:
            content = path_obj.read_text(encoding="utf-8")
            cmd = (
                f"zap --api {self._client.base_url} -t {target} -J {path_obj.name}"
                if target
                else f"zap --api {self._client.base_url} -J {path_obj.name}"
            )
            artifact = vault.store_artifact(
                assessment_id=assessment_id,
                tool_name=self.tool_name,
                raw_content=content,
                cmd=cmd,
                metadata={"source_file": str(path_obj)},
            )
            observations = self.parse_output(content, evidence_id=artifact.evidence_id)
            return artifact.evidence_id, observations
        finally:
            if cleanup and path_obj.exists():
                try:
                    path_obj.unlink()
                except OSError:
                    pass

    def parse_output(self, raw_output: str, evidence_id: str) -> list[NormalizedObservation]:
        """Parses ZAP JSON report format into normalized observations."""
        observations: list[NormalizedObservation] = []
        clean_json = raw_output.strip()

        if not clean_json:
            return observations

        try:
            report = json.loads(clean_json)
        except json.JSONDecodeError:
            return observations

        # Map ZAP riskdesc / riskcode to standard severity levels
        risk_map = {
            "3": "HIGH",
            "2": "MEDIUM",
            "1": "LOW",
            "0": "INFO",
        }

        sites = report.get("site", [])
        if isinstance(sites, dict):
            sites = [sites]

        for site in sites:
            site_name = site.get("@name", "unknown")
            alerts = site.get("alerts", [])

            for alert in alerts:
                riskcode = str(alert.get("riskcode", "0"))
                riskdesc = alert.get("riskdesc", "")

                # Derive severity from riskdesc (format: "Risk (Confidence)") or fallback to riskcode
                clean_risk = riskdesc.split("(")[0].strip().upper()
                if clean_risk in ["HIGH", "MEDIUM", "LOW", "INFO", "INFORMATIONAL"]:
                    severity = "INFO" if clean_risk == "INFORMATIONAL" else clean_risk
                else:
                    severity = risk_map.get(riskcode, "INFO")

                name = alert.get("name", alert.get("alert", "ZAP Finding"))
                desc = alert.get("desc", "")
                solution = alert.get("solution", "")
                cweid = str(alert.get("cweid", "")).strip()
                wascid = str(alert.get("wascid", "")).strip()
                reference = alert.get("reference", "")
                instances = alert.get("instances", [])

                observations.append(
                    NormalizedObservation(
                        tool=self.tool_name,
                        target=site_name,
                        observation_type="vuln_candidate",
                        data={
                            "name": name,
                            "plugin_id": alert.get("pluginid"),
                            "description": desc,
                            "solution": solution,
                            "cwe_id": cweid,
                            "wasc_id": wascid,
                            "reference": reference,
                            "risk_desc": riskdesc,
                            "instance_count": len(instances),
                        },
                        severity_hint=severity,
                        raw_evidence_id=evidence_id,
                    )
                )

        return observations
