"""FFUF Web Fuzzing and Content Discovery Adapter for ARGUS (D-01, TR-04).

Executes safe, rate-limited content discovery against web endpoints using a strictly
pinned wordlist and deterministic status code filtering.
"""

import json
import logging
import shutil
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from pydantic import ValidationError, model_validator

from integrations.tools.base import (
    BaseToolArgs,
    NormalizedObservation,
    ToolAdapter,
    prefer_http_url,
)
from packages.contracts.tools import (
    ToolCapability,
    ToolManifest,
    ToolPermission,
)

logger = logging.getLogger(__name__)


def get_pinned_wordlist_path(custom_path: str | Path | None = None) -> Path:
    """Returns the resolved path to the fixed pinned wordlist (TR-04)."""
    candidates = [
        Path("/usr/share/wordlists/dirb/common.txt"),
        Path("/app/wordlists/common.txt"),
        Path(__file__).resolve().parent.parent.parent
        / "infrastructure"
        / "docker"
        / "lab"
        / "wordlists"
        / "common.txt",
    ]
    for c in candidates:
        if c.exists() and c.is_file():
            return c
    # Default fallback
    return candidates[-1]


class FfufArgs(BaseToolArgs):
    """Schema for FFUF content discovery execution arguments (X-04, TR-04)."""

    target: str | None = None
    target_url: str | None = None
    extensions: str | None = None

    @model_validator(mode="before")
    @classmethod
    def normalize_keys(cls, data: Any) -> Any:
        if isinstance(data, dict):
            d = dict(data)
            if "wordlist" in d:
                raise ValueError("Custom wordlist is disallowed; FFUF uses a strictly pinned wordlist (TR-04)")
            if "url" in d and "target" not in d and "target_url" not in d:
                d["target"] = d["url"]
            return d
        return data

    @model_validator(mode="after")
    def validate_ffuf_params(self) -> "FfufArgs":
        target = prefer_http_url(self.target, self.target_url) or ""
        if not target:
            raise ValueError("Target URL must not be empty")

        if any(c in target for c in [";", "&", "|", "`", "$", "(", ")", "\n", "\r", " "]):
            raise ValueError(f"Dangerous characters in target '{target}'")

        if not target.startswith(("http://", "https://")):
            raise ValueError(f"Target must use http:// or https:// scheme, got: '{target}'")

        return self


class FfufAdapter(ToolAdapter):
    """Adapter for FFUF web fuzzer with strictly pinned wordlists (TR-04)."""

    def __init__(self, wordlist_path: Path | str | None = None) -> None:
        if wordlist_path:
            self._wordlist = Path(wordlist_path)
        else:
            self._wordlist = get_pinned_wordlist_path()

    @property
    def wordlist_path(self) -> Path:
        return self._wordlist

    @property
    def args_schema(self) -> type[FfufArgs]:
        return FfufArgs

    @property
    def tool_name(self) -> str:
        return "ffuf"

    @property
    def capabilities(self) -> list[str]:
        return ["content_discovery"]

    @property
    def categories(self) -> list[str]:
        return ["content_discovery", "web_crawl"]

    @property
    def risk_level(self) -> str:
        return "MEDIUM"

    @property
    def manifest(self) -> ToolManifest:
        return ToolManifest(
            name="ffuf",
            version="2.1.0",
            description="Fast web fuzzer for directory and content discovery",
            capabilities=[
                ToolCapability(
                    id="content_discovery",
                    description="Discovers hidden endpoints, admin routes, and files using pinned wordlists",
                    observation_types=["content_discovered"],
                    action_categories=["content_discovery", "web_crawl"],
                    requires_active_verification=False,
                )
            ],
            inputs_schema=self.args_schema.model_json_schema(),
            permissions=ToolPermission(
                network_egress=True,
                filesystem_read=[str(self._wordlist)],
                filesystem_write=[],
                service_access=[],
                handles_secrets=False,
            ),
            limitations=[
                "Wordlist is strictly pinned to authorized common routes",
                "Rate limited to max 20 req/s to prevent denial of service",
            ],
            risk_level="MEDIUM",
            cost="MEDIUM",
            requires_confirmation=False,
            docs_url=None,
            availability_check="binary:ffuf",
        )

    def check_availability(self) -> tuple[bool, str]:
        """Checks if ffuf binary is on PATH and pinned wordlist exists (TR-02, TR-04)."""
        bin_path = shutil.which("ffuf")
        if not bin_path:
            return False, "ffuf binary not found on PATH"

        if not self._wordlist.exists() or not self._wordlist.is_file():
            return False, f"Pinned wordlist '{self._wordlist}' not found"

        return True, "ffuf binary and pinned wordlist are available"

    def validate_args(self, args: dict[str, Any]) -> bool:
        try:
            FfufArgs.model_validate(args)
            return True
        except (ValidationError, ValueError):
            return False

    def build_command(self, args: dict[str, Any]) -> list[str]:
        """Builds safe argv array for FFUF execution without shell invocation (TR-04)."""
        if not self.validate_args(args):
            raise ValueError(f"Invalid arguments for ffuf: {args}")

        parsed = FfufArgs.model_validate(args)
        target = (prefer_http_url(parsed.target, parsed.target_url) or "").rstrip("/")
        fuzz_url = f"{target}/FUZZ"

        cmd = [
            "ffuf",
            "-u",
            fuzz_url,
            "-w",
            str(self._wordlist),
            "-t",
            "10",
            "-rate",
            "20",
            "-recursion",
            "false",
            "-mc",
            "200,204,301,302,401,403",
            "-of",
            "json",
            "-s",
        ]

        if parsed.extensions:
            cmd.extend(["-e", parsed.extensions])

        return cmd

    def parse_output(self, raw_output: str, evidence_id: str) -> list[NormalizedObservation]:
        """Parses FFUF JSON output into normalized content_discovered observations."""
        observations: list[NormalizedObservation] = []
        clean = raw_output.strip()
        if not clean:
            return observations

        try:
            data = json.loads(clean)
        except json.JSONDecodeError:
            # Try parsing line-by-line JSON
            for line in clean.splitlines():
                if line.startswith("{"):
                    try:
                        record = json.loads(line)
                        url = record.get("url", "")
                        status = record.get("status", 200)
                        parsed = urlparse(url)
                        observations.append(
                            NormalizedObservation(
                                tool=self.tool_name,
                                target=parsed.hostname or url,
                                observation_type="content_discovered",
                                data={"url": url, "status_code": status, "length": record.get("length", 0)},
                                severity_hint="INFO",
                                raw_evidence_id=evidence_id,
                            )
                        )
                    except json.JSONDecodeError:
                        pass
            return observations

        results = data.get("results", [])
        for res in results:
            url = res.get("url", "")
            status = res.get("status", 200)
            parsed = urlparse(url)
            observations.append(
                NormalizedObservation(
                    tool=self.tool_name,
                    target=parsed.hostname or url,
                    observation_type="content_discovered",
                    data={
                        "url": url,
                        "status_code": status,
                        "length": res.get("length", 0),
                        "words": res.get("words", 0),
                    },
                    severity_hint="INFO",
                    raw_evidence_id=evidence_id,
                )
            )

        return observations

