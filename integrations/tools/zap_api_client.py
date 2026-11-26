"""OWASP ZAP HTTP Daemon API Client for ARGUS (D-03, LE-04).

Interacts with the OWASP ZAP daemon sidecar over the container network
to perform web crawling (spider), passive security scanning, and alert retrieval.
"""

from datetime import UTC, datetime
import logging
from typing import Any
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)


class ZapApiError(Exception):
    """Raised when an interaction with the OWASP ZAP API fails."""


class ZapApiClient:
    """Client for OWASP ZAP REST API."""

    def __init__(
        self,
        base_url: str = "http://localhost:8081",
        api_key: str = "",
        timeout: float = 15.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def _get(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """Executes a GET request against the ZAP REST API."""
        url = f"{self.base_url}{path}"
        all_params = dict(params or {})
        if self.api_key and "apikey" not in all_params:
            all_params["apikey"] = self.api_key

        try:
            with httpx.Client(timeout=timeout or self.timeout) as client:
                resp = client.get(url, params=all_params)
                resp.raise_for_status()
                return resp.json()
        except httpx.HTTPError as err:
            raise ZapApiError(f"ZAP API request failed for {path}: {err}") from err
        except Exception as err:
            raise ZapApiError(f"Unexpected error communicating with ZAP at {url}: {err}") from err

    def check_health(self) -> tuple[bool, str]:
        """Checks if the ZAP daemon is running and reachable."""
        try:
            data = self._get("/JSON/core/view/version/", timeout=3.0)
            version = data.get("version", "unknown")
            return True, f"ZAP {version} daemon is healthy"
        except Exception as err:
            return False, f"ZAP daemon unreachable at {self.base_url}: {err}"

    def get_version(self) -> str | None:
        """Returns the ZAP version string or None if unavailable."""
        try:
            data = self._get("/JSON/core/view/version/", timeout=3.0)
            return data.get("version")
        except Exception:
            return None

    def spider(self, target_url: str, max_children: int = 10) -> str:
        """Starts a spider scan for target_url and returns the scan ID."""
        data = self._get(
            "/JSON/spider/action/scan/",
            {"url": target_url, "maxChildren": max_children, "recurse": "true"},
        )
        scan_id = str(data.get("scan", "0"))
        return scan_id

    def spider_status(self, scan_id: str) -> int:
        """Checks spider scan completion percentage (0-100)."""
        data = self._get("/JSON/spider/view/status/", {"scanId": scan_id})
        try:
            return int(data.get("status", 100))
        except (ValueError, TypeError):
            return 100

    def wait_for_spider(
        self,
        scan_id: str,
        max_wait_seconds: int = 30,
        poll_interval: float = 0.5,
    ) -> bool:
        """Polls spider status until complete or max_wait_seconds reached."""
        import time

        start_time = time.monotonic()
        while time.monotonic() - start_time < max_wait_seconds:
            status = self.spider_status(scan_id)
            if status >= 100:
                return True
            time.sleep(poll_interval)
        return False

    def passive_scan_records_to_wait(self) -> int:
        """Returns the count of remaining passive scan records in queue."""
        data = self._get("/JSON/pscan/view/recordsToWait/")
        try:
            return int(data.get("recordsToWait", 0))
        except (ValueError, TypeError):
            return 0

    def wait_for_passive_scan(
        self,
        max_wait_seconds: int = 20,
        poll_interval: float = 0.5,
    ) -> bool:
        """Waits until passive scan queue is empty or max_wait_seconds reached."""
        import time

        start_time = time.monotonic()
        while time.monotonic() - start_time < max_wait_seconds:
            records = self.passive_scan_records_to_wait()
            if records <= 0:
                return True
            time.sleep(poll_interval)
        return False

    def get_alerts(
        self,
        baseurl: str | None = None,
        start: int = 0,
        count: int = 200,
    ) -> list[dict[str, Any]]:
        """Retrieves alerts from ZAP filtered by baseurl."""
        params: dict[str, Any] = {"start": start, "count": count}
        if baseurl:
            params["baseurl"] = baseurl
        data = self._get("/JSON/alert/view/alerts/", params)
        alerts = data.get("alerts", [])
        return alerts if isinstance(alerts, list) else []

    def generate_report_json(self, target_url: str) -> dict[str, Any]:
        """Compiles ZAP alerts into normalized JSON report structure matching ZapAdapter.parse_output."""
        version = self.get_version() or "2.15.0"
        alerts = self.get_alerts(baseurl=target_url)
        parsed = urlparse(target_url)
        host = parsed.hostname or target_url
        port = str(parsed.port or (443 if parsed.scheme == "https" else 80))

        return {
            "@version": version,
            "@generated": datetime.now(UTC).isoformat(),
            "site": [
                {
                    "@name": target_url,
                    "@host": host,
                    "@port": port,
                    "@ssl": "true" if parsed.scheme == "https" else "false",
                    "alerts": alerts,
                }
            ],
        }

