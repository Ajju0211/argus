"""Least-privilege Docker Engine API client for ARGUS Universal Connectivity.

Communicates with the Docker daemon or a dedicated Docker API proxy (such as
argus-docker-proxy). Strictly validates and constrains requests to network
inspection, network attachment, and container inspection.
"""

from __future__ import annotations

import http.client
import json
import logging
import re
import socket
from typing import Any
import urllib.parse
import urllib.request

logger = logging.getLogger(__name__)

# Strict regex whitelist for permitted Docker API paths (defense-in-depth)
PERMITTED_GET_PATTERNS = [
    re.compile(r"^(/v[0-9\.]+)?/_ping$"),
    re.compile(r"^(/v[0-9\.]+)?/networks$"),
    re.compile(r"^(/v[0-9\.]+)?/networks/[a-zA-Z0-9_.\-]+$"),
    re.compile(r"^(/v[0-9\.]+)?/containers/[a-zA-Z0-9_.\-]+/json$"),
]

PERMITTED_POST_PATTERNS = [
    re.compile(r"^(/v[0-9\.]+)?/networks/[a-zA-Z0-9_.\-]+/connect$"),
    re.compile(r"^(/v[0-9\.]+)?/networks/[a-zA-Z0-9_.\-]+/disconnect$"),
]


class UnixSocketHTTPConnection(http.client.HTTPConnection):
    """HTTPConnection over a local Unix domain socket."""

    def __init__(self, socket_path: str, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.socket_path)


class DockerAPIClient:
    """Client for querying and attaching networks via Docker Engine API."""

    def __init__(self, base_url: str = "") -> None:
        self.base_url = base_url.strip() or "http://docker-proxy:2375"
        self._is_unix = self.base_url.startswith("unix://")
        if self._is_unix:
            self.socket_path = self.base_url[len("unix://") :]
        else:
            self.socket_path = ""

    def _validate_path(self, method: str, path: str) -> None:
        """Enforces application-level API boundary whitelist."""
        clean_path = path.split("?")[0]
        if method == "GET":
            if any(p.match(clean_path) for p in PERMITTED_GET_PATTERNS):
                return
        elif method == "POST":
            if any(p.match(clean_path) for p in PERMITTED_POST_PATTERNS):
                return
        raise PermissionError(
            f"Docker API operation '{method} {clean_path}' violates ARGUS least-privilege security policy."
        )

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        timeout: float = 5.0,
    ) -> tuple[int, Any]:
        """Sends an HTTP request to Docker API and parses JSON response."""
        self._validate_path(method, path)
        data_bytes = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json"}
        if data_bytes is not None:
            headers["Content-Type"] = "application/json"

        if self._is_unix:
            conn = UnixSocketHTTPConnection(self.socket_path, timeout=timeout)
            try:
                conn.request(method, path, body=data_bytes, headers=headers)
                resp = conn.getresponse()
                status = resp.status
                raw_body = resp.read().decode("utf-8")
                try:
                    payload = json.loads(raw_body) if raw_body else None
                except json.JSONDecodeError:
                    payload = raw_body
                return status, payload
            finally:
                conn.close()
        else:
            url = f"{self.base_url.rstrip('/')}{path}"
            req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    raw_body = resp.read().decode("utf-8")
                    try:
                        payload = json.loads(raw_body) if raw_body else None
                    except json.JSONDecodeError:
                        payload = raw_body
                    return resp.status, payload
            except urllib.error.HTTPError as err:
                raw_body = err.read().decode("utf-8")
                try:
                    payload = json.loads(raw_body) if raw_body else None
                except json.JSONDecodeError:
                    payload = raw_body
                return err.code, payload
            except Exception as exc:
                logger.debug("Docker API request failed: %s", exc)
                return 503, str(exc)

    def is_available(self) -> bool:
        """Pings the Docker API endpoint to verify connectivity."""
        try:
            status, _ = self.request("GET", "/_ping", timeout=1.5)
            return status == 200
        except Exception:
            return False

    def inspect_container(self, container_name_or_id: str) -> dict[str, Any] | None:
        """Inspects an authorized container. Returns None if container does not exist."""
        clean_name = container_name_or_id.strip()
        if not clean_name:
            return None
        status, data = self.request("GET", f"/containers/{clean_name}/json")
        if status == 200 and isinstance(data, dict):
            return data
        return None

    def list_networks(self) -> list[dict[str, Any]]:
        """Lists available Docker networks."""
        status, data = self.request("GET", "/networks")
        if status == 200 and isinstance(data, list):
            return data
        return []

    def inspect_network(self, network_id: str) -> dict[str, Any] | None:
        """Inspects a Docker network."""
        status, data = self.request("GET", f"/networks/{network_id.strip()}")
        if status == 200 and isinstance(data, dict):
            return data
        return None

    def connect_container(self, network_id: str, container_name: str) -> bool:
        """Connects a container to a Docker network."""
        payload = {"Container": container_name.strip()}
        status, resp = self.request("POST", f"/networks/{network_id.strip()}/connect", body=payload)
        # 200 OK or 201 Created or 204 No Content
        if status in (200, 201, 204):
            return True
        # 409 or 500 often returned if container is already connected
        if isinstance(resp, dict) and "already exists in network" in str(resp.get("message", "")).lower():
            return True
        logger.warning(
            "Failed to connect container '%s' to network '%s' (status=%s): %s",
            container_name, network_id, status, resp,
        )
        return False

    def disconnect_container(self, network_id: str, container_name: str) -> bool:
        """Disconnects a container from a Docker network."""
        payload = {"Container": container_name.strip(), "Force": True}
        status, resp = self.request("POST", f"/networks/{network_id.strip()}/disconnect", body=payload)
        return status in (200, 201, 204)

