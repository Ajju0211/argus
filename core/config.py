"""Global Configuration and Settings Management for ARGUS.

Follows backend-patterns and 12-Factor App design:
- Configuration is loaded from environment variables and optional .env file.
- Single source of truth for global constants, feature flags, limits, and paths.
- Zero hardcoded secrets with strict typing via pydantic-settings.
"""

from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from pydantic import AliasChoices, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Immutable application-wide settings and feature flags."""

    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", env_prefix="ARGUS_", extra="ignore", frozen=True
    )

    # -------------------------------------------------------------
    # Environment & Logging
    # -------------------------------------------------------------
    ENV: str = Field(default="development", description="development | test | production")
    LOG_LEVEL: str = Field(default="INFO", description="DEBUG | INFO | WARNING | ERROR")
    API_KEY: str = Field(
        default="", description="Operator API key for API endpoint authentication (SEC-05)"
    )
    CORS_ORIGINS: list[str] = Field(
        default_factory=lambda: ["http://localhost:3000", "http://127.0.0.1:3000"],
        description="Allowed browser origins for the API (JSON list in ARGUS_CORS_ORIGINS)",
    )

    # -------------------------------------------------------------
    # Storage & Persistence Paths
    # -------------------------------------------------------------
    BASE_DIR: Path = Field(
        default_factory=lambda: Path(__file__).resolve().parent.parent,
        description="Root project path",
    )
    ARTIFACTS_DIR: Path = Field(
        default=Path("./artifacts"), description="Local directory for raw cryptographic tool logs"
    )
    DB_PATH: Path = Field(
        default=Path("./argus.db"),
        description="SQLite database path used by the FastAPI assessment store",
    )
    DATABASE_URL: str = Field(
        default="sqlite+aiosqlite:///argus.db",
        description="Database connection URL for FastAPI and SQLite persistence",
    )

    # -------------------------------------------------------------
    # Execution Budgets & Timeouts
    # -------------------------------------------------------------
    DEFAULT_MAX_DURATION_SECONDS: int = Field(default=1800, ge=60, le=7200)
    DEFAULT_MAX_ITERATIONS: int = Field(default=20, ge=1, le=100)
    DEFAULT_MAX_MODEL_CALLS: int = Field(default=40, ge=1, le=200)
    DEFAULT_MAX_CONCURRENCY: int = Field(default=2, ge=1, le=10)
    DEFAULT_TOOL_TIMEOUT_SECONDS: int = Field(default=120, ge=5, le=600)
    MAX_CONSECUTIVE_FAILURES: int = Field(default=3, ge=1, le=10)

    # -------------------------------------------------------------
    # Sponsor Gateway: Maxim AI Bifrost (Self-Hosted Open-Source)
    # -------------------------------------------------------------
    BIFROST_API_KEY: str = Field(
        default="",
        description="Bifrost Virtual Key (e.g. sk-bf-* or sk-bf-local for self-hosted instances)",
    )
    BIFROST_ADMIN_USERNAME: str = Field(
        default="",
        validation_alias=AliasChoices("ARGUS_BIFROST_ADMIN_USERNAME", "BIFROST_ADMIN_USERNAME"),
        description="Admin username for Bifrost HTTP Basic auth (e.g. admin)",
    )
    BIFROST_ADMIN_PASSWORD: str = Field(
        default="",
        validation_alias=AliasChoices("ARGUS_BIFROST_ADMIN_PASSWORD", "BIFROST_ADMIN_PASSWORD"),
        description="Admin password for Bifrost HTTP Basic auth",
    )
    BIFROST_BASE_URL: str = Field(
        default="http://localhost:8080/v1",
        description="Self-hosted open-source Bifrost proxy base URL (http://localhost:8080/v1)",
    )
    BIFROST_PRIMARY_MODEL: str = Field(
        default="anthropic/claude-3-5-sonnet-20241022",
        description="Provider-prefixed primary model (e.g. anthropic/claude-3-5-sonnet-20241022)",
    )
    BIFROST_FALLBACK_MODEL: str = Field(
        default="openai/gpt-4o",
        description="Provider-prefixed fallback model on provider outage (e.g. openai/gpt-4o)",
    )

    # -------------------------------------------------------------
    # Sponsor Gateway: Tavily Security Intelligence
    # -------------------------------------------------------------
    TAVILY_API_KEY: str = Field(
        default="", description="Tavily Search API Key for CVE & Advisory lookups"
    )

    # -------------------------------------------------------------
    # Observability: Langfuse (Tracing, Metrics, Tool & AI Tracking)
    # -------------------------------------------------------------
    LANGFUSE_PUBLIC_KEY: str = Field(
        default="",
        validation_alias=AliasChoices("ARGUS_LANGFUSE_PUBLIC_KEY", "LANGFUSE_PUBLIC_KEY"),
        description="Langfuse public key (pk-lf-...)",
    )
    LANGFUSE_SECRET_KEY: str = Field(
        default="",
        validation_alias=AliasChoices("ARGUS_LANGFUSE_SECRET_KEY", "LANGFUSE_SECRET_KEY"),
        description="Langfuse secret key (sk-lf-...)",
    )
    LANGFUSE_HOST: str = Field(
        default="https://cloud.langfuse.com",
        validation_alias=AliasChoices(
            "ARGUS_LANGFUSE_HOST",
            "LANGFUSE_HOST",
            "LANGFUSE_BASEURL",
            "ARGUS_LANGFUSE_BASEURL",
            "LANGFUSE_BASE_URL",
            "ARGUS_LANGFUSE_BASE_URL",
        ),
        description="Langfuse host URL (e.g. https://cloud.langfuse.com or self-hosted endpoint)",
    )
    LANGFUSE_ENABLED: bool = Field(
        default=True,
        validation_alias=AliasChoices("ARGUS_LANGFUSE_ENABLED", "LANGFUSE_ENABLED"),
        description="Feature flag: Enable Langfuse tracing when credentials are present",
    )

    # -------------------------------------------------------------
    # Security Policy & Firewall Defaults
    # -------------------------------------------------------------
    FORBIDDEN_ARG_TOKENS: tuple[str, ...] = (
        ";",
        "&&",
        "||",
        "`",
        "$(",
        ">",
        "<",
        "|",
        "--exec",
        "--script=vuln",
    )
    PROHIBITED_CATEGORIES: tuple[str, ...] = (
        "denial_of_service",
        "brute_force_credentials",
        "arbitrary_command_injection",
        "lateral_movement",
        "privilege_escalation",
    )

    # -------------------------------------------------------------
    # Feature Flags & Execution Mode (LE-01, LE-07)
    # -------------------------------------------------------------
    EXECUTION_MODE: Literal["live", "simulation"] = Field(
        default="live",
        validation_alias=AliasChoices("ARGUS_EXECUTION_MODE", "EXECUTION_MODE"),
        description="Canonical execution mode (D-02): 'live' runs real security tools, 'simulation' is for offline testing",
    )
    DEV_MODE: bool = Field(
        default=False,
        validation_alias=AliasChoices("ARGUS_DEV_MODE", "DEV_MODE"),
        description="Feature flag: Developer mode allowing developer overrides and explicit simulation mode",
    )
    SIMULATION_MODE: bool = Field(
        default=False,
        validation_alias=AliasChoices("ARGUS_SIMULATION_MODE", "SIMULATION_MODE"),
        description="Deprecated alias for EXECUTION_MODE == 'simulation'",
    )
    NODE_PACING_SECONDS: float = Field(
        default=0.8,
        validation_alias=AliasChoices(
            "ARGUS_NODE_PACING_SECONDS",
            "NODE_PACING_SECONDS",
            "ARGUS_EVENT_PACING_SECONDS",
            "EVENT_PACING_SECONDS",
        ),
        description="Artificial pacing delay in seconds between node transitions (default 0.8 in live, 0 in tests via config override) (OT-05)",
    )
    EVENT_PACING_SECONDS: float = Field(
        default=0.8,
        validation_alias=AliasChoices(
            "ARGUS_NODE_PACING_SECONDS",
            "NODE_PACING_SECONDS",
            "ARGUS_EVENT_PACING_SECONDS",
            "EVENT_PACING_SECONDS",
        ),
        description="Deprecated alias for NODE_PACING_SECONDS",
    )
    HOST_ALIASES: dict[str, str] = Field(
        default_factory=dict,
        validation_alias=AliasChoices("ARGUS_HOST_ALIASES", "HOST_ALIASES"),
        description="Optional mapping of target host:port to environment host:port (e.g. {'alias-host:8080': 'env-host:8080'})",
    )
    DOCKER_HOST: str = Field(
        default="",
        validation_alias=AliasChoices("ARGUS_DOCKER_HOST", "DOCKER_HOST"),
        description="Docker API host URL (e.g. http://docker-proxy:2375 or unix:///var/run/docker.sock)",
    )
    NUCLEI_TEMPLATES_DIR: Path = Field(
        default=Path("/templates/pinned"),
        validation_alias=AliasChoices("ARGUS_NUCLEI_TEMPLATES_DIR", "NUCLEI_TEMPLATES_DIR"),
        description="Directory containing pinned, non-destructive Nuclei templates (LE-05)",
    )
    ZAP_API_URL: str = Field(
        default="http://localhost:8081",
        validation_alias=AliasChoices("ARGUS_ZAP_API_URL", "ZAP_API_URL"),
        description="Base URL for OWASP ZAP daemon sidecar API (D-03, LE-04)",
    )
    ZAP_API_KEY: str = Field(
        default="",
        validation_alias=AliasChoices("ARGUS_ZAP_API_KEY", "ZAP_API_KEY"),
        description="Optional API key for OWASP ZAP daemon API",
    )
    ENABLE_TAVILY_RESEARCH: bool = Field(
        default=True, description="Feature flag: Enable context-driven CVE lookups via Tavily"
    )
    ENABLE_PROVIDER_FALLBACK: bool = Field(
        default=True, description="Feature flag: Automatically fail over LLM models via Bifrost"
    )
    STRICT_SCOPE_ENFORCEMENT: bool = Field(
        default=True, description="Feature flag: Mandatory deterministic pre-execution scope checks"
    )
    ENABLE_PROOF_LEDGER: bool = Field(
        default=True,
        description="Feature flag: Record executed actions in append-only Merkle ledger and enforce T2 inclusion proofs",
    )

    # -------------------------------------------------------------
    # Context Management Budget
    # -------------------------------------------------------------
    CONTEXT_MAX_TOKENS: int = Field(
        default=0,
        description="Override max context tokens for LLM requests (0 = use per-model defaults from MODEL_TOKEN_LIMITS)",
    )
    CONTEXT_RESERVE_RATIO: float = Field(
        default=0.25,
        ge=0.0,
        le=0.5,
        description="Fraction of context window reserved for system prompt, tool schemas, and model output",
    )
    CONTEXT_COMPACTION_THRESHOLD: float = Field(
        default=0.80,
        ge=0.5,
        le=1.0,
        description="Fraction of available tokens at which context compaction is triggered",
    )
    CONTEXT_MAX_RECENT_OBSERVATIONS: int = Field(
        default=5,
        ge=1,
        le=50,
        description="Maximum recent observations to include verbatim in planning prompt",
    )
    CONTEXT_MAX_RECENT_RESEARCH: int = Field(
        default=3,
        ge=1,
        le=20,
        description="Maximum recent research references to include verbatim in planning prompt",
    )

    @field_validator("HOST_ALIASES", mode="before")
    @classmethod
    def _parse_host_aliases(cls, v: Any) -> dict[str, str]:
        if isinstance(v, str):
            v = v.strip()
            if not v:
                return {}
            import json
            try:
                parsed = json.loads(v)
                if isinstance(parsed, dict):
                    return {str(k): str(val) for k, val in parsed.items()}
            except Exception:
                return {}
        if isinstance(v, dict):
            return {str(k): str(val) for k, val in v.items()}
        return {}

    @model_validator(mode="before")
    @classmethod
    def _sync_execution_and_simulation_modes(cls, values: Any) -> Any:
        if isinstance(values, dict):
            exec_mode = values.get("ARGUS_EXECUTION_MODE") or values.get("EXECUTION_MODE")
            sim_mode = values.get("ARGUS_SIMULATION_MODE") or values.get("SIMULATION_MODE")
            if exec_mode is None and sim_mode is not None:
                is_sim = str(sim_mode).lower() in ("true", "1", "yes") if isinstance(sim_mode, str) else bool(sim_mode)
                values["EXECUTION_MODE"] = "simulation" if is_sim else "live"
                values["SIMULATION_MODE"] = is_sim
            elif exec_mode is not None:
                mode_str = str(exec_mode).lower().strip()
                values["EXECUTION_MODE"] = mode_str
                values["SIMULATION_MODE"] = (mode_str == "simulation")
        return values


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Returns a cached singleton instance of Settings."""
    return Settings()


def validate_startup_config(settings: Any | None = None, check_gateway: bool = True) -> None:
    """Validates required environment variables on API boot (Item 1).

    If in live mode (SIMULATION_MODE=False), enforces ARGUS_BIFROST_API_KEY (or admin credentials)
    and reachability of ARGUS_BIFROST_BASE_URL. Refuses to start if missing or unreachable.
    """
    if settings is None:
        settings = get_settings()

    simulation = getattr(settings, "SIMULATION_MODE", False)
    if not simulation:
        has_key = bool(getattr(settings, "BIFROST_API_KEY", ""))
        has_admin = bool(
            getattr(settings, "BIFROST_ADMIN_USERNAME", "")
            and getattr(settings, "BIFROST_ADMIN_PASSWORD", "")
        )
        if not (has_key or has_admin):
            raise RuntimeError(
                "Live mode startup configuration error: missing required environment variable 'ARGUS_BIFROST_API_KEY'. "
                "Provide ARGUS_BIFROST_API_KEY (or Bifrost admin credentials) or set ARGUS_SIMULATION_MODE=true for explicit simulation."
            )
        base_url = getattr(settings, "BIFROST_BASE_URL", "")
        if not base_url:
            raise RuntimeError(
                "Live mode startup configuration error: missing required environment variable 'ARGUS_BIFROST_BASE_URL'."
            )
        if check_gateway:
            import os
            import time
            import urllib.error
            import urllib.request

            base_url_str = str(base_url).rstrip("/")
            urls_to_try = [base_url_str]
            # Resilient fallback if service was addressed via bifrost vs argus-bifrost
            if "://bifrost:" in base_url_str:
                urls_to_try.append(base_url_str.replace("://bifrost:", "://argus-bifrost:"))
            elif "://argus-bifrost:" in base_url_str:
                urls_to_try.append(base_url_str.replace("://argus-bifrost:", "://bifrost:"))

            env_name = getattr(settings, "ENV", "production")
            default_retries = "1" if env_name == "test" else "5"
            default_delay = "0.05" if env_name == "test" else "1.0"
            max_retries = int(os.environ.get("ARGUS_GATEWAY_CHECK_RETRIES", default_retries))
            retry_delay = float(os.environ.get("ARGUS_GATEWAY_CHECK_DELAY", default_delay))

            last_exc: Exception | None = None
            verified = False

            for attempt in range(max_retries):
                for target_url in urls_to_try:
                    try:
                        req = urllib.request.Request(
                            f"{target_url}/models",
                            headers={"User-Agent": "ARGUS-Boot-Check/1.0"},
                        )
                        if has_key:
                            req.add_header("Authorization", f"Bearer {getattr(settings, 'BIFROST_API_KEY', '')}")
                        with urllib.request.urlopen(req, timeout=1.5):
                            pass
                        verified = True
                        last_exc = None
                        break
                    except urllib.error.HTTPError:
                        # HTTP response from Bifrost (including 401/403/404) means gateway is reachable
                        verified = True
                        last_exc = None
                        break
                    except Exception as exc:
                        last_exc = exc
                if verified:
                    break
                if attempt < max_retries - 1:
                    time.sleep(retry_delay)

            if not verified and last_exc is not None:
                raise RuntimeError(
                    f"Live mode startup configuration error: Bifrost gateway at '{base_url}' is unreachable: {last_exc}. "
                    "Ensure Bifrost is running or set ARGUS_SIMULATION_MODE=true."
                ) from last_exc


def validate_live_assessment_config(settings: Any | None = None) -> tuple[bool, str | None]:
    """Validates required config for creating a live assessment (Item 1).

    Returns (True, None) if valid, or (False, error_message).
    """
    if settings is None:
        settings = get_settings()

    has_key = bool(getattr(settings, "BIFROST_API_KEY", ""))
    has_admin = bool(
        getattr(settings, "BIFROST_ADMIN_USERNAME", "")
        and getattr(settings, "BIFROST_ADMIN_PASSWORD", "")
    )
    if not (has_key or has_admin):
        return (
            False,
            "Live assessments require ARGUS_BIFROST_API_KEY. "
            "Check your configuration.",
        )
    if not getattr(settings, "BIFROST_BASE_URL", ""):
        return (
            False,
            "Live assessments require ARGUS_BIFROST_BASE_URL. "
            "Check your configuration.",
        )
    return True, None


def is_simulation_allowed(settings: Any | None = None) -> bool:
    """Checks whether simulation mode is permitted (D-02, LE-01).

    Simulation may ONLY be enabled in test environments (pytest) or when ARGUS_DEV_MODE=true is set.
    Production environments strictly reject simulation under all conditions.
    """
    import os
    import sys

    # 1. Production environment strictly refuses simulation under all conditions (LE-01)
    if settings is not None and getattr(settings, "ENV", "").lower() == "production":
        return False
    if os.getenv("ARGUS_ENV", "").lower() == "production" or os.getenv("ENV", "").lower() == "production":
        return False

    # 2. Pytest test harness allows simulation (unless production is explicitly set)
    if "pytest" in sys.modules or os.getenv("PYTEST_CURRENT_TEST"):
        return True

    # 3. Explicit developer mode flag allows simulation
    if os.getenv("ARGUS_DEV_MODE", "").lower() in ("true", "1", "yes"):
        return True
    if settings is not None:
        return bool(getattr(settings, "DEV_MODE", False))
    return False

