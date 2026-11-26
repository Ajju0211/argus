"""Unit Tests for ARGUS Configuration Subsystem.

Verifies environment variable loading, override behavior, feature flags,
and singleton immutability per backend-patterns.
"""

import os

from core.config import Settings, get_settings


class TestConfiguration:
    """Test suite verifying central configuration management."""

    def test_default_settings_loaded(self) -> None:
        settings = get_settings()
        assert settings.ENV in ("development", "test", "production")
        assert settings.LOG_LEVEL == "INFO"
        assert settings.DEFAULT_MAX_ITERATIONS == 20
        assert settings.DEFAULT_MAX_DURATION_SECONDS == 1800
        assert settings.DEFAULT_TOOL_TIMEOUT_SECONDS == 120
        assert settings.MAX_CONSECUTIVE_FAILURES == 3

    def test_feature_flags_defaults(self) -> None:
        settings = get_settings()
        assert settings.SIMULATION_MODE is False
        assert settings.ENABLE_TAVILY_RESEARCH is True
        assert settings.ENABLE_PROVIDER_FALLBACK is True
        assert settings.STRICT_SCOPE_ENFORCEMENT is True

    def test_sponsor_gateway_defaults(self) -> None:
        default_model = Settings.model_fields["BIFROST_PRIMARY_MODEL"].default
        default_fallback = Settings.model_fields["BIFROST_FALLBACK_MODEL"].default
        default_url = Settings.model_fields["BIFROST_BASE_URL"].default
        assert default_url in (
            "http://localhost:8080/v1",
            "https://bifrost.maxim.ai/v1",
        )
        assert isinstance(default_model, str) and "claude" in default_model
        assert isinstance(default_fallback, str) and "gpt" in default_fallback

    def test_forbidden_tokens_tuple(self) -> None:
        settings = get_settings()
        assert ";" in settings.FORBIDDEN_ARG_TOKENS
        assert "&&" in settings.FORBIDDEN_ARG_TOKENS
        assert "--script=vuln" in settings.FORBIDDEN_ARG_TOKENS
        assert "denial_of_service" in settings.PROHIBITED_CATEGORIES

    def test_environment_variable_override(self) -> None:
        os.environ["ARGUS_LOG_LEVEL"] = "DEBUG"
        os.environ["ARGUS_DEFAULT_MAX_ITERATIONS"] = "35"
        os.environ["ARGUS_ENABLE_TAVILY_RESEARCH"] = "false"

        try:
            custom_settings = Settings()
            assert custom_settings.LOG_LEVEL == "DEBUG"
            assert custom_settings.DEFAULT_MAX_ITERATIONS == 35
            assert custom_settings.ENABLE_TAVILY_RESEARCH is False
        finally:
            del os.environ["ARGUS_LOG_LEVEL"]
            del os.environ["ARGUS_DEFAULT_MAX_ITERATIONS"]
            del os.environ["ARGUS_ENABLE_TAVILY_RESEARCH"]

    def test_node_pacing_seconds_setting(self) -> None:
        """Item 6: Verify ARGUS_NODE_PACING_SECONDS configuration and override."""
        # Field default in live is 0.8
        assert Settings.model_fields["NODE_PACING_SECONDS"].default == 0.8

        os.environ["ARGUS_NODE_PACING_SECONDS"] = "1.5"
        try:
            s = Settings()
            assert s.NODE_PACING_SECONDS == 1.5
        finally:
            del os.environ["ARGUS_NODE_PACING_SECONDS"]

    def test_settings_singleton_caching(self) -> None:
        s1 = get_settings()
        s2 = get_settings()
        assert s1 is s2
