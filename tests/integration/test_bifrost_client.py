"""Integration test suite for Maxim AI Bifrost Model Gateway (Module 05).

Verifies multi-provider routing, Claude 3.5 Sonnet primary path,
GPT-4o fallback resilience, structured Pydantic completion, and telemetry logging.
"""

import json
from typing import Any

import httpx
import pytest

from integrations.bifrost.bifrost_client import (
    BifrostAPIError,
    BifrostClient,
    create_bifrost_model_gateway,
)
from integrations.bifrost.telemetry import BifrostTelemetry
from packages.contracts.actions import (
    AssessmentDecision,
    DecisionType,
)


@pytest.fixture
def sample_decision_json() -> str:
    return json.dumps(
        {
            "decision_type": "EXECUTE_ACTION",
            "rationale": "Port 8080 open; enumerating Apache version",
            "proposed_action": {
                "action_id": "act-bifrost-001",
                "target_host": "192.168.100.5",
                "target_port": 8080,
                "tool_name": "nmap",
                "action_category": "network_recon",
                "arguments": {"flags": "-sV -p 8080"},
                "rationale": "Banner discovery on port 8080",
                "expected_evidence": "Apache version banner",
                "timeout_seconds": 60,
            },
            "intel_query": None,
            "completion_summary": None,
        }
    )


class TestBifrostClient:
    """Verifies Bifrost model gateway functionality using mock HTTP transports."""

    @pytest.mark.asyncio
    async def test_successful_structured_completion(self, sample_decision_json: str) -> None:
        """Verifies primary Claude 3.5 Sonnet completion and telemetry extraction."""

        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.path == "/v1/chat/completions"
            assert request.headers.get("Authorization") == "Bearer test-bifrost-key"
            assert request.headers.get("X-Bifrost-Fallback") is None

            body = json.loads(request.content.decode("utf-8"))
            assert body["model"] == "anthropic/claude-3-5-sonnet-20241022"
            assert body["fallbacks"] == ["openai/gpt-4o"]

            response_data: dict[str, Any] = {
                "id": "chatcmpl-test-01",
                "model": "anthropic/claude-3-5-sonnet-20241022",
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": sample_decision_json,
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 350,
                    "completion_tokens": 120,
                    "total_tokens": 470,
                },
                "extra_fields": {
                    "routing_info": {
                        "provider": "anthropic",
                        "model": "anthropic/claude-3-5-sonnet-20241022",
                        "is_fallback": False,
                    }
                },
            }
            headers = {
                "X-Bifrost-Provider": "anthropic",
                "X-Bifrost-Fallback-Triggered": "false",
            }
            return httpx.Response(200, json=response_data, headers=headers)

        transport = httpx.MockTransport(handler)
        client = BifrostClient(
            api_key="test-bifrost-key",
            base_url="https://bifrost.maxim.ai/v1",
            transport=transport,
        )

        decision, telemetry = await client.complete_structured(
            prompt="Analyze open ports and propose next step.",
            schema=AssessmentDecision,
        )

        # Assert structured decision parsed into Pydantic model
        assert isinstance(decision, AssessmentDecision)
        assert decision.decision_type == DecisionType.EXECUTE_ACTION
        assert decision.proposed_action is not None
        assert decision.proposed_action.tool_name == "nmap"

        # Assert telemetry
        assert isinstance(telemetry, BifrostTelemetry)
        assert telemetry.provider_used == "anthropic"
        assert telemetry.model_used == "anthropic/claude-3-5-sonnet-20241022"
        assert telemetry.prompt_tokens == 350
        assert telemetry.completion_tokens == 120
        assert telemetry.total_tokens == 470
        assert telemetry.fallback_triggered is False
        assert telemetry.latency_ms >= 0

    @pytest.mark.asyncio
    async def test_fallback_resilience(self, sample_decision_json: str) -> None:
        """Verifies automatic fallback to GPT-4o when primary provider experiences outage."""

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            assert body["model"] == "anthropic/claude-3-5-sonnet-20241022"
            assert body["fallbacks"] == ["openai/gpt-4o"]

            response_data: dict[str, Any] = {
                "id": "chatcmpl-fallback-01",
                "model": "openai/gpt-4o",
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": sample_decision_json,
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 380,
                    "completion_tokens": 115,
                    "total_tokens": 495,
                },
                "extra_fields": {
                    "routing_info": {
                        "provider": "openai",
                        "model": "openai/gpt-4o",
                        "is_fallback": True,
                        "primary_provider": "anthropic",
                        "primary_model": "anthropic/claude-3-5-sonnet-20241022",
                    }
                },
            }
            # Bifrost returns response from secondary provider
            headers = {
                "X-Bifrost-Provider": "openai",
                "X-Bifrost-Fallback-Triggered": "true",
            }
            return httpx.Response(200, json=response_data, headers=headers)

        transport = httpx.MockTransport(handler)
        client = BifrostClient(
            api_key="test-bifrost-key",
            transport=transport,
        )

        decision, telemetry = await client.complete_structured(
            prompt="Plan next action after timeout.",
            schema=AssessmentDecision,
        )

        assert decision.decision_type == DecisionType.EXECUTE_ACTION
        assert telemetry.provider_used == "openai"
        assert telemetry.model_used == "openai/gpt-4o"
        assert telemetry.fallback_triggered is True

    @pytest.mark.asyncio
    async def test_routing_info_is_used_when_headers_are_absent(
        self, sample_decision_json: str
    ) -> None:
        """Verifies routing_info drives provider/fallback telemetry without legacy headers."""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "model": "openai/gpt-4o",
                    "choices": [{"message": {"content": sample_decision_json}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                    "extra_fields": {
                        "routing_info": {
                            "provider": "openai",
                            "model": "openai/gpt-4o",
                            "is_fallback": True,
                        }
                    },
                },
            )

        client = BifrostClient(
            api_key="test-key",
            transport=httpx.MockTransport(handler),
        )
        _, telemetry = await client.complete_structured(
            prompt="plan", schema=AssessmentDecision
        )

        assert telemetry.provider_used == "openai"
        assert telemetry.model_used == "openai/gpt-4o"
        assert telemetry.fallback_triggered is True

    def test_model_gateway_retains_last_telemetry(self, sample_decision_json: str) -> None:
        """Verifies the synchronous gateway exposes telemetry for the orchestrator."""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={
                    "model": "anthropic/claude-3-5-sonnet-20241022",
                    "choices": [{"message": {"content": sample_decision_json}}],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 8},
                    "extra_fields": {
                        "routing_info": {
                            "provider": "anthropic",
                            "model": "anthropic/claude-3-5-sonnet-20241022",
                            "is_fallback": False,
                        }
                    },
                },
            )

        client = BifrostClient(
            api_key="test-key",
            transport=httpx.MockTransport(handler),
        )
        gateway = create_bifrost_model_gateway(client)

        decision = gateway("plan")

        assert decision.decision_type == DecisionType.EXECUTE_ACTION
        assert gateway.last_telemetry is not None
        assert gateway.last_telemetry.provider_used == "anthropic"
        assert gateway.last_telemetry.total_tokens == 20

    @pytest.mark.asyncio
    async def test_markdown_fence_stripping(self, sample_decision_json: str) -> None:
        """Verifies JSON enclosed in markdown code fences is cleaned and parsed."""
        fenced_content = f"```json\n{sample_decision_json}\n```"

        def handler(request: httpx.Request) -> httpx.Response:
            response_data: dict[str, Any] = {
                "choices": [{"message": {"content": fenced_content}}],
                "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
            }
            return httpx.Response(200, json=response_data)

        transport = httpx.MockTransport(handler)
        client = BifrostClient(api_key="test-key", transport=transport)

        decision, _ = await client.complete_structured(prompt="test", schema=AssessmentDecision)
        assert decision.decision_type == DecisionType.EXECUTE_ACTION

    @pytest.mark.asyncio
    async def test_api_error_handling(self) -> None:
        """Verifies 4xx and 5xx responses raise BifrostAPIError with context."""

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(401, json={"error": {"message": "Invalid Bifrost API Key"}})

        transport = httpx.MockTransport(handler)
        client = BifrostClient(api_key="bad-key", transport=transport)

        with pytest.raises(BifrostAPIError, match="401"):
            await client.complete_structured(prompt="test", schema=AssessmentDecision)

    @pytest.mark.asyncio
    async def test_basic_auth_admin_credentials(self, sample_decision_json: str) -> None:
        """Verifies admin_username and admin_password are base64-encoded as standard Basic auth."""
        def handler(request: httpx.Request) -> httpx.Response:
            # "admin:AdminPass123" in base64 is "YWRtaW46QWRtaW5QYXNzMTIz"
            assert request.headers.get("Authorization") == "Basic YWRtaW46QWRtaW5QYXNzMTIz"
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": sample_decision_json}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
                },
            )

        transport = httpx.MockTransport(handler)
        client = BifrostClient(
            admin_username="admin",
            admin_password="AdminPass123",
            transport=transport,
        )
        assert client.get_auth_header() == "Basic YWRtaW46QWRtaW5QYXNzMTIz"
        decision, _ = await client.complete_structured(prompt="test", schema=AssessmentDecision)
        assert decision.decision_type == DecisionType.EXECUTE_ACTION

    @pytest.mark.asyncio
    async def test_basic_auth_colon_separated_key(self, sample_decision_json: str) -> None:
        """Verifies colon-separated api_key (e.g. 'operator:secret') is base64-encoded as Basic auth."""
        def handler(request: httpx.Request) -> httpx.Response:
            # "operator:secret" in base64 is "b3BlcmF0b3I6c2VjcmV0"
            assert request.headers.get("Authorization") == "Basic b3BlcmF0b3I6c2VjcmV0"
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": sample_decision_json}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 10, "total_tokens": 20},
                },
            )

        transport = httpx.MockTransport(handler)
        client = BifrostClient(
            api_key="operator:secret",
            transport=transport,
        )
        assert client.get_auth_header() == "Basic b3BlcmF0b3I6c2VjcmV0"
        decision, _ = await client.complete_structured(prompt="test", schema=AssessmentDecision)
        assert decision.decision_type == DecisionType.EXECUTE_ACTION

    @pytest.mark.asyncio
    async def test_recovers_from_groq_400_failed_generation(self, sample_decision_json: str) -> None:
        """Verifies automatic recovery when Groq returns 400 with failed_generation payload."""
        fenced_generation = f"```json\n{sample_decision_json}\n```"

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                400,
                json={
                    "error": {
                        "message": "Failed to validate JSON. Please adjust your prompt. See 'failed_generation' for more details.",
                        "type": "invalid_request_error",
                        "code": "json_validate_failed",
                        "failed_generation": fenced_generation,
                    }
                },
                headers={"X-Bifrost-Provider": "groq"},
            )

        transport = httpx.MockTransport(handler)
        client = BifrostClient(api_key="test-key", transport=transport)

        decision, telemetry = await client.complete_structured(prompt="plan", schema=AssessmentDecision)
        assert decision.decision_type == DecisionType.EXECUTE_ACTION
        assert telemetry.provider_used == "groq"

    @pytest.mark.asyncio
    async def test_recovers_from_groq_400_by_retrying_without_json_mode(self, sample_decision_json: str) -> None:
        """Verifies retry without response_format succeeds when Groq grammar validator rejects prompt."""
        attempt_count = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempt_count
            attempt_count += 1
            body = json.loads(request.content.decode("utf-8"))

            if attempt_count == 1:
                assert body.get("response_format") == {"type": "json_object"}
                return httpx.Response(
                    400,
                    json={
                        "error": {
                            "message": "Failed to validate JSON. Please adjust your prompt. See 'failed_generation' for more details.",
                            "type": "invalid_request_error",
                            "code": "json_validate_failed",
                        }
                    },
                )
            else:
                # Second attempt must omit response_format
                assert "response_format" not in body
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"content": f"```json\n{sample_decision_json}\n```"}}],
                        "usage": {"prompt_tokens": 150, "completion_tokens": 60, "total_tokens": 210},
                    },
                    headers={"X-Bifrost-Provider": "groq"},
                )

        transport = httpx.MockTransport(handler)
        client = BifrostClient(api_key="test-key", transport=transport)

        decision, telemetry = await client.complete_structured(prompt="plan", schema=AssessmentDecision)
        assert attempt_count == 2
        assert decision.decision_type == DecisionType.EXECUTE_ACTION
        assert telemetry.total_tokens == 210

    @pytest.mark.asyncio
    async def test_recovers_from_failure_via_fallback_model(self, sample_decision_json: str) -> None:
        """Verifies fallback model is invoked when primary model fails completely."""
        models_called: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            models_called.append(body["model"])

            if body["model"] == "anthropic/claude-3-5-sonnet-20241022":
                return httpx.Response(500, json={"error": {"message": "Internal error"}})
            elif body["model"] == "openai/gpt-4o":
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"content": sample_decision_json}}],
                        "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
                    },
                    headers={"X-Bifrost-Provider": "openai"},
                )
            return httpx.Response(500, json={"error": {"message": "Unknown model"}})

        transport = httpx.MockTransport(handler)
        client = BifrostClient(
            api_key="test-key",
            primary_model="anthropic/claude-3-5-sonnet-20241022",
            fallback_model="openai/gpt-4o",
            transport=transport,
        )

        decision, telemetry = await client.complete_structured(prompt="plan", schema=AssessmentDecision)
        assert decision.decision_type == DecisionType.EXECUTE_ACTION
        assert "openai/gpt-4o" in models_called
        assert telemetry.fallback_triggered is True

    @pytest.mark.asyncio
    async def test_recovers_from_429_rate_limit(self, sample_decision_json: str, monkeypatch: pytest.MonkeyPatch) -> None:
        """Verifies 429 rate limit triggers backoff sleep and subsequent retry."""
        import asyncio

        sleep_called = False

        async def fake_sleep(secs: float) -> None:
            nonlocal sleep_called
            sleep_called = True

        monkeypatch.setattr(asyncio, "sleep", fake_sleep)

        call_count = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return httpx.Response(
                    429,
                    json={
                        "error": {
                            "message": "Rate limit reached on TPM. Please try again in 0.5s.",
                            "type": "tokens",
                            "code": "rate_limit_exceeded",
                        },
                        "extra_fields": {"retry_after_ms": 500},
                    },
                    headers={"Retry-After": "1"},
                )
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": sample_decision_json}}],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 25, "total_tokens": 75},
                },
                headers={"X-Bifrost-Provider": "groq"},
            )

        transport = httpx.MockTransport(handler)
        client = BifrostClient(api_key="test-key", transport=transport)

        decision, telemetry = await client.complete_structured(prompt="plan", schema=AssessmentDecision)
        assert call_count == 2
        assert sleep_called is True
        assert decision.decision_type == DecisionType.EXECUTE_ACTION

    @pytest.mark.asyncio
    async def test_recovers_from_repeated_429_rate_limit(self, sample_decision_json: str, monkeypatch: pytest.MonkeyPatch) -> None:
        """Verifies repeated 429 rate limits trigger multiple backoff retries and succeed."""
        import asyncio

        sleep_calls: list[float] = []

        async def fake_sleep(secs: float) -> None:
            sleep_calls.append(secs)

        monkeypatch.setattr(asyncio, "sleep", fake_sleep)

        call_count = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal call_count
            call_count += 1
            if call_count in (1, 2):
                return httpx.Response(
                    429,
                    json={
                        "error": {
                            "message": "Rate limit reached on TPM. Please try again in 0.5s.",
                            "type": "tokens",
                            "code": "rate_limit_exceeded",
                        },
                    },
                    headers={"Retry-After": "2"},
                )
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": sample_decision_json}}],
                    "usage": {"prompt_tokens": 50, "completion_tokens": 25, "total_tokens": 75},
                },
                headers={"X-Bifrost-Provider": "groq"},
            )

        transport = httpx.MockTransport(handler)
        client = BifrostClient(api_key="test-key", transport=transport)

        decision, telemetry = await client.complete_structured(prompt="plan", schema=AssessmentDecision)
        assert call_count == 3
        assert len(sleep_calls) == 2
        assert decision.decision_type == DecisionType.EXECUTE_ACTION

    @pytest.mark.asyncio
    async def test_recovers_from_provider_404_routing_error(self, sample_decision_json: str) -> None:
        """Verifies automatic recovery when Bifrost returns 404 provider API error."""
        models_called: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            models_called.append(body["model"])
            if body["model"] == "gpt-04":
                return httpx.Response(
                    404,
                    json={
                        "is_bifrost_error": False,
                        "status_code": 404,
                        "error": {"message": "provider API error: 404 page not found\n"},
                    },
                )
            elif body["model"] in ("groq/gpt-04", "groq/gpt-4o"):
                return httpx.Response(
                    200,
                    json={
                        "choices": [{"message": {"content": sample_decision_json}}],
                        "usage": {"prompt_tokens": 50, "completion_tokens": 25, "total_tokens": 75},
                    },
                    headers={"X-Bifrost-Provider": "groq"},
                )
            return httpx.Response(404, json={"error": {"message": "not found"}})

        transport = httpx.MockTransport(handler)
        client = BifrostClient(
            api_key="test-key",
            primary_model="gpt-04",
            fallback_model="gpt-04",
            transport=transport,
        )

        decision, telemetry = await client.complete_structured(prompt="plan", schema=AssessmentDecision)
        assert decision.decision_type == DecisionType.EXECUTE_ACTION
        assert "groq/gpt-04" in models_called
        assert telemetry.fallback_triggered is True
