"""Maxim AI Bifrost Client for ARGUS.

Routes all LLM planning, decision, and verification prompts through the unified
Bifrost Gateway with automated failover from Claude 3.5 Sonnet to GPT-4o,
strict JSON parsing into typed Pydantic contracts, and telemetry accounting.
"""

import asyncio
import base64
import json
import re
import time
from typing import Any, TypeVar

import httpx
from pydantic import BaseModel, ValidationError

from integrations.bifrost.telemetry import BifrostTelemetry
from packages.contracts.actions import AssessmentDecision

T = TypeVar("T", bound=BaseModel)

# Regex to strip markdown code blocks if the LLM wraps JSON output
MARKDOWN_JSON_REGEX = re.compile(r"^```(?:json)?\s*([\s\S]*?)\s*```$", re.MULTILINE)
THINK_REGEX = re.compile(r"<think>[\s\S]*?</think>", re.DOTALL)
FENCE_REGEX = re.compile(r"```(?:json)?\s*([\s\S]*?)\s*```")


class BifrostAPIError(Exception):
    """Raised when the Bifrost Gateway returns an HTTP error."""

    def __init__(self, status_code: int, message: str, body: str | None = None) -> None:
        super().__init__(f"Bifrost API Error {status_code}: {message}")
        self.status_code = status_code
        self.message = message
        self.body = body


class BifrostValidationError(Exception):
    """Raised when the LLM response fails Pydantic schema validation."""


class BifrostClient:
    """Async client interfacing with the Maxim AI Bifrost LLM Gateway."""

    def __init__(
        self,
        api_key: str = "",
        base_url: str = "https://bifrost.maxim.ai/v1",
        primary_model: str = "anthropic/claude-3-5-sonnet-20241022",
        fallback_model: str = "openai/gpt-4o",
        timeout_seconds: float = 60.0,
        transport: httpx.AsyncBaseTransport | None = None,
        admin_username: str | None = None,
        admin_password: str | None = None,
    ) -> None:
        self.api_key = api_key.strip()
        self.base_url = base_url.rstrip("/")
        self.primary_model = primary_model
        self.fallback_model = fallback_model
        self.timeout_seconds = timeout_seconds
        self._transport = transport
        self.admin_username = (admin_username or "").strip()
        self.admin_password = (admin_password or "").strip()

    def get_auth_header(self) -> str:
        """Constructs Authorization header using Bearer token (virtual key) or Basic Auth."""
        # 1. Standard Bearer token (virtual key) takes precedence for inference API
        if self.api_key:
            if self.api_key.startswith("Basic ") or self.api_key.startswith("Bearer "):
                return self.api_key
            if ":" in self.api_key and not self.api_key.startswith("sk-"):
                raw = self.api_key.encode("utf-8")
                encoded = base64.b64encode(raw).decode("ascii")
                return f"Basic {encoded}"
            return f"Bearer {self.api_key}"

        # 2. Explicit admin credentials (username:password) fallback
        if self.admin_username and self.admin_password:
            raw = f"{self.admin_username}:{self.admin_password}".encode("utf-8")
            encoded = base64.b64encode(raw).decode("ascii")
            return f"Basic {encoded}"

        return ""

    def _clean_json_content(self, raw_content: str) -> str:
        """Removes reasoning tokens, markdown code fences, and extra whitespace."""
        stripped = THINK_REGEX.sub("", raw_content).strip()
        try:
            json.loads(stripped)
            return stripped
        except Exception:
            pass

        fence = FENCE_REGEX.search(stripped)
        if fence:
            candidate = fence.group(1).strip()
            try:
                json.loads(candidate)
                return candidate
            except Exception:
                pass

        start = stripped.find("{")
        end = stripped.rfind("}")
        if start != -1 and end != -1 and end > start:
            candidate = stripped[start : end + 1]
            try:
                json.loads(candidate)
                return candidate
            except Exception:
                pass

        match = MARKDOWN_JSON_REGEX.match(stripped)
        if match:
            return match.group(1).strip()
        return stripped

    def _parse_telemetry(
        self,
        resp: httpx.Response,
        data: dict[str, Any],
        latency_ms: int,
        default_model: str,
        fallback_used: bool = False,
    ) -> BifrostTelemetry:
        """Extracts telemetry headers, routing metadata, and token usage from response."""
        usage = data.get("usage")
        if (
            usage is None
            or not isinstance(usage, dict)
            or ("prompt_tokens" not in usage and "completion_tokens" not in usage)
        ):
            usage_unknown = True
            prompt_tokens = None
            completion_tokens = None
            total_tokens = None
        else:
            usage_unknown = False
            prompt_tokens = usage.get("prompt_tokens")
            completion_tokens = usage.get("completion_tokens")
            total_tokens = usage.get("total_tokens")
            if total_tokens is None and (prompt_tokens is not None or completion_tokens is not None):
                total_tokens = (prompt_tokens or 0) + (completion_tokens or 0)

        extra_fields = data.get("extra_fields") or {}
        routing_info = (
            extra_fields.get("routing_info") or {} if isinstance(extra_fields, dict) else {}
        )

        provider_used = (
            routing_info.get("provider")
            or resp.headers.get("X-Bifrost-Provider")
            or "unknown"
        ).lower()

        fallback_header = resp.headers.get("X-Bifrost-Fallback-Triggered")
        if fallback_header is not None:
            fallback_triggered = fallback_header.lower() in ["true", "1", "yes"]
        else:
            fallback_triggered = bool(routing_info.get("is_fallback", False)) or fallback_used

        model_returned = (
            data.get("model") or routing_info.get("model") or default_model
        )

        return BifrostTelemetry(
            provider_used=provider_used,
            model_used=model_returned,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            latency_ms=latency_ms,
            fallback_triggered=fallback_triggered,
            usage_unknown=usage_unknown,
            status="success",
        )

    async def complete_structured(
        self,
        prompt: str,
        schema: type[T],
        system_prompt: str | None = None,
    ) -> tuple[T, BifrostTelemetry]:
        """Routes prompt through Bifrost and parses output into typed Pydantic schema.

        Includes self-healing recovery against Groq/Bifrost JSON grammar validation
        errors (HTTP 400), automatic salvage from failed_generation, fence-free retry,
        and multi-tier model fallback.

        Args:
            prompt: User message prompt.
            schema: Target Pydantic model type.
            system_prompt: Optional system prompt instructions.

        Returns:
            tuple of (parsed_pydantic_instance, BifrostTelemetry)

        Raises:
            BifrostAPIError: On non-200 HTTP responses after exhausting retries/fallbacks.
            BifrostValidationError: If response cannot be validated against schema.
        """
        auth_header = self.get_auth_header()
        if not auth_header:
            raise BifrostAPIError(
                401,
                "Missing Bifrost authentication credentials. Set ARGUS_BIFROST_API_KEY (virtual key or username:password) "
                "or ARGUS_BIFROST_ADMIN_USERNAME and ARGUS_BIFROST_ADMIN_PASSWORD in environment.",
            )

        headers: dict[str, str] = {
            "Authorization": auth_header,
            "Content-Type": "application/json",
        }
        if self.api_key and not self.api_key.startswith("Basic "):
            raw_key = self.api_key[7:] if self.api_key.startswith("Bearer ") else self.api_key
            headers["x-bf-vk"] = raw_key

        messages: list[dict[str, str]] = []
        if system_prompt:
            messages.append({"role": "system", "content": system_prompt})
        messages.append({"role": "user", "content": prompt})

        # Inject clean, compact JSON schema instructions without markdown code fences
        # Compacting whitespace saves hundreds of tokens to prevent hitting strict TPM limits
        schema_json = json.dumps(schema.model_json_schema(), separators=(",", ":"))
        schema_instruction = (
            f"\n\nJSON SCHEMA INSTRUCTIONS:\n"
            f"You MUST respond ONLY with a valid JSON object strictly conforming to the {schema.__name__} schema.\n"
            f"CRITICAL RULES:\n"
            f"1. Start your response directly with '{{' and end with '}}'.\n"
            f"2. Do NOT use markdown code fences (do NOT output ```json or ```).\n"
            f"3. Do NOT include any text, reasoning, thoughts, or commentary outside the JSON object.\n"
            f"JSON Schema:\n"
            f"{schema_json}\n"
        )
        if messages and messages[0]["role"] == "system":
            messages[0]["content"] += schema_instruction
        else:
            messages.insert(0, {"role": "system", "content": schema_instruction.strip()})

        payload: dict[str, Any] = {
            "model": self.primary_model,
            "messages": messages,
            "response_format": {"type": "json_object"},
            "temperature": 0.1,  # Low temperature for deterministic security reasoning
            "max_tokens": 4096,
        }
        if self.fallback_model and self.fallback_model != self.primary_model:
            payload["fallbacks"] = [self.fallback_model]

        start_time = time.perf_counter()
        async with httpx.AsyncClient(
            timeout=self.timeout_seconds,
            transport=self._transport,
        ) as client:
            # Attempt 1: Standard request with response_format: json_object
            try:
                resp = await client.post(
                    f"{self.base_url}/chat/completions",
                    headers=headers,
                    json=payload,
                )
            except httpx.RequestError as exc:
                # Retry once after short delay before failing with 503
                await asyncio.sleep(1.0)
                try:
                    resp = await client.post(
                        f"{self.base_url}/chat/completions",
                        headers=headers,
                        json=payload,
                    )
                except httpx.RequestError:
                    raise BifrostAPIError(
                        503, f"Network transport error connecting to Bifrost: {exc}"
                    ) from exc

            latency_ms = int((time.perf_counter() - start_time) * 1000)

            # If 200 OK, parse and validate (with one targeted schema-repair retry on ValidationError)
            last_validation_error: Exception | None = None
            if resp.status_code == 200:
                data = resp.json()
                raw_content = ""
                try:
                    choices = data.get("choices", [])
                    raw_content = choices[0]["message"]["content"]
                    cleaned_json = self._clean_json_content(raw_content)
                    structured_obj = schema.model_validate_json(cleaned_json)
                    telemetry = self._parse_telemetry(
                        resp, data, latency_ms, self.primary_model, fallback_used=False
                    )
                    return structured_obj, telemetry
                except (KeyError, IndexError, TypeError, ValidationError) as exc:
                    last_validation_error = exc
                    # Targeted single schema-repair retry feeding back exact validation error
                    if raw_content:
                        repair_messages = [
                            *messages,
                            {"role": "assistant", "content": str(raw_content)},
                            {
                                "role": "user",
                                "content": (
                                    f"Your previous response failed {schema.__name__} schema validation:\n"
                                    f"{str(exc)[:600]}\n"
                                    "Return ONLY a corrected raw JSON object matching the schema."
                                ),
                            },
                        ]
                        repair_payload = {**payload, "messages": repair_messages}
                        try:
                            resp_repair = await client.post(
                                f"{self.base_url}/chat/completions",
                                headers=headers,
                                json=repair_payload,
                            )
                            if resp_repair.status_code == 200:
                                data_rep = resp_repair.json()
                                rep_raw = data_rep.get("choices", [])[0]["message"]["content"]
                                rep_clean = self._clean_json_content(rep_raw)
                                rep_obj = schema.model_validate_json(rep_clean)
                                latency_rep = int((time.perf_counter() - start_time) * 1000)
                                telemetry = self._parse_telemetry(
                                    resp_repair, data_rep, latency_rep, self.primary_model, fallback_used=False
                                )
                                return rep_obj, telemetry
                        except (httpx.RequestError, KeyError, IndexError, TypeError, ValidationError) as rep_exc:
                            if isinstance(rep_exc, (KeyError, IndexError, TypeError, ValidationError)):
                                last_validation_error = rep_exc

            # Handle non-200 or validation failure: extract error information
            err_json: dict[str, Any] = {}
            error_msg = f"HTTP {resp.status_code}"
            try:
                err_json = resp.json()
                if isinstance(err_json, dict):
                    err_obj = err_json.get("error")
                    if isinstance(err_obj, dict) and "message" in err_obj:
                        error_msg = str(err_obj["message"])
                    elif "message" in err_json:
                        error_msg = str(err_json["message"])
            except (ValueError, KeyError):
                error_msg = resp.text[:200]

            # Fast-fail for authentication errors
            if resp.status_code == 401:
                raise BifrostAPIError(401, error_msg, body=resp.text)

            # Recovery Step A: Check if Groq returned 400 with 'failed_generation'
            # Groq's grammar validator includes the model's generated output in failed_generation
            # when it rejected it due to leading/trailing text or markdown fences.
            err_error = err_json.get("error", {}) if isinstance(err_json, dict) else {}
            failed_gen = (
                err_error.get("failed_generation")
                if isinstance(err_error, dict)
                else (err_json.get("failed_generation") if isinstance(err_json, dict) else None)
            )
            if failed_gen and isinstance(failed_gen, str):
                cleaned = self._clean_json_content(failed_gen)
                try:
                    structured_obj = schema.model_validate_json(cleaned)
                    telemetry = self._parse_telemetry(
                        resp,
                        err_json if isinstance(err_json, dict) else {},
                        latency_ms,
                        self.primary_model,
                        fallback_used=False,
                    )
                    return structured_obj, telemetry
                except ValidationError:
                    pass

            # Recovery Step B: Groq 400 JSON grammar/validation failure
            # When response_format is 'json_object', Groq server rejects markdown fences or reasoning tokens.
            # Retrying WITHOUT response_format lets the model return text which _clean_json_content extracts.
            is_json_grammar_error = (
                resp.status_code == 400
                and (
                    "failed to validate json" in error_msg.lower()
                    or "failed to generate json" in error_msg.lower()
                    or "json_validate_failed" in str(err_json).lower()
                )
            )

            if is_json_grammar_error:
                payload_no_rf = dict(payload)
                payload_no_rf.pop("response_format", None)
                try:
                    resp_retry = await client.post(
                        f"{self.base_url}/chat/completions",
                        headers=headers,
                        json=payload_no_rf,
                    )
                    if resp_retry.status_code == 200:
                        data_retry = resp_retry.json()
                        choices = data_retry.get("choices", [])
                        raw_content = choices[0]["message"]["content"]
                        cleaned_json = self._clean_json_content(raw_content)
                        structured_obj = schema.model_validate_json(cleaned_json)
                        latency_retry = int((time.perf_counter() - start_time) * 1000)
                        telemetry = self._parse_telemetry(
                            resp_retry, data_retry, latency_retry, self.primary_model, fallback_used=False
                        )
                        return structured_obj, telemetry
                except (httpx.RequestError, KeyError, IndexError, ValidationError):
                    pass

            # Recovery Step C: Handle 429 Rate Limit (Bounded Backoff Retries then Failover)
            if resp.status_code == 429:
                for _attempt in range(2):
                    wait_s = 2.0
                    retry_header = resp.headers.get("retry-after")
                    if retry_header and retry_header.isdigit():
                        wait_s = float(retry_header)
                    elif isinstance(err_json, dict):
                        extra = err_json.get("extra_fields") or {}
                        if isinstance(extra, dict) and extra.get("retry_after_ms"):
                            wait_s = float(extra["retry_after_ms"]) / 1000.0
                        elif "try again in" in error_msg.lower():
                            match = re.search(r"try again in ([\d\.]+)s", error_msg.lower())
                            if match:
                                wait_s = float(match.group(1))

                    # If wait time is short (<= 3s), sleep and retry primary model;
                    # otherwise failover immediately to fallback models to avoid freezing
                    if wait_s > 3.0:
                        break

                    await asyncio.sleep(min(3.0, wait_s + 0.2))
                    try:
                        resp_retry429 = await client.post(
                            f"{self.base_url}/chat/completions",
                            headers=headers,
                            json=payload,
                        )
                        resp = resp_retry429
                        if resp.status_code == 200:
                            data_retry429 = resp.json()
                            choices = data_retry429.get("choices", [])
                            raw_content = choices[0]["message"]["content"]
                            cleaned_json = self._clean_json_content(raw_content)
                            structured_obj = schema.model_validate_json(cleaned_json)
                            latency_retry429 = int((time.perf_counter() - start_time) * 1000)
                            telemetry = self._parse_telemetry(
                                resp, data_retry429, latency_retry429, self.primary_model, fallback_used=False
                            )
                            return structured_obj, telemetry
                        if resp.status_code != 429:
                            break
                        try:
                            err_json = resp.json()
                        except ValueError:
                            err_json = {}
                    except (httpx.RequestError, KeyError, IndexError, ValidationError) as exc_429:
                        if isinstance(exc_429, (KeyError, IndexError, ValidationError)):
                            last_validation_error = exc_429
                        break

            # Recovery Step D: Fallback model failover
            # If primary model failed (400, 429 rate limit, 404 provider error, 5xx outage, or validation error)
            # execute fallback across configured fallback model and provider-prefixed alias when unprefixed.
            fallback_candidates: list[str] = []
            if self.fallback_model and self.fallback_model != self.primary_model:
                fallback_candidates.append(self.fallback_model)

            # Check if failover was triggered by rate-limit (429), provider error, or 5xx outage
            is_fallback_worthy_error = (
                resp.status_code in (404, 403, 429, 500, 502, 503, 504)
                or "404 page not found" in error_msg.lower()
                or "not allowed" in error_msg.lower()
                or "rate limit" in error_msg.lower()
                or "too many requests" in error_msg.lower()
                or "tpm" in error_msg.lower()
            )
            if is_fallback_worthy_error:
                for m in (self.primary_model, self.fallback_model):
                    if m and "/" not in m:
                        groq_m = f"groq/{m}"
                        if groq_m not in fallback_candidates:
                            fallback_candidates.append(groq_m)

            for fb_model in fallback_candidates:
                fallback_payload = dict(payload)
                fallback_payload["model"] = fb_model
                fallback_payload.pop("fallbacks", None)
                try:
                    resp_fb = await client.post(
                        f"{self.base_url}/chat/completions",
                        headers=headers,
                        json=fallback_payload,
                    )
                    if resp_fb.status_code == 200:
                        data_fb = resp_fb.json()
                        choices = data_fb.get("choices", [])
                        raw_content = choices[0]["message"]["content"]
                        cleaned_json = self._clean_json_content(raw_content)
                        structured_obj = schema.model_validate_json(cleaned_json)
                        latency_fb = int((time.perf_counter() - start_time) * 1000)
                        telemetry = self._parse_telemetry(
                            resp_fb, data_fb, latency_fb, fb_model, fallback_used=True
                        )
                        return structured_obj, telemetry
                    elif resp_fb.status_code == 400:
                        # Retry fallback model without response_format
                        fallback_payload_no_rf = dict(fallback_payload)
                        fallback_payload_no_rf.pop("response_format", None)
                        resp_fb2 = await client.post(
                            f"{self.base_url}/chat/completions",
                            headers=headers,
                            json=fallback_payload_no_rf,
                        )
                        if resp_fb2.status_code == 200:
                            data_fb2 = resp_fb2.json()
                            choices = data_fb2.get("choices", [])
                            raw_content = choices[0]["message"]["content"]
                            cleaned_json = self._clean_json_content(raw_content)
                            structured_obj = schema.model_validate_json(cleaned_json)
                            latency_fb2 = int((time.perf_counter() - start_time) * 1000)
                            telemetry = self._parse_telemetry(
                                resp_fb2, data_fb2, latency_fb2, fb_model, fallback_used=True
                            )
                            return structured_obj, telemetry
                except (httpx.RequestError, KeyError, IndexError, ValidationError) as fb_exc:
                    if isinstance(fb_exc, (KeyError, IndexError, ValidationError)):
                        last_validation_error = fb_exc
                    continue

            # Consistent error semantics: raise BifrostValidationError when HTTP succeeded
            # but structured schema validation failed across all attempts.
            if resp.status_code == 200 and last_validation_error is not None:
                raise BifrostValidationError(
                    f"LLM response failed {schema.__name__} schema validation: {last_validation_error}"
                ) from last_validation_error

            # All attempts failed: raise detailed error
            raise BifrostAPIError(resp.status_code, error_msg, body=resp.text)


def _default_system_prompt() -> str | None:
    """Loads the canonical ARGUS planner SYSTEM_PROMPT lazily to avoid circular imports."""
    try:
        from engine.prompts import SYSTEM_PROMPT

        return SYSTEM_PROMPT
    except Exception:  # noqa: BLE001
        return None


class BifrostModelGateway:
    """Synchronous Bifrost adapter that retains the latest call telemetry.

    LangGraph nodes are synchronous, so this class bridges to the async
    ``BifrostClient`` and exposes ``last_telemetry`` for the orchestrator to
    persist into ``AssessmentState.telemetry`` and the final report.
    """

    def __init__(self, client: BifrostClient, system_prompt: str | None = None) -> None:
        self.client = client
        self.system_prompt = system_prompt if system_prompt is not None else _default_system_prompt()
        self.last_telemetry: BifrostTelemetry | None = None

    def __call__(self, prompt: str) -> AssessmentDecision:
        import asyncio
        import concurrent.futures

        self.last_telemetry = None
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        if loop and loop.is_running():
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                decision, telemetry = pool.submit(
                    lambda: asyncio.run(
                        self.client.complete_structured(
                            prompt,
                            AssessmentDecision,
                            system_prompt=self.system_prompt,
                        )
                    )
                ).result()
        else:
            decision, telemetry = asyncio.run(
                self.client.complete_structured(
                    prompt,
                    AssessmentDecision,
                    system_prompt=self.system_prompt,
                )
            )

        self.last_telemetry = telemetry
        return decision


def create_bifrost_model_gateway(
    client: BifrostClient,
    system_prompt: str | None = None,
) -> BifrostModelGateway:
    """Creates the synchronous model gateway used by the LangGraph orchestrator."""
    return BifrostModelGateway(client, system_prompt=system_prompt)
