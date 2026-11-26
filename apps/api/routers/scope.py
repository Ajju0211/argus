"""Scope parsing and pre-flight validation endpoint (Spec 12)."""

import json
from email.parser import BytesParser
from email.policy import default
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse

from apps.api.models import ScopeParseRequest, ScopeParseResponse
from apps.api.routers.assessments import verify_api_key
from core.scope.validator import MAX_SCOPE_BYTES, ScopeValidator

router = APIRouter(
    prefix="/api/v1/scope",
    tags=["scope"],
    dependencies=[Depends(verify_api_key)],
)


def _parse_bool_field(value: str) -> bool:
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _extract_multipart_fields(
    raw_content_type: str,
    body: bytes,
) -> tuple[str | bytes, str | None, str | None, str | None, str | None, bool]:
    """Extracts ALL parts from a multipart/form-data scope upload without dropping trailing fields."""
    raw_content: str | bytes = ""
    target_filename: str | None = None
    declared_type: str | None = None
    form_ports: str | None = None
    form_target: str | None = None
    use_ai: bool = True

    # The raw header must be used here: multipart boundaries are case-sensitive.
    msg = BytesParser(policy=default).parsebytes(
        b"Content-Type: " + raw_content_type.encode("latin-1") + b"\r\n\r\n" + body
    )
    for part in msg.iter_parts():
        cd = str(part.get("Content-Disposition", ""))
        name = part.get_param("name", header="Content-Disposition")
        if "filename=" in cd:
            target_filename = part.get_filename()
            declared_type = part.get_content_type()
            raw_content = part.get_payload(decode=True) or b""
        elif name in ("file_content", "content"):
            raw_content = part.get_payload(decode=True) or b""
            if declared_type is None:
                declared_type = part.get_content_type()
        elif name == "filename":
            target_filename = (part.get_payload(decode=True) or b"").decode(
                "utf-8", errors="replace"
            ).strip()
        elif name == "target":
            form_target = (part.get_payload(decode=True) or b"").decode(
                "utf-8", errors="replace"
            ).strip()
        elif name == "ports":
            form_ports = (part.get_payload(decode=True) or b"").decode(
                "utf-8", errors="replace"
            ).strip()
        elif name == "content_type":
            declared_type = (part.get_payload(decode=True) or b"").decode(
                "utf-8", errors="replace"
            ).strip()
        elif name == "use_ai":
            use_ai = _parse_bool_field(
                (part.get_payload(decode=True) or b"").decode("utf-8", errors="replace")
            )

    return raw_content, target_filename, declared_type, form_ports, form_target, use_ai


@router.post("/parse", response_model=ScopeParseResponse)
async def parse_scope_endpoint(request: Request) -> JSONResponse:
    """Parses arbitrary scope content (YAML, JSON, Markdown, prose, PDF) without launching an assessment.

    When ``use_ai=True``, routes both natural-language prompts and extracted file text
    through the AI scope interpreter first (with deterministic fallback + SEC-01 verification).

    Returns:
    - 200 OK: Valid scope with canonical SHA-256 hash and read-back summary.
    - 413 Payload Too Large: Content exceeds 1MB limit.
    - 422 Unprocessable Content: Semantically invalid, ambiguous, or unparseable scope.
    """
    body = await request.body()
    if len(body) > MAX_SCOPE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Scope payload size ({len(body)} bytes) exceeds 1MB limit.",
        )

    raw_content_type = request.headers.get("content-type", "")
    content_type = raw_content_type.lower()
    raw_content: str | bytes = ""
    target_filename: str | None = None
    declared_type: str | None = None
    form_ports: str | list[int] | None = None
    form_target: str | None = None
    use_ai: bool = True

    if "application/json" in content_type:
        try:
            data = json.loads(body.decode("utf-8"))
            req = ScopeParseRequest.model_validate(data)
            raw_content = req.file_content or ""
            target_filename = req.filename
            declared_type = req.content_type
            form_ports = req.ports
            form_target = req.target
            use_ai = req.use_ai
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Malformed JSON request body: {exc}",
            ) from exc
    elif "multipart/form-data" in content_type:
        try:
            (
                raw_content,
                target_filename,
                declared_type,
                form_ports,
                form_target,
                use_ai,
            ) = _extract_multipart_fields(raw_content_type, body)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Failed to parse multipart upload: {exc}",
            ) from exc
    else:
        raw_content = body.decode("utf-8", errors="replace")
        declared_type = content_type.split(";", 1)[0].strip() or None

    # Always run deterministic intake first (enforces 1MB cap, binary/encrypted PDF refusal,
    # and clean text extraction for PDFs/Markdown/YAML/JSON/plaintext).
    result = ScopeValidator.parse_input(
        raw_content,
        filename=target_filename,
        ports=form_ports,
        target=form_target,
        content_type=declared_type,
    )

    is_fatal_intake_error = bool(
        result.errors
        and any(
            token in err.lower()
            for err in result.errors
            for token in ("unsupported", "scanned", "binary", "encrypted", "no text found", "could not be read", "valid utf-8")
        )
    )

    # Prefer safely extracted intake text (critical for PDFs so raw PDF bytes are never sent to AI).
    ai_input_text = (
        result.extracted_text
        if result.extracted_text
        else (raw_content if isinstance(raw_content, str) else raw_content.decode("utf-8", errors="replace"))
    )

    # Do not override strict YAML/JSON semantic rejections (e.g. ambiguity or expiry)
    is_strict_semantic_rejection = (
        result.format_detected in ("YAML", "JSON")
        and any(
            token in err.lower()
            for err in result.errors
            for token in ("ambiguity", "expired", "prohibited")
        )
    )

    # If the document is ALREADY a valid, schema-compliant YAML or JSON ScopeDocument,
    # preserve its exact YAML/JSON schema structure, format_detected, and deterministic hash.
    is_already_structured_valid = (
        result.is_valid and result.format_detected in ("YAML", "JSON")
    )

    # Route to AI interpretation whenever use_ai=True (for natural-language prompts, markdown,
    # plaintext, PDFs, or loose/unstructured YAML/JSON files) or whenever deterministic parsing
    # could not produce a valid scope.
    should_attempt_ai = (
        not is_already_structured_valid
        and (use_ai or not result.is_valid)
        and not is_strict_semantic_rejection
        and not is_fatal_intake_error
        and bool(ai_input_text.strip())
    )

    if should_attempt_ai:
        from core.scope.interpretation import interpret_natural_language_scope

        try:
            ai_result = await interpret_natural_language_scope(
                ai_input_text,
                filename=target_filename,
                ports=form_ports,
                target=form_target,
                content_type=declared_type,
                file_type=result.file_type if result.file_type != "UNKNOWN" else None,
                intake_sha256=result.intake_sha256,
                intake_size_bytes=result.intake_size_bytes or None,
            )
            if ai_result.is_valid:
                result = ai_result
            elif not result.is_valid and ai_result.errors:
                result = ai_result
        except Exception:
            pass

    payload = result.model_dump(mode="json")

    if not result.is_valid:
        return JSONResponse(content=payload, status_code=status.HTTP_422_UNPROCESSABLE_ENTITY)

    return JSONResponse(content=payload, status_code=status.HTTP_200_OK)


@router.post("/interpret", response_model=ScopeParseResponse)
async def interpret_scope_endpoint(request: Request) -> JSONResponse:
    """Explicitly uses AI models to interpret natural-language scope descriptions or uploaded files.

    Converts plain English, Markdown, YAML, JSON, or text-based PDF files into a structured
    ScopeDocument and verifies it against the SEC-01 Policy Engine.
    """
    body = await request.body()
    if len(body) > MAX_SCOPE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Scope payload size ({len(body)} bytes) exceeds 1MB limit.",
        )

    raw_content_type = request.headers.get("content-type", "")
    content_type = raw_content_type.lower()
    raw_content: str | bytes = ""
    target_filename: str | None = None
    form_ports: str | list[int] | None = None
    form_target: str | None = None
    declared_type: str | None = None

    if "application/json" in content_type:
        try:
            data = json.loads(body.decode("utf-8"))
            req = ScopeParseRequest.model_validate(data)
            raw_content = req.file_content or ""
            target_filename = req.filename
            form_ports = req.ports
            form_target = req.target
            declared_type = req.content_type
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Malformed JSON request body: {exc}",
            ) from exc
    elif "multipart/form-data" in content_type:
        try:
            (
                raw_content,
                target_filename,
                declared_type,
                form_ports,
                form_target,
                _,
            ) = _extract_multipart_fields(raw_content_type, body)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Failed to parse multipart upload: {exc}",
            ) from exc
    else:
        raw_content = body.decode("utf-8", errors="replace")
        declared_type = content_type.split(";", 1)[0].strip() or None

    # Use sandboxed intake to extract clean text from files (including text-based PDFs)
    # and reject binary/corrupt/empty uploads before invoking AI.
    from core.scope.intake import ScopeIntakeError, read_scope_intake

    try:
        intake = read_scope_intake(
            raw_content,
            filename=target_filename,
            declared_type=declared_type,
        )
    except ScopeIntakeError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    from core.scope.interpretation import interpret_natural_language_scope

    result = await interpret_natural_language_scope(
        intake.text,
        filename=intake.filename,
        ports=form_ports,
        target=form_target,
        content_type=intake.declared_type,
        file_type=intake.file_type,
        intake_sha256=intake.sha256,
        intake_size_bytes=intake.size_bytes,
    )

    payload = result.model_dump(mode="json")
    if not result.is_valid:
        return JSONResponse(content=payload, status_code=status.HTTP_422_UNPROCESSABLE_ENTITY)

    return JSONResponse(content=payload, status_code=status.HTTP_200_OK)
