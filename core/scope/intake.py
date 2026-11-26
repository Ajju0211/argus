"""Deterministic, sandboxed scope intake.

This module is the only entry point for raw scope content. It accepts any bytes or
pasted text, records only intake metadata (filename, declared type, size, SHA-256),
and either extracts deterministic text for the scope parser or rejects the input
with a named refusal reason.

No execution, rendering, embedded-content following, or network access happens here.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

MAX_SCOPE_BYTES = 1024 * 1024  # 1MB anti-DoS cap; input is never truncated.

UNSUPPORTED_FORMAT_MESSAGE = (
    "Unsupported format. Upload a text, Markdown, YAML, JSON, or text-based PDF, "
    "or paste the scope as text."
)
NO_PDF_TEXT_MESSAGE = "No text found in PDF. Paste or upload a text document."
PDF_ENCRYPTED_MESSAGE = "Encrypted PDF is not accepted. Paste or upload a text document."
PDF_CORRUPT_MESSAGE = "PDF could not be read. Paste or upload a text document."
PDF_UNAVAILABLE_MESSAGE = (
    "PDF text extraction is unavailable in this environment. Paste or upload a text document."
)
NON_UTF8_MESSAGE = "Input is not valid UTF-8 text."
BINARY_TEXT_MESSAGE = "Input contains binary data and cannot be read as scope text."
EMPTY_MESSAGE = "Scope content is empty."
WHITESPACE_MESSAGE = "Scope content is whitespace only."

_ALLOWED_TEXT_EXTENSIONS = frozenset({".txt", ".md", ".markdown", ".yaml", ".yml", ".json"})
_PDF_EXTENSIONS = frozenset({".pdf"})

# Formats that are explicitly outside the reader allow-list. Their content is never
# interpreted, rendered, or unpacked; the raw bytes are only classified.
_KNOWN_BINARY_MAGIC: tuple[bytes, ...] = (
    b"PK\x03\x04",  # zip / docx / xlsx / pptx / jar
    b"PK\x05\x06",  # empty zip
    b"PK\x07\x08",  # spanned zip
    b"\x89PNG\r\n\x1a\n",
    b"GIF87a",
    b"GIF89a",
    b"\xff\xd8\xff",  # jpeg
    b"BM",  # bmp
    b"Rar!\x1a\x07",
    b"7z\xbc\xaf\x27\x1c",
    b"\x1f\x8b",  # gzip
    b"\x7fELF",
    b"\xca\xfe\xba\xbe",  # java class / mach-o fat
    b"\xcf\xfa\xed\xfe",  # mach-o 64
    b"\xfe\xed\xfa\xcf",  # mach-o 64 big endian
    b"MZ",  # PE executable
    b"\x00asm",  # webassembly
)

_SCOPE_STRUCTURE_KEYS = frozenset(
    {
        "targets",
        "allowed_hosts",
        "allowed_subnets",
        "denied_hosts",
        "target",
        "ports",
        "allowed_ports",
        "target_ports",
        "actions",
        "allowed_actions",
        "permitted_actions",
        "action_categories",
        "schema_version",
        "assessment_id",
        "authorized_chain",
        "chain",
        "objective",
    }
)


class ScopeIntakeError(ValueError):
    """Raised when raw scope input cannot be accepted by the intake allow-list."""


@dataclass(frozen=True)
class ScopeIntake:
    """Immutable record of accepted intake bytes and deterministic extracted text."""

    text: str
    file_type: str
    filename: str | None
    declared_type: str | None
    size_bytes: int
    sha256: str
    raw: bytes = field(repr=False, default=b"")


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _suffix(filename: str | None) -> str:
    return Path(filename).suffix.lower() if filename else ""


def _looks_like_known_binary(raw: bytes) -> bool:
    return any(raw.startswith(magic) for magic in _KNOWN_BINARY_MAGIC)


def _contains_binary_text(text: str) -> bool:
    """Detect NUL bytes or a high ratio of non-printable control characters."""
    if "\x00" in text:
        return True
    controls = sum(
        1 for char in text if ord(char) < 32 and char not in ("\n", "\r", "\t", "\f", "\b")
    )
    return controls > 0 and controls / max(len(text), 1) > 0.02


def _detect_text_format(text: str, suffix: str) -> str:
    """Detect the text format from content first, with the extension as a hint only."""
    stripped = text.lstrip()

    if stripped.startswith("{") or stripped.startswith("["):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, (dict, list)):
                return "JSON"
        except Exception:
            pass

    if suffix == ".json":
        try:
            parsed = json.loads(text)
            if isinstance(parsed, (dict, list)):
                return "JSON"
        except Exception:
            pass

    try:
        parsed_yaml: Any = yaml.safe_load(text)
    except Exception:
        parsed_yaml = None

    if isinstance(parsed_yaml, dict):
        if suffix in (".yaml", ".yml") or set(parsed_yaml).intersection(_SCOPE_STRUCTURE_KEYS):
            return "YAML"

    if (
        suffix in (".md", ".markdown")
        or re.search(r"^#{1,6}\s+", text, re.MULTILINE)
        or "```" in text
    ):
        return "MARKDOWN"

    return "PLAINTEXT"


def _extract_pdf_text(raw: bytes) -> str:
    """Extract the text layer from a PDF. No OCR, no partial parse, no embedded content."""
    try:
        import pypdf  # imported lazily so environments without PDF support stay healthy
    except ImportError as exc:  # pragma: no cover - exercised only where pypdf is absent
        raise ScopeIntakeError(PDF_UNAVAILABLE_MESSAGE) from exc

    try:
        reader = pypdf.PdfReader(io.BytesIO(raw))
        if getattr(reader, "is_encrypted", False):
            raise ScopeIntakeError(PDF_ENCRYPTED_MESSAGE)

        pages: list[str] = []
        for page in reader.pages:
            extracted = page.extract_text()
            pages.append(extracted or "")
    except ScopeIntakeError:
        raise
    except Exception as exc:
        raise ScopeIntakeError(PDF_CORRUPT_MESSAGE) from exc

    text = "\n".join(pages).strip()
    if not text:
        raise ScopeIntakeError(NO_PDF_TEXT_MESSAGE)
    return text


def read_scope_intake(
    raw_content: str | bytes,
    *,
    filename: str | None = None,
    declared_type: str | None = None,
) -> ScopeIntake:
    """Classify raw input and return deterministic extracted text or raise ScopeIntakeError.

    The raw bytes are hashed and measured before classification. Oversize input is
    refused outright; nothing is truncated.
    """
    raw = raw_content.encode("utf-8") if isinstance(raw_content, str) else bytes(raw_content)
    size_bytes = len(raw)
    digest = _sha256(raw)
    suffix = _suffix(filename)

    def accept(text: str, file_type: str) -> ScopeIntake:
        return ScopeIntake(
            text=text,
            file_type=file_type,
            filename=filename,
            declared_type=declared_type,
            size_bytes=size_bytes,
            sha256=digest,
            raw=raw,
        )

    if size_bytes == 0:
        raise ScopeIntakeError(EMPTY_MESSAGE)

    if size_bytes > MAX_SCOPE_BYTES:
        raise ScopeIntakeError(
            f"Scope payload size ({size_bytes} bytes) exceeds the strict 1MB limit "
            f"({MAX_SCOPE_BYTES} bytes)."
        )

    # PDF is detected by content. A .pdf that is not a PDF is mislabelled and refused.
    if raw.startswith(b"%PDF-"):
        return accept(_extract_pdf_text(raw), "PDF")

    if suffix in _PDF_EXTENSIONS:
        raise ScopeIntakeError(UNSUPPORTED_FORMAT_MESSAGE)

    if _looks_like_known_binary(raw):
        raise ScopeIntakeError(UNSUPPORTED_FORMAT_MESSAGE)

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        if suffix in _ALLOWED_TEXT_EXTENSIONS or not filename:
            raise ScopeIntakeError(NON_UTF8_MESSAGE) from exc
        raise ScopeIntakeError(UNSUPPORTED_FORMAT_MESSAGE) from exc

    if not text.strip():
        raise ScopeIntakeError(WHITESPACE_MESSAGE)

    if _contains_binary_text(text):
        if suffix in _ALLOWED_TEXT_EXTENSIONS or not filename:
            raise ScopeIntakeError(BINARY_TEXT_MESSAGE)
        raise ScopeIntakeError(UNSUPPORTED_FORMAT_MESSAGE)

    # Content is text, but an unknown extension is outside the reader allow-list.
    if suffix and suffix not in _ALLOWED_TEXT_EXTENSIONS:
        raise ScopeIntakeError(UNSUPPORTED_FORMAT_MESSAGE)

    return accept(text, _detect_text_format(text, suffix))
