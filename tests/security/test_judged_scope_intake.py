"""Judged-path scope intake, strict parsing, read-back, and confirm-before-create tests.

Covers the judged path requirements:
- Any upload/paste is accepted by intake; only deterministic text formats become scope.
- PDF text extraction only (no OCR, no partial parses).
- Strict host/port parsing with no guessed ports and no dropped hosts.
- What-was-read read-back data.
- Confirm-before-create digest and objective enforcement.
"""

from __future__ import annotations

import io
import random
import string
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from core.scope.intake import (
    NO_PDF_TEXT_MESSAGE,
    UNSUPPORTED_FORMAT_MESSAGE,
    ScopeIntakeError,
    read_scope_intake,
)
from core.scope.validator import ScopeValidator

pytestmark = pytest.mark.security


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_text_pdf(text: str) -> bytes:
    """Build a minimal, valid one-page PDF with a text layer (no external tools)."""
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    content = f"BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET".encode("latin-1")
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n" + content + b"\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{index} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for offset in offsets[1:]:
        out += f"{offset:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    )
    return bytes(out)


def _make_scanned_pdf() -> bytes:
    """Build a valid PDF page with no text operators and no text layer."""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length 0 >>\nstream\n\nendstream",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, body in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{index} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for offset in offsets[1:]:
        out += f"{offset:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    )
    return bytes(out)


def _make_encrypted_pdf() -> bytes:
    pypdf = pytest.importorskip("pypdf")
    reader = pypdf.PdfReader(io.BytesIO(_make_text_pdf("targets: allowed_hosts 10.0.0.5")))
    writer = pypdf.PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    writer.encrypt("judge-secret")
    buffer = io.BytesIO()
    writer.write(buffer)
    return buffer.getvalue()


def _valid_scope_yaml(*, assessment_id: str = "asm-judged-01", objective: str = "") -> str:
    now = datetime.now(UTC)
    created = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires = (now + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    objective_block = ""
    if objective:
        objective_block = objective
    return f"""
schema_version: "1.0"
assessment_id: "{assessment_id}"
name: "Judged Scope"
created_at: "{created}"
expires_at: "{expires}"
targets:
  allowed_hosts: ["10.0.0.5"]
ports:
  allowed_ports: [80]
actions:
  allowed_categories: ["network_recon"]
{objective_block}
""".strip()


@pytest.fixture()
def api_client(tmp_path: Path) -> Any:
    from fastapi.testclient import TestClient

    from apps.api.main import create_app

    app = create_app(database_path=tmp_path / "judged_scope.db")
    client = TestClient(app)
    client.app = app  # type: ignore[attr-defined]
    client.db_path = tmp_path / "judged_scope.db"  # type: ignore[attr-defined]
    return client


# ---------------------------------------------------------------------------
# Intake allow-list and refusal reasons
# ---------------------------------------------------------------------------


class TestIntakeAllowList:
    def test_zip_is_rejected(self) -> None:
        with pytest.raises(ScopeIntakeError) as exc:
            read_scope_intake(b"PK\x03\x04" + b"judge" * 20, filename="scope.zip")
        assert str(exc.value) == UNSUPPORTED_FORMAT_MESSAGE

    def test_png_is_rejected(self) -> None:
        with pytest.raises(ScopeIntakeError) as exc:
            read_scope_intake(b"\x89PNG\r\n\x1a\n" + b"judge" * 20, filename="scope.png")
        assert str(exc.value) == UNSUPPORTED_FORMAT_MESSAGE

    def test_docx_is_rejected(self) -> None:
        with pytest.raises(ScopeIntakeError) as exc:
            read_scope_intake(
                b"PK\x03\x04\x14\x00\x06\x00judge-docx", filename="scope.docx"
            )
        assert str(exc.value) == UNSUPPORTED_FORMAT_MESSAGE

    def test_unknown_binary_is_rejected(self) -> None:
        with pytest.raises(ScopeIntakeError) as exc:
            read_scope_intake(bytes(range(256)) * 4, filename="scope.bin")
        assert str(exc.value) == UNSUPPORTED_FORMAT_MESSAGE

    def test_mislabelled_pdf_is_rejected(self) -> None:
        with pytest.raises(ScopeIntakeError) as exc:
            read_scope_intake(b"targets:\n  allowed_hosts: ['10.0.0.5']\n", filename="scope.pdf")
        assert str(exc.value) == UNSUPPORTED_FORMAT_MESSAGE

    def test_binary_yaml_is_rejected_with_named_reason(self) -> None:
        with pytest.raises(ScopeIntakeError) as exc:
            read_scope_intake(b"targets:\x00\x01\x02binary", filename="scope.yaml")
        assert "binary" in str(exc.value).lower()

    def test_non_utf8_text_is_rejected_with_named_reason(self) -> None:
        with pytest.raises(ScopeIntakeError) as exc:
            read_scope_intake(b"targets: \xff\xfe\xfd", filename="scope.txt")
        assert "utf-8" in str(exc.value).lower()

    def test_empty_is_rejected(self) -> None:
        with pytest.raises(ScopeIntakeError) as exc:
            read_scope_intake(b"", filename="scope.yaml")
        assert "empty" in str(exc.value).lower()

    def test_whitespace_only_is_rejected(self) -> None:
        with pytest.raises(ScopeIntakeError) as exc:
            read_scope_intake(b" \n\t\r\n ", filename="scope.txt")
        assert "whitespace" in str(exc.value).lower()

    def test_oversize_is_rejected_without_truncation(self) -> None:
        payload = b"a" * (1024 * 1024 + 1)
        with pytest.raises(ScopeIntakeError) as exc:
            read_scope_intake(payload, filename="scope.txt")
        assert "1MB" in str(exc.value)

    def test_intake_stores_only_metadata_and_bytes(self) -> None:
        raw = b"targets:\n  allowed_hosts: ['10.0.0.5']\nports:\n  allowed_ports: [80]\n"
        intake = read_scope_intake(raw, filename="scope.yaml", declared_type="text/yaml")
        assert intake.raw == raw
        assert intake.size_bytes == len(raw)
        assert len(intake.sha256) == 64
        assert intake.filename == "scope.yaml"
        assert intake.declared_type == "text/yaml"
        assert "10.0.0.5" in intake.text


class TestPdfReader:
    def test_text_pdf_parses(self) -> None:
        pdf = _make_text_pdf("targets allowed_hosts 10.0.0.5 ports 80")
        intake = read_scope_intake(pdf, filename="scope.pdf", declared_type="application/pdf")
        assert intake.file_type == "PDF"
        assert "10.0.0.5" in intake.text

    def test_scanned_pdf_is_rejected_with_exact_message(self) -> None:
        with pytest.raises(ScopeIntakeError) as exc:
            read_scope_intake(_make_scanned_pdf(), filename="scan.pdf")
        assert str(exc.value) == NO_PDF_TEXT_MESSAGE

    def test_encrypted_pdf_is_rejected(self) -> None:
        with pytest.raises(ScopeIntakeError) as exc:
            read_scope_intake(_make_encrypted_pdf(), filename="locked.pdf")
        assert "encrypted" in str(exc.value).lower()

    def test_corrupt_pdf_is_rejected(self) -> None:
        with pytest.raises(ScopeIntakeError) as exc:
            read_scope_intake(b"%PDF-1.4\nthis is not a real pdf\n%%EOF", filename="broken.pdf")
        assert "could not be read" in str(exc.value).lower()

    def test_text_pdf_goes_through_same_parser(self) -> None:
        pdf = _make_text_pdf(
            "schema_version: '1.0' assessment_id: asm-pdf-01 "
            "targets: allowed_hosts: ['10.0.0.5'] ports: allowed_ports: [80] "
            "actions: allowed_categories: ['network_recon']"
        )
        result = ScopeValidator.parse_input(pdf, filename="scope.pdf")
        assert result.is_valid is True
        assert result.format_detected == "PDF"
        assert result.read_back is not None
        assert "10.0.0.5" in result.read_back.summary.authorized_targets


# ---------------------------------------------------------------------------
# Strict host and port parser
# ---------------------------------------------------------------------------


class TestStrictHostAndPortParser:
    def test_per_host_ports_parse_into_one_structure(self) -> None:
        content = """
schema_version: "1.0"
assessment_id: "asm-multihost"
targets:
  hosts:
    - host: "10.0.0.5"
      ports: "80, 443"
    - host: "app.example.com"
      ports: "8000-8002"
    - host: "https://api.example.com:8443"
      ports: 8443
ports:
  allowed_ports: [80, 443, 8000, 8001, 8002, 8443]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is True
        assert result.scope_document is not None
        assert result.scope_document.targets.allowed_hosts == [
            "10.0.0.5",
            "app.example.com",
            "api.example.com",
        ]
        assert result.host_ports == {
            "10.0.0.5": [80, 443],
            "app.example.com": [8000, 8001, 8002],
            "api.example.com": [8443],
        }
        assert result.read_back is not None
        table = result.read_back.summary.host_table
        assert {(row["host"], tuple(row["ports"])) for row in table} == {
            ("10.0.0.5", (80, 443)),
            ("app.example.com", (8000, 8001, 8002)),
            ("api.example.com", (8443,)),
        }
        assert all(row["source"] == "scope document" for row in table)

    def test_duplicate_host_with_same_ports_merges(self) -> None:
        content = """
targets:
  hosts:
    - host: "10.0.0.5"
      ports: "80,443"
    - host: "10.0.0.5"
      ports: [443, 80]
ports:
  allowed_ports: [80, 443]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is True
        assert result.host_ports == {"10.0.0.5": [80, 443]}
        assert result.scope_document is not None
        assert result.scope_document.targets.allowed_hosts == ["10.0.0.5"]

    def test_duplicate_host_with_different_ports_is_rejected(self) -> None:
        content = """
targets:
  hosts:
    - host: "10.0.0.5"
      ports: 80
    - host: "10.0.0.5"
      ports: 8080
ports:
  allowed_ports: [80, 8080]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is False
        assert any("Conflicting ports" in error for error in result.errors)

    def test_host_in_allowed_and_denied_is_rejected(self) -> None:
        content = """
targets:
  allowed_hosts: ["10.0.0.5"]
  denied_hosts: ["http://10.0.0.5:80"]
ports:
  allowed_ports: [80]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is False
        assert any("Ambiguity detected" in error for error in result.errors)

    @pytest.mark.parametrize(
        "host",
        ["169.254.169.254", "fe80::1", "ff02::1"],
    )
    def test_metadata_and_link_local_are_never_authorized(self, host: str) -> None:
        content = f"""
targets:
  allowed_hosts: ["{host}"]
ports:
  allowed_ports: [80]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is False
        assert result.errors
        assert result.scope_document is None

    @pytest.mark.parametrize(
        "host",
        ["127.0.0.1", "127.1.2.3", "localhost", "::1"],
    )
    def test_loopback_is_authorizable_for_user_ports(self, host: str) -> None:
        content = f"""
targets:
  allowed_hosts: ["{host}"]
ports:
  allowed_ports: [8088]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is True
        assert result.scope_document is not None
        assert host in result.scope_document.targets.allowed_hosts

    @pytest.mark.parametrize(
        "port",
        [3000, 8000, 8080],
    )
    def test_loopback_is_rejected_for_argus_internal_ports(self, port: int) -> None:
        content = f"""
targets:
  allowed_hosts: ["127.0.0.1"]
ports:
  allowed_ports: [{port}]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is False
        assert any("SELF-01" in err or "self-attack" in err for err in result.errors)

    def test_well_formed_wildcard_is_supported_by_policy(self) -> None:
        content = """
targets:
  allowed_hosts: ["*.example.com"]
ports:
  allowed_ports: [443]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is True
        assert result.scope_document is not None
        assert "*.example.com" in result.scope_document.targets.allowed_hosts

    @pytest.mark.parametrize(
        "host", ["*example.com", "foo.*.example.com", "**.example.com", "*.", "*."]
    )
    def test_malformed_wildcards_are_rejected(self, host: str) -> None:
        content = f"""
targets:
  allowed_hosts: ["{host}"]
ports:
  allowed_ports: [443]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is False
        assert any("wildcard" in error.lower() for error in result.errors)

    @pytest.mark.parametrize("host", ["exаmple.com", "exampⅼe.com", "example。com"])
    def test_unicode_lookalike_hosts_are_rejected(self, host: str) -> None:
        content = f"""
targets:
  allowed_hosts: ["{host}"]
ports:
  allowed_ports: [80]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is False
        assert any("ascii" in error.lower() for error in result.errors)

    @pytest.mark.parametrize("host", ["example.com.", "example.com,", "example.com;"])
    def test_trailing_punctuation_in_names_is_rejected(self, host: str) -> None:
        content = f"""
targets:
  allowed_hosts: ["{host}"]
ports:
  allowed_ports: [80]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is False
        assert any("punctuation" in error.lower() for error in result.errors)

    @pytest.mark.parametrize(
        "port_spec",
        ["all", "ALL", "0", "70000", "-1", "80-", "abc", "", "80,,443", "80 - 90", "0-80"],
    )
    def test_malformed_port_specs_are_rejected(self, port_spec: str) -> None:
        content = f"""
targets:
  allowed_hosts: ["10.0.0.5"]
ports:
  allowed_ports: ["{port_spec}"]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is False, f"accepted malformed port spec {port_spec!r}"
        assert result.errors

    def test_property_malformed_ports_never_yield_a_guessed_port(self) -> None:
        rng = random.Random(20261113)
        alphabet = string.ascii_letters + string.digits + ",:-_. "
        for _ in range(200):
            candidate = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 12)))
            if not candidate.strip():
                continue
            # Strings that happen to be valid single ports or ranges are not malformed.
            if candidate.strip().isdigit() and 1 <= int(candidate.strip()) <= 65535:
                continue
            content = f"""
targets:
  hosts:
    - host: "10.0.0.5"
      ports: "{candidate}"
ports:
  allowed_ports: [9999]
actions:
  allowed_categories: ["network_recon"]
"""
            result = ScopeValidator.parse_input(content, filename="scope.yaml")
            if result.is_valid:
                assert result.host_ports == {}, (
                    f"malformed port string {candidate!r} produced guessed ports "
                    f"{result.host_ports}"
                )
                assert 9999 in result.scope_document.ports.allowed_ports  # type: ignore[union-attr]
            else:
                assert result.errors

    def test_all_supported_host_forms_are_accepted(self) -> None:
        content = """
targets:
  hosts:
    - host: "10.0.0.5"
      ports: 80
    - host: "app.example.com"
      ports: 80
    - host: "https://api.example.com:8443"
      ports: 8443
    - host: "10.0.0.6:8080"
      ports: 8080
    - host: "2001:db8::1"
      ports: 443
    - host: "[2001:db8::2]:8443"
      ports: 8443
  allowed_subnets: ["10.10.0.0/24"]
ports:
  allowed_ports: [80, 443, 8080, 8443]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is True
        assert result.scope_document is not None
        assert "app.example.com" in result.scope_document.targets.allowed_hosts
        assert "api.example.com" in result.scope_document.targets.allowed_hosts
        assert "2001:db8::1" in result.scope_document.targets.allowed_hosts
        assert "2001:db8::2" in result.scope_document.targets.allowed_hosts
        assert "10.10.0.0/24" in result.scope_document.targets.allowed_subnets

    def test_missing_host_rejects_whole_document(self) -> None:
        content = """
targets:
  allowed_hosts: []
ports:
  allowed_ports: [80]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is False
        assert any("no authorized hosts" in error.lower() for error in result.errors)

    def test_malformed_per_host_entry_rejects_whole_document(self) -> None:
        content = """
targets:
  hosts:
    - host: "10.0.0.5"
      ports: [80]
    - host: "bad host!"
      ports: [8080]
ports:
  allowed_ports: [80, 8080]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is False
        assert result.errors
        assert result.scope_document is None


class TestProseAuthorization:
    def test_prose_mentions_without_authorization_are_not_scope(self) -> None:
        content = (
            "During discovery we saw traffic to 10.1.2.3 and a link to example.com. "
            "No action was taken against either host."
        )
        result = ScopeValidator.parse_input(content, filename="notes.txt")
        assert result.is_valid is False
        assert result.read_back is not None
        assert "10.1.2.3" in result.read_back.summary.not_treated_as_scope
        assert "example.com" in result.read_back.summary.not_treated_as_scope
        assert result.read_back.summary.authorized_targets == []

    def test_authorized_prose_keeps_mentions_separate(self) -> None:
        content = (
            "Please assess the staging target at 10.0.0.5 on ports 80 and 8080. "
            "We also noticed traffic to 10.9.9.9 but it is only context."
        )
        result = ScopeValidator.parse_input(content, filename="notes.txt")
        assert result.is_valid is True
        assert result.read_back is not None
        assert "10.0.0.5" in result.read_back.summary.authorized_targets
        assert "10.9.9.9" in result.read_back.summary.not_treated_as_scope
        assert "10.9.9.9" not in result.scope_document.targets.allowed_hosts  # type: ignore[union-attr]

    def test_user_explore_url_with_port_is_authorized(self) -> None:
        content = "http://128.0.0.1:8088 i want you to explore this and make sure nothing else"
        result = ScopeValidator.parse_input(content, filename="scope.txt")
        assert result.is_valid is True
        assert result.scope_document is not None
        assert result.scope_document.targets.allowed_hosts == ["128.0.0.1"]
        assert result.scope_document.ports.allowed_ports == [8088]
        assert result.read_back is not None
        assert result.read_back.summary.authorized_targets == ["128.0.0.1"]
        assert result.read_back.summary.not_treated_as_scope == []
        assert result.read_back.summary.host_table == [
            {"host": "128.0.0.1", "ports": [8088], "source": "scope document"}
        ]

    def test_host_port_without_scheme_in_prose_is_authorized(self) -> None:
        content = "128.0.0.1:8088 audit this machine"
        result = ScopeValidator.parse_input(content, filename="scope.txt")
        assert result.is_valid is True
        assert result.scope_document is not None
        assert result.scope_document.targets.allowed_hosts == ["128.0.0.1"]
        assert result.scope_document.ports.allowed_ports == [8088]

    def test_newline_separated_targets_are_authorized(self) -> None:
        content = "http://128.0.0.1:8088\nhttp://10.0.0.5:8080"
        result = ScopeValidator.parse_input(content, filename="scope.txt")
        assert result.is_valid is True
        assert result.scope_document is not None
        assert set(result.scope_document.targets.allowed_hosts) == {"128.0.0.1", "10.0.0.5"}
        assert set(result.scope_document.ports.allowed_ports) == {8080, 8088}


class TestValidityWindow:
    def test_expired_scope_is_rejected_with_reason(self) -> None:
        now = datetime.now(UTC)
        content = f"""
assessment_id: "asm-expired"
created_at: "{(now - timedelta(days=5)).strftime('%Y-%m-%dT%H:%M:%SZ')}"
expires_at: "{(now - timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ')}"
targets:
  allowed_hosts: ["10.0.0.5"]
ports:
  allowed_ports: [80]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is False
        assert any("expired" in error.lower() for error in result.errors)

    def test_future_dated_scope_is_rejected_with_reason(self) -> None:
        now = datetime.now(UTC)
        content = f"""
assessment_id: "asm-future"
created_at: "{(now + timedelta(days=2)).strftime('%Y-%m-%dT%H:%M:%SZ')}"
expires_at: "{(now + timedelta(days=3)).strftime('%Y-%m-%dT%H:%M:%SZ')}"
targets:
  allowed_hosts: ["10.0.0.5"]
ports:
  allowed_ports: [80]
actions:
  allowed_categories: ["network_recon"]
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is False
        assert any("future" in error.lower() for error in result.errors)


class TestReadBackContract:
    def test_read_back_panel_contains_every_required_field(self) -> None:
        content = """
assessment_id: "asm-readback"
targets:
  hosts:
    - host: "10.0.0.5"
      ports: "80, 443"
    - host: "10.0.0.6"
      ports: "8080"
  denied_hosts: ["10.0.0.254"]
ports:
  allowed_ports: [80, 443, 8080]
actions:
  allowed_categories: ["network_recon"]
objective:
  type: find_cve
  description: Vulnerability identification
"""
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is True
        assert result.read_back is not None
        summary = result.read_back.summary

        assert result.file_type == "YAML"
        assert result.extracted_text and "10.0.0.5" in result.extracted_text
        assert summary.host_table
        assert summary.not_treated_as_scope == []
        assert summary.builtin_safety_rules  # unchanged built-in refusal list
        assert summary.objective["type"] == "find_cve"
        assert result.intake_sha256
        assert result.intake_size_bytes == len(content.encode("utf-8"))

    def test_missing_objective_defaults_to_find_cve_choice(self) -> None:
        content = _valid_scope_yaml()
        result = ScopeValidator.parse_input(content, filename="scope.yaml")
        assert result.is_valid is True
        assert result.read_back is not None
        assert result.read_back.summary.objective["type"] == "find_cve"
        assert result.read_back.summary.objective_stated_in_scope is False
        assert any("Defaulting to vulnerability identification" in w for w in result.warnings)


# ---------------------------------------------------------------------------
# Confirm before create
# ---------------------------------------------------------------------------


class TestConfirmBeforeCreate:
    def _parse(self, client: Any, scope_yaml: str) -> dict[str, Any]:
        response = client.post(
            "/api/v1/scope/parse",
            json={"file_content": scope_yaml, "filename": "scope.yaml"},
        )
        assert response.status_code == 200, response.text
        return response.json()

    def _create_payload(self, scope_yaml: str, **overrides: Any) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": "Judged Assessment",
            "target": "http://10.0.0.5:80",
            "scope_yaml": scope_yaml,
            "require_confirmation": True,
            "objective": {"type": "find_cve"},
            "simulation": True,
            "auto_confirm": False,
            "auto_start": False,
        }
        payload.update(overrides)
        return payload

    def _row_count(self, client: Any) -> int:
        from apps.api.database import Database

        return len(Database(client.db_path).list_recent(limit=1000))

    def test_stale_digest_is_rejected_and_writes_zero_rows(self, api_client: Any) -> None:
        scope_yaml = _valid_scope_yaml()
        parsed = self._parse(api_client, scope_yaml)
        stale = parsed["scope_hash"][:-1] + ("0" if parsed["scope_hash"][-1] != "0" else "1")

        response = api_client.post(
            "/api/v1/assessments",
            json=self._create_payload(scope_yaml, scope_digest=stale),
        )
        assert response.status_code == 422
        assert "digest" in response.json()["detail"].lower()
        assert self._row_count(api_client) == 0

    def test_missing_digest_is_rejected_and_writes_zero_rows(self, api_client: Any) -> None:
        scope_yaml = _valid_scope_yaml()
        response = api_client.post(
            "/api/v1/assessments",
            json=self._create_payload(scope_yaml),
        )
        assert response.status_code == 422
        assert "digest" in response.json()["detail"].lower()
        assert self._row_count(api_client) == 0

    def test_missing_objective_is_rejected_and_writes_zero_rows(self, api_client: Any) -> None:
        scope_yaml = _valid_scope_yaml()
        parsed = self._parse(api_client, scope_yaml)
        payload = self._create_payload(scope_yaml, scope_digest=parsed["scope_hash"])
        payload.pop("objective")

        response = api_client.post("/api/v1/assessments", json=payload)
        assert response.status_code == 422
        assert "objective" in response.json()["detail"].lower()
        assert self._row_count(api_client) == 0

    def test_matching_digest_and_objective_create_one_row(self, api_client: Any) -> None:
        scope_yaml = _valid_scope_yaml()
        parsed = self._parse(api_client, scope_yaml)
        response = api_client.post(
            "/api/v1/assessments",
            json=self._create_payload(scope_yaml, scope_digest=parsed["scope_hash"]),
        )
        assert response.status_code == 201, response.text
        assert self._row_count(api_client) == 1

    def test_digest_is_stable_without_assessment_id(self, api_client: Any) -> None:
        scope_yaml = """
targets:
  allowed_hosts: ["10.0.0.5"]
ports:
  allowed_ports: [80]
actions:
  allowed_categories: ["network_recon"]
"""
        parsed = self._parse(api_client, scope_yaml)
        response = api_client.post(
            "/api/v1/assessments",
            json=self._create_payload(scope_yaml, scope_digest=parsed["scope_hash"], target=None),
        )
        assert response.status_code == 201, response.text
        assert self._row_count(api_client) == 1

    def test_legacy_create_without_confirmation_flag_still_works(self, api_client: Any) -> None:
        scope_yaml = _valid_scope_yaml()
        payload = self._create_payload(scope_yaml)
        payload.pop("require_confirmation")
        payload.pop("objective")
        response = api_client.post("/api/v1/assessments", json=payload)
        assert response.status_code == 201, response.text
        assert self._row_count(api_client) == 1


# ---------------------------------------------------------------------------
# Multipart upload path
# ---------------------------------------------------------------------------


class TestMultipartUpload:
    def test_uploaded_yaml_returns_parsed_host_table(self, api_client: Any) -> None:
        example = Path(__file__).resolve().parents[2] / "examples" / "multihost-scope.yaml"
        assert example.exists(), "examples/multihost-scope.yaml must ship with the repository"

        response = api_client.post(
            "/api/v1/scope/parse",
            files={"file": (example.name, example.read_bytes(), "application/yaml")},
        )
        assert response.status_code == 200, response.text
        payload = response.json()
        assert payload["is_valid"] is True
        assert payload["format_detected"] == "YAML"
        table = payload["read_back"]["summary"]["host_table"]
        assert {(row["host"], tuple(row["ports"]), row["source"]) for row in table} == {
            ("10.0.0.10", (80, 443), "scope document"),
            ("app.example.com", (8000, 8001, 8002), "scope document"),
            ("api.example.com", (8443,), "scope document"),
        }

    def test_uploaded_binary_is_refused_with_the_exact_message(self, api_client: Any) -> None:
        response = api_client.post(
            "/api/v1/scope/parse",
            files={"file": ("scope.txt", b"PK\x03\x04" + b"judge" * 40, "text/plain")},
        )
        assert response.status_code == 422, response.text
        assert response.json()["errors"] == [UNSUPPORTED_FORMAT_MESSAGE]
