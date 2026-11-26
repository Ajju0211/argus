"""Unit Tests for Passive OpenAPI / Swagger Discovery (EA-04)."""

import json
import pytest
from unittest.mock import MagicMock
import httpx

from core.discovery.openapi import discover_openapi, parse_openapi_spec


def test_parse_openapi_3_spec():
    """Parses OpenAPI 3.0 specification into normalized paths and operations."""
    sample_spec = {
        "openapi": "3.0.0",
        "info": {"title": "Sample Bookstore API", "version": "1.0.0"},
        "paths": {
            "/api/books": {
                "get": {
                    "summary": "List all books",
                    "parameters": [{"name": "limit", "in": "query"}],
                    "responses": {"200": {"description": "Success"}},
                },
                "post": {
                    "summary": "Create a new book",
                    "security": [{"bearerAuth": []}],
                    "responses": {"201": {"description": "Created"}},
                },
            },
            "/api/books/{id}": {
                "get": {
                    "summary": "Get book by id",
                    "parameters": [{"name": "id", "in": "path"}],
                }
            },
        },
        "components": {
            "securitySchemes": {
                "bearerAuth": {"type": "http", "scheme": "bearer"}
            }
        },
    }

    disc = parse_openapi_spec(sample_spec, spec_url="http://example.com/openapi.json")
    assert disc.found is True
    assert disc.title == "Sample Bookstore API"
    assert disc.version == "1.0.0"
    assert len(disc.endpoints) == 3

    # Check GET /api/books (no auth required)
    get_books = next((e for e in disc.endpoints if e.path == "/api/books" and e.method == "GET"), None)
    assert get_books is not None
    assert get_books.summary == "List all books"
    assert get_books.auth_required is False
    assert "limit" in get_books.parameters

    # Check POST /api/books (bearer auth required)
    post_books = next((e for e in disc.endpoints if e.path == "/api/books" and e.method == "POST"), None)
    assert post_books is not None
    assert post_books.auth_required is True
    assert "bearerAuth" in post_books.auth_schemes


def test_discover_openapi_probes_well_known_endpoint():
    """discover_openapi probes well-known OpenAPI URLs and parses response."""
    sample_spec = {
        "swagger": "2.0",
        "info": {"title": "Legacy Swagger API", "version": "2.0"},
        "paths": {"/status": {"get": {"summary": "Health check"}}},
    }

    mock_client = MagicMock(spec=httpx.Client)

    def mock_get(url, **kwargs):
        if url.endswith("/openapi.json"):
            return httpx.Response(200, text=json.dumps(sample_spec), request=httpx.Request("GET", url))
        return httpx.Response(404, text="Not Found", request=httpx.Request("GET", url))

    mock_client.get.side_effect = mock_get

    res = discover_openapi("http://example.com:8080", client=mock_client)
    assert res.found is True
    assert res.title == "Legacy Swagger API"
    assert len(res.endpoints) == 1
    assert res.endpoints[0].path == "/status"

