"""Tests for FFUF Web Fuzzing Adapter (TR-04)."""

from pathlib import Path
import pytest

from integrations.tools.ffuf_adapter import FfufAdapter, get_pinned_wordlist_path


def test_ffuf_wordlist_is_fixed() -> None:
    """TR-04: ffuf uses strictly pinned wordlist under infrastructure/docker/lab/wordlists."""
    adapter = FfufAdapter()
    expected_path = get_pinned_wordlist_path()
    assert adapter.wordlist_path == expected_path
    assert expected_path.name == "common.txt"


def test_ffuf_rejects_custom_wordlist() -> None:
    """TR-04: ffuf args schema rejects arbitrary custom wordlist injection."""
    adapter = FfufAdapter()

    assert adapter.validate_args({
        "target": "http://192.168.100.5:8080",
        "wordlist": "/etc/shadow",
    }) is False

    with pytest.raises(ValueError, match="Invalid arguments for ffuf"):
        adapter.build_command({
            "target": "http://192.168.100.5:8080",
            "wordlist": "/etc/shadow",
        })


def test_ffuf_command_has_no_shell() -> None:
    """TR-04: ffuf command is returned as an argv array with no shell invocation."""
    adapter = FfufAdapter()
    cmd = adapter.build_command({"target": "http://192.168.100.5:8080"})

    assert isinstance(cmd, list)
    assert cmd[0] == "ffuf"
    assert "sh" not in cmd
    assert "bash" not in cmd
    assert "-u" in cmd
    # URL argument has FUZZ keyword appended
    u_idx = cmd.index("-u")
    assert cmd[u_idx + 1] == "http://192.168.100.5:8080/FUZZ"


def test_ffuf_rejects_non_http_target() -> None:
    """TR-04: ffuf rejects non-HTTP URLs or injection attempts."""
    adapter = FfufAdapter()

    assert adapter.validate_args({"target": "ftp://target.local"}) is False
    assert adapter.validate_args({"target": "http://target.local; touch /tmp/pwn"}) is False
    assert adapter.validate_args({"target": "http://target.local:8080"}) is True
