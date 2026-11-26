import pytest
from core.config import get_settings


@pytest.fixture(autouse=True)
def _zero_node_pacing_for_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    """Item 6: Override ARGUS_NODE_PACING_SECONDS to 0 in all tests so tests execute without artificial delays."""
    monkeypatch.setenv("ARGUS_NODE_PACING_SECONDS", "0.0")
    monkeypatch.setenv("ARGUS_EVENT_PACING_SECONDS", "0.0")
    get_settings.cache_clear()

