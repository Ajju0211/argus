import pytest
from core.executor.tool_registry import ToolRegistry
from engine.planning.selector import ToolSelector
from integrations.tools.base import ToolAdapter
from packages.contracts.tools import ToolManifest, ToolPermission, ToolCapability


class DummyAdapter(ToolAdapter):
    def __init__(
        self,
        name: str,
        categories: list[str],
        capabilities: list[str],
        cost: str = "LOW",
        risk: str = "LOW",
        available: bool = True,
    ):
        super().__init__()
        self._name = name
        self._categories = categories
        self._capabilities = capabilities
        self._available = available
        self._manifest = ToolManifest(
            name=name,
            version="1.0",
            description=f"Test {name}",
            capabilities=[
                ToolCapability(
                    id=cap,
                    description=f"{cap} capability",
                    observation_types=["generic"],
                    action_categories=categories,
                )
                for cap in capabilities
            ],
            permissions=ToolPermission(network_egress=True),
            risk_level=risk,
            cost=cost,
            availability_check="test",
        )

    @property
    def tool_name(self) -> str:
        return self._name

    @property
    def categories(self) -> list[str]:
        return self._categories

    @property
    def capabilities(self) -> list[str]:
        return self._capabilities

    @property
    def manifest(self) -> ToolManifest:
        return self._manifest

    @property
    def risk_level(self) -> str:
        return self._manifest.risk_level

    def build_command(self, params: dict, context: dict) -> list[str]:
        return [self._name, params.get("target", "localhost")]

    def parse_output(self, raw_output: str) -> dict:
        return {"output": raw_output}

    def validate_args(self, params: dict) -> bool:
        for k, v in params.items():
            if any(tok in str(v) for tok in [";", "`", "$", "|", "&"]):
                return False
        return True

    def check_availability(self) -> tuple[bool, str]:
        return self._available, "ok" if self._available else "unavailable"

    def execute(self, params, context):
        pass


@pytest.fixture
def test_registry():
    registry = ToolRegistry()
    registry.register(DummyAdapter("nmap", ["network_recon"], ["port_scan"]))
    registry.register(DummyAdapter("nuclei", ["active_template_check"], ["cve_scan"]))
    registry.register(DummyAdapter("http_probe", ["service_fingerprint", "web_crawl"], ["banner"]))
    registry.register(DummyAdapter("ffuf", ["content_discovery"], ["dir_fuzz"]))
    return registry


def test_recon_strategy_prefers_discovery(test_registry):
    selector = ToolSelector(registry=test_registry)
    state = {
        "current_strategy": "INITIAL_RECON",
        "assessment_objective": {"discover_services": True},
        "discovered_services": [],
        "observations": [],
    }
    shortlist = selector.shortlist(state, limit=3)
    assert len(shortlist) > 0
    assert shortlist[0].tool_name == "nmap"
    assert "strategy_recon" in shortlist[0].score_components


def test_web_service_prefers_http_tools(test_registry):
    selector = ToolSelector(registry=test_registry)
    state = {
        "current_strategy": "SERVICE_ENUMERATION",
        "assessment_objective": {"find_cve": True},
        "discovered_services": [{"port": 8080, "service": "http"}],
        "observations": [{"port": 8080, "observation_type": "http_service"}],
    }
    shortlist = selector.shortlist(state, limit=4)
    names = [c.tool_name for c in shortlist]
    # Web tools (http_probe, ffuf, nuclei) should rank before pure network recon
    assert names.index("http_probe") < names.index("nmap")
    assert names.index("ffuf") < names.index("nmap")


def test_failed_tool_is_deprioritized(test_registry):
    selector = ToolSelector(registry=test_registry)
    state = {
        "current_strategy": "INITIAL_RECON",
        "assessment_objective": {"discover_services": True},
        "discovered_services": [],
        "observations": [],
        "recovery_state": {
            "retry_counts_by_action": {"nmap:192.168.1.1": 3}
        },
        "executed_actions": [
            {"tool_name": "nmap", "failed": True},
            {"tool_name": "nmap", "failed": True},
        ],
    }
    shortlist = selector.shortlist(state, limit=4)
    # nmap has 5 failures recorded, should be heavily penalized
    nmap_candidate = next(c for c in shortlist if c.tool_name == "nmap")
    assert "failure_penalty" in nmap_candidate.score_components
    assert nmap_candidate.score_components["failure_penalty"] < 0
    # Other tools with 0 failures should rank above nmap
    assert shortlist[0].tool_name != "nmap"


def test_out_of_scope_tool_excluded(test_registry):
    selector = ToolSelector(registry=test_registry)
    state = {
        "current_strategy": "CVE_VERIFICATION",
        "assessment_objective": {"find_cve": True},
        "scope": {
            "actions": {
                "allowed_categories": ["active_template_check"]
            }
        },
    }
    shortlist = selector.shortlist(state, limit=10)
    names = [c.tool_name for c in shortlist]
    assert "nuclei" in names
    assert "nmap" not in names
    assert "ffuf" not in names
    assert "http_probe" not in names


def test_shortlist_is_deterministic(test_registry):
    selector = ToolSelector(registry=test_registry)
    state = {
        "current_strategy": "INITIAL_RECON",
        "assessment_objective": {"find_cve": True},
        "discovered_services": [{"port": 80, "service": "http"}],
        "observations": [],
    }
    runs = [
        [c.tool_name for c in selector.shortlist(state, limit=4)]
        for _ in range(10)
    ]
    # Every single run must yield the exact identical ordering
    for r in runs[1:]:
        assert r == runs[0]
