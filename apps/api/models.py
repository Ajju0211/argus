"""Request and response contracts for the ARGUS API (Spec 06)."""

from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator


class AssessmentTarget(BaseModel):
    """Target contract representing web or network targets."""

    type: str = Field(default="web", description="Target type: 'web' or 'network'")
    value: str = Field(..., min_length=1, description="URL or IP, e.g. 'http://192.168.100.5:8080'")

    @field_validator("value")
    @classmethod
    def validate_value(cls, value: str) -> str:
        clean = value.strip()
        if not clean:
            raise ValueError("target value must not be empty")
        if any(char in clean for char in ("\n", "\r", "\x00")):
            raise ValueError("target value must not contain control characters")
        return clean


class AssessmentLimits(BaseModel):
    """Execution boundaries and limits."""

    max_duration_seconds: int = Field(default=1800, ge=1)
    max_iterations: int = Field(default=15, ge=1, le=50)
    max_concurrency: int = Field(default=2, ge=1, le=10)


class ScopeParseRequest(BaseModel):
    """Payload for parsing arbitrary scope content without launching an assessment."""

    file_content: str | None = Field(default=None, description="Raw scope file content or pasted text")
    content: str | None = Field(default=None, description="Alias for file_content")
    filename: str | None = Field(default=None, description="Optional filename for format hints")
    content_type: str | None = Field(default=None, description="Optional MIME type")
    target: str | None = Field(default=None, description="Target host or URL from form")
    ports: str | list[int] | None = Field(default=None, description="Permitted ports from form")
    use_ai: bool = Field(default=True, description="Enable model-assisted natural language scope interpretation")

    @model_validator(mode="after")
    def resolve_content(self) -> "ScopeParseRequest":
        if not self.file_content and self.content:
            self.file_content = self.content
        return self


class ScopeParseResponse(BaseModel):
    """Standardized response from the deterministic scope parser (Spec 12)."""

    is_valid: bool
    scope_hash: str | None = None
    format_detected: str = "UNKNOWN"
    parsing_confidence: str = "DETERMINISTIC"
    read_back: dict[str, Any] | None = None
    normalized_yaml: str | None = None
    execution_mode: str = "live"
    errors: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    host_ports: dict[str, list[int]] = Field(default_factory=dict)
    not_treated_as_scope: list[str] = Field(default_factory=list)
    file_type: str = "UNKNOWN"
    extracted_text: str | None = None
    intake_filename: str | None = None
    intake_declared_type: str | None = None
    intake_size_bytes: int = 0
    intake_sha256: str | None = None
    ai_assisted: bool = False
    ai_model: str | None = None
    ai_notes: list[str] = Field(default_factory=list)


class AssessmentCreate(BaseModel):
    """Payload for launching or staging an authorized assessment."""

    name: str | None = None
    target: AssessmentTarget | str | None = Field(
        default=None,
        description="Target URL, host, or host:port or AssessmentTarget; may be derived from scope",
    )
    ports: str | list[int] | None = Field(
        default=None, description="Optional target ports, e.g. '80, 8080' or [80, 8080]"
    )
    prompt: str | None = Field(
        default=None,
        description="Natural language prompt describing the assessment and scope",
    )
    file_content: str | None = Field(
        default=None,
        description="Raw content of uploaded scope file or text",
    )
    filename: str | None = Field(
        default=None,
        description="Optional filename of uploaded scope file for format hints",
    )
    use_ai: bool = Field(
        default=True,
        description="Whether to route scope through AI interpretation",
    )
    scope: str | dict[str, Any] | None = Field(
        default=None, description="Authorized scope YAML text or an equivalent scope object"
    )
    scope_yaml: str | None = Field(default=None, description="Authorized scope YAML text")
    scope_document: dict[str, Any] | None = Field(
        default=None, description="Optional pre-parsed canonical ScopeDocument JSON payload"
    )
    imported_scope_hash: str | None = Field(
        default=None, description="Cryptographic SHA-256 hash of pre-parsed scope"
    )
    scope_digest: str | None = Field(
        default=None,
        description="Digest returned by the scope read-back that the operator confirmed",
    )
    require_confirmation: bool = Field(
        default=False,
        description="Require an explicit matching digest and objective before creating",
    )
    auto_confirm: bool = Field(
        default=True,
        description="Whether to auto-authorize scope pre-flight (defaults to True for zero-friction autonomous launch)",
    )
    objective: str | dict[str, Any] = Field(
        default_factory=lambda: {
            "type": "autonomous_pentest",
            "strategy": "full_lifecycle",
            "required_hosts": 1,
        }
    )
    limits: AssessmentLimits | None = None
    simulation: bool | None = Field(
        default=None,
        description="Force simulation mode. Defaults to server ARGUS_SIMULATION_MODE.",
    )
    execution_mode: str | None = Field(
        default=None,
        description="Explicit canonical execution mode: 'live' or 'simulation' (D-02, LE-01).",
    )
    auto_start: bool = Field(
        default=True,
        description="Whether to immediately launch execution or stage as READY.",
    )
    max_iterations: int = Field(default=10, ge=1, le=50)

    @field_validator("target", mode="before")
    @classmethod
    def parse_target(cls, value: Any) -> Any:
        if isinstance(value, str):
            clean = value.strip()
            if not clean:
                raise ValueError("target must not be empty")
            if any(char in clean for char in ("\n", "\r", "\x00")):
                raise ValueError("target must not contain control characters")
            target_type = "web" if clean.startswith(("http://", "https://")) else "network"
            return AssessmentTarget(type=target_type, value=clean)
        return value

    @model_validator(mode="after")
    def validate_inputs(self) -> "AssessmentCreate":
        if self.limits is not None and self.max_iterations == 10:
            self.max_iterations = self.limits.max_iterations
        if not self.name:
            target_val = (
                self.target.value
                if isinstance(self.target, AssessmentTarget)
                else (str(self.target) if self.target is not None else "scope")
            )
            self.name = f"Assessment-{target_val}"
        return self


class AssessmentDetail(BaseModel):
    """Full assessment state matching Spec 06 contracts."""

    id: str
    name: str = ""
    status: str
    target: AssessmentTarget
    objective: str | dict[str, Any]
    discovered_assets: list[str] = Field(default_factory=list)
    discovered_services: list[dict[str, Any]] = Field(default_factory=list)
    total_findings: int = 0
    created_at: str
    completed_at: str | None = None

    # Extended attributes for dashboard & backwards compatibility
    assessment_id: str | None = None
    outcome: str | None = None
    summary: str | None = None
    error: str | None = None
    failure_code: str | None = None
    failure_message: str | None = None
    recommended_steps: list[str] = Field(default_factory=list)
    simulation: bool = False
    execution_mode: str = "live"
    updated_at: str | None = None
    report_url: str | None = None
    report_pdf_url: str | None = None
    findings: list[Any] = Field(default_factory=list)
    evidence_refs: list[Any] = Field(default_factory=list)
    blocked_actions: list[Any] = Field(default_factory=list)
    telemetry: list[Any] = Field(default_factory=list)
    budget: dict[str, Any] = Field(default_factory=dict)
    is_terminal: bool = False
    is_live: bool = False
    queue_position: int | None = None
    attempts: int = 0
    resume_from_node: str | None = None
    langfuse_trace_id: str | None = None
    langfuse_session_id: str | None = None
    langfuse_configured: bool = False
    langfuse_url: str | None = None

    @model_validator(mode="after")
    def sync_id_and_summary(self) -> "AssessmentDetail":
        if not self.assessment_id:
            self.assessment_id = self.id
        if not self.id and self.assessment_id:
            self.id = self.assessment_id
        if not self.total_findings and self.findings:
            self.total_findings = len(self.findings)
        return self


# Backward-compatible alias
AssessmentSummary = AssessmentDetail


class AssessmentEventV2(BaseModel):
    """Standardized event envelope contract for live observability (OT-01)."""

    seq: int = Field(..., description="Monotonically increasing sequence number per assessment")
    ts: str = Field(..., description="ISO 8601 UTC timestamp")
    run_id: str = Field(..., description="Assessment execution ID")
    mode: str = Field(default="live", description="Execution mode: 'live' or 'simulation'")
    node: str | None = Field(default=None, description="LangGraph execution node name")
    type: str = Field(..., description="Standardized event type name")
    severity: str = Field(default="info", description="Severity: info | warning | error | critical")
    payload: dict[str, Any] = Field(default_factory=dict, description="Event payload dictionary")
    evidence_id: str | None = Field(default=None, description="Optional attached evidence artifact ID")


class StatusResponse(BaseModel):
    """Generic status response for lifecycle actions."""

    status: str
