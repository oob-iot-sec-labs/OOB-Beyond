"""Typed data contracts shared by the audit graph."""

from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, validate_assignment=True
    )


class FirmwareMeta(StrictModel):
    firmware_path: str
    file_size: int = Field(ge=0)
    sha256: str = Field(min_length=64, max_length=64)
    detected_arch: Optional[str] = None
    magic_bytes: str = ""


class BinaryTarget(StrictModel):
    file_path: str
    architecture: Optional[str] = None
    file_type: str = "unknown"
    priority_score: int = Field(ge=1, le=10)
    priority_reasons: List[str] = Field(default_factory=list)


class AuditFinding(StrictModel):
    target_binary: str
    function_name: Optional[str] = None
    vulnerable_pattern: Literal[
        "buffer_overflow", "command_injection", "format_string", "unknown"
    ]
    call_trace: List[str] = Field(default_factory=list)
    severity: Literal["info", "low", "medium", "high", "critical"]
    evidence_refs: List[str] = Field(default_factory=list)
    conclusion: Literal["lead", "suspected", "not_vulnerable", "insufficient_evidence"] = "lead"
    rationale: str = ""
    evidence_gaps: List[str] = Field(default_factory=list)
    scope: str = ""


class ArgumentEvidence(StrictModel):
    index: int = Field(ge=0)
    constant: Optional[int] = Field(default=None, ge=0)
    string_length: Optional[int] = Field(default=None, ge=0)
    capacity: Optional[int] = Field(default=None, gt=0)
    storage: Literal["stack", "other", "unknown"] = "unknown"
    source: Optional[str] = None
    basis: str = ""


class StaticEvidence(StrictModel):
    target_binary: str
    sink_function: str
    sink_address: str
    callers: List[str] = Field(default_factory=list)
    call_sites: List[str] = Field(default_factory=list)
    call_paths: List[List[str]] = Field(default_factory=list)
    input_sources: List[str] = Field(default_factory=list)
    evidence_source: Literal["ghidra"] = "ghidra"
    arguments: List[ArgumentEvidence] = Field(default_factory=list)
    analysis_gaps: List[str] = Field(default_factory=list)


class AgentDecision(StrictModel):
    agent: str
    decision: str
    rationale: str
    confidence: float = Field(ge=0, le=1)


class EmulationTask(StrictModel):
    firmware: str
    service: Optional[str] = None
    goal: str = ""
    network: Literal["local", "tap"] = "local"
    tap_ifname: str = "oobtap0"
    rootfs: Optional[str] = None
    http_guest_port: Optional[int] = Field(default=None, ge=1, le=65535)
    expect_processes: List[str] = Field(default_factory=list)
    expect_ports: List[int] = Field(default_factory=list)
    adapt: bool = False
    build_environment: bool = False
    timeout: int = Field(default=1800, ge=60)
    http_port: int = Field(default=18080, ge=1024, le=65535)
    https_port: int = Field(default=18443, ge=1024, le=65535)
    ssh_port: int = Field(default=12222, ge=1024, le=65535)


class EmulationResult(StrictModel):
    status: Literal[
        "STARTING", "BOOTING", "INITIALIZING", "ADAPTING", "READY",
        "WAITING_ADAPTATION", "DEGRADED", "FAILED", "STOPPED", "ORPHANED",
        "NEEDS_ADAPTER", "NEEDS_ROOTFS", "NEEDS_SERVICE", "NEEDS_ENVIRONMENT",
        "NEEDS_DEPENDENCIES", "UNSUPPORTED_BACKEND",
        "PREPARED", "AMBIGUOUS_ADAPTER", "BUILD_FAILED", "STOPPING", "EXPIRED",
    ]
    source: Optional[str] = None
    observed: dict = Field(default_factory=dict)
    requirements: dict = Field(default_factory=dict)
    rootfs: Optional[str] = None
    vendor_disk: Optional[str] = None
    candidates: List[str] = Field(default_factory=list)
    diagnostics: List[str] = Field(default_factory=list)
    session_id: Optional[str] = None
    created: Optional[float] = None
    updated: Optional[float] = None
    evidence: Optional[str] = None
    guest_ip: Optional[str] = None
    ssh: Optional[str] = None
    ssh_verified: Optional[bool] = None
    access_mode: Optional[Literal["ssh", "console"]] = None
    access_warning: Optional[str] = None
    http: Optional[str] = None
    http_status: Optional[int] = None
    console: Optional[str] = None
    stop: Optional[str] = None
    resume_supported: Optional[bool] = None
    resume_requested: bool = False
    cleaned: Optional[bool] = None
    adaptation_round: Optional[int] = Field(default=None, ge=0)
    adaptation: Optional[dict] = None
    readiness: Optional[dict] = None
    limitations: List[str] = Field(default_factory=list)
    error: Optional[str] = None
    next_steps: List[str] = Field(default_factory=list)


class FirmwareAuditState(StrictModel):
    task_id: str
    requested_input_type: Literal["auto", "binary", "firmware", "directory"] = "auto"
    input_type: Literal["firmware", "elf", "binary", "directory"] = "firmware"
    firmware_meta: Optional[FirmwareMeta] = None
    extract_dir: Optional[str] = None
    report_path: Optional[str] = None
    binary_targets: List[BinaryTarget] = Field(default_factory=list)
    selected_target: Optional[BinaryTarget] = None
    findings: List[AuditFinding] = Field(default_factory=list)
    static_evidence: List[StaticEvidence] = Field(default_factory=list)
    status: Literal[
        "INITIALIZED", "INGESTED", "UNPACKED", "TRIAGED", "AUDITED", "FAILED"
    ] = "INITIALIZED"
    error_message: Optional[str] = None
    logs: List[str] = Field(default_factory=list)
    agent_decisions: List[AgentDecision] = Field(default_factory=list)
    llm_diagnostics: List[str] = Field(default_factory=list)
    emulation_task: Optional[EmulationTask] = None
    emulation_result: Optional[EmulationResult] = None

