"""Versioned dynamic verification contracts, independent of case libraries."""

from typing import Literal

from pydantic import Field, model_validator

from agent.states import EmulationTask, StrictModel


class TraceTask(StrictModel):
    """Observe an existing guest PID; never construct or send requests."""

    session_id: str = Field(pattern=r"^emu-[0-9a-f]{12}$")
    pid: int = Field(ge=2, le=4194304)
    duration: int = Field(default=30, ge=1, le=300)
    label: str = Field(default="external-observation", min_length=1, max_length=200)
    evidence_refs: list[str] = Field(default_factory=list, max_length=20)


class HttpStep(StrictModel):
    method: Literal["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"] = "GET"
    path: str = Field(min_length=1, max_length=4096)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = Field(default="", max_length=65536)
    expected_status: list[int] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_http(self):
        from urllib.parse import urlsplit
        parsed = urlsplit(self.path)
        if not self.path.startswith("/") or self.path.startswith("//") or parsed.scheme or parsed.netloc or parsed.fragment:
            raise ValueError("Request path must be relative to the target origin")
        if any(not 100 <= status <= 599 for status in self.expected_status):
            raise ValueError("Invalid expected HTTP status")
        return self


class VerificationCase(StrictModel):
    id: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,80}$")
    title: str = Field(min_length=1, max_length=200)
    kind: Literal["command_marker", "http_observation"]
    prerequisites: list[HttpStep] = Field(default_factory=list, max_length=10)
    requests: list[HttpStep] = Field(min_length=1, max_length=20)
    marker_root: Literal["/tmp", "/firmware/tmp"] = "/firmware/tmp"
    evidence_refs: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_marker(self):
        for step in self.prerequisites:
            if not step.expected_status:
                raise ValueError("Prerequisites require expected_status")
            if "{{token}}" in str(step.model_dump()) or "{{marker}}" in str(step.model_dump()):
                raise ValueError("Prerequisites must not create verification markers")
        if self.kind == "command_marker":
            template = " ".join(step.path + step.body + str(step.headers) for step in self.requests)
            if "{{token}}" not in template or "{{marker}}" not in template:
                raise ValueError("command_marker requests require {{token}} and {{marker}} placeholders")
        return self


class DynamicTask(StrictModel):
    schema_version: Literal[1] = 1
    session_id: str | None = Field(default=None, pattern=r"^emu-[0-9a-f]{12}$")
    emulation: EmulationTask | None = None
    base_url: str
    request_timeout: int = Field(default=10, ge=1, le=30)
    ready_timeout: int = Field(default=600, ge=1, le=3600)
    verify_tls: bool = True
    stop_created_session: bool = True
    cases: list[VerificationCase] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def validate_task(self):
        from urllib.parse import urlsplit
        if (self.session_id is None) == (self.emulation is None):
            raise ValueError("Provide exactly one of session_id or emulation")
        parsed = urlsplit(self.base_url)
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise ValueError("Invalid target port")
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
            raise ValueError("base_url must be an HTTP(S) origin without credentials or path")
        if len({case.id for case in self.cases}) != len(self.cases):
            raise ValueError("Case IDs must be unique")
        return self


class ExternalMarkerTask(StrictModel):
    """Prepare a marker while an operator sends the request externally."""

    schema_version: Literal[1] = 1
    session_id: str | None = Field(default=None, pattern=r"^emu-[0-9a-f]{12}$")
    emulation: EmulationTask | None = None
    # Chat can derive this from the READY emulation result.
    base_url: str | None = None
    case_id: str = Field(default="external-marker", pattern=r"^[A-Za-z0-9_.-]{1,80}$")
    title: str = Field(default="External marker verification", min_length=1, max_length=200)
    marker_root: Literal["/tmp", "/firmware/tmp"] = "/firmware/tmp"
    ready_timeout: int = Field(default=600, ge=1, le=3600)
    stop_created_session: bool = True

    @model_validator(mode="after")
    def validate_task(self):
        from urllib.parse import urlsplit
        if (self.session_id is None) == (self.emulation is None):
            raise ValueError("Provide exactly one of session_id or emulation")
        if self.base_url is None:
            return self
        parsed = urlsplit(self.base_url)
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise ValueError("Invalid target port")
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname
                or parsed.username or parsed.password or parsed.query
                or parsed.fragment or parsed.path not in {"", "/"}):
            raise ValueError("base_url must be an HTTP(S) origin without credentials or path")
        return self
