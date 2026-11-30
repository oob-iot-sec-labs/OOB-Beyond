"""Allowlisted operations; model output cannot supply executable commands."""
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agent.states import StrictModel, EmulationTask
from agent.dynamic_models import ExternalMarkerTask, TraceTask


class FirmwareAction(StrictModel):
    kind: Literal['firmware']
    operation: Literal['inspect', 'extract'] = 'inspect'
    source: str = Field(min_length=1)
    destination: str | None = None

    @model_validator(mode='after')
    def check_destination(self):
        if (self.operation == 'extract') != bool(self.destination):
            raise ValueError('Only extraction requires a fresh destination')
        return self


class AuditAction(StrictModel):
    kind: Literal['audit']
    source: str = Field(min_length=1)
    input_type: Literal['auto', 'binary', 'firmware', 'directory'] = 'auto'


class EmulationAction(StrictModel):
    kind: Literal['emulation']
    operation: Literal['plan', 'prepare', 'start'] = 'plan'
    task: EmulationTask


class SessionAction(StrictModel):
    kind: Literal['session']
    operation: Literal['status', 'stop', 'resume']
    session_id: str = Field(pattern=r'^emu-[0-9a-f]{12}$')


class DynamicPrepareAction(StrictModel):
    kind: Literal['dynamic_prepare']
    task: ExternalMarkerTask


class DynamicVerifyAction(StrictModel):
    kind: Literal['dynamic_verify']
    run_file: str = Field(min_length=1)


class TraceAction(StrictModel):
    kind: Literal['trace']
    task: TraceTask


class TraceBeginAction(StrictModel):
    kind: Literal['trace_begin']
    session_id: str = Field(pattern=r'^emu-[0-9a-f]{12}$')
    port: int | None = Field(default=None, ge=1, le=65535)
    service: str | None = Field(default=None, pattern=r'^[A-Za-z0-9_.+-]{1,64}$')
    pid: int | None = Field(default=None, ge=2, le=4194304)
    duration: int = Field(default=300, ge=1, le=300)

    @model_validator(mode='after')
    def target(self):
        if self.pid is not None and (self.port is not None or self.service is not None):
            raise ValueError('Choose PID or a service/port selector')
        if self.pid is None and self.port is None and self.service is None:
            raise ValueError('A port, service or explicit PID is required')
        return self


class TraceControlAction(StrictModel):
    kind: Literal['trace_control']
    operation: Literal['status', 'finish']
    trace_id: str | None = Field(default=None, pattern=r'^trace-[0-9a-f]{32}$')


Action = Annotated[FirmwareAction | AuditAction | EmulationAction | SessionAction |
                   DynamicPrepareAction | DynamicVerifyAction | TraceAction |
                   TraceBeginAction | TraceControlAction, Field(discriminator='kind')]


class Plan(StrictModel):
    explanation: str = Field(min_length=1, max_length=3000)
    clarification: str | None = Field(default=None, max_length=1000)
    action: Action | None = None

    @model_validator(mode='after')
    def no_action_while_clarifying(self):
        if self.clarification and self.action:
            raise ValueError('Ask for missing information before proposing an action')
        return self


class ToolObservation(BaseModel):
    """Validate the common result envelope while preserving domain evidence."""
    model_config = ConfigDict(extra='allow', strict=True)
    state: str = Field(pattern=r'^[A-Z][A-Z_]*$')
