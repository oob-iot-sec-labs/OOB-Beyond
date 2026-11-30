"""LangGraph boundary for the independent EmulationAgent."""

from agent.agents.emulation import EmulationAgent
from agent.states import FirmwareAuditState


def emulation_node(state: FirmwareAuditState) -> dict:
    if state.emulation_task is None:
        return {"status": "FAILED", "error_message": "emulation task was not provided"}
    result = EmulationAgent().run(state.emulation_task)
    return {
        "emulation_result": result,
        "logs": [*state.logs, f"EmulationAgent returned {result.status}"],
        "status": state.status,
        "error_message": result.error or state.error_message,
    }
