"""LangGraph workflow for firmware auditing."""

from langgraph.graph import END, START, StateGraph

from agent.nodes.audit import audit_node
from agent.nodes.ingest import ingest_node
from agent.nodes.report import report_node
from agent.nodes.triage import triage_node
from agent.nodes.unpack import unpack_node
from agent.nodes.emulation import emulation_node
from agent.agents.supervisor import supervisor_node
from agent.states import FirmwareAuditState


def _next(state: FirmwareAuditState) -> str:
    return "stop" if state.status == "FAILED" else "continue"


def _after_audit(state: FirmwareAuditState) -> str:
    if state.status == "FAILED":
        return "stop"
    return "emulation" if state.emulation_task is not None else "report"


def _after_ingest(state: FirmwareAuditState) -> str:
    if state.status == "FAILED":
        return "stop"
    return {"elf": "audit", "binary": "audit", "directory": "triage", "firmware": "unpack"}[state.input_type]


workflow = StateGraph(FirmwareAuditState)
workflow.add_node("ingest", ingest_node)
workflow.add_node("unpack", unpack_node)
workflow.add_node("triage", triage_node)
workflow.add_node("supervisor", supervisor_node)
workflow.add_node("audit", audit_node)
workflow.add_node("emulation", emulation_node)
workflow.add_node("report", report_node)
workflow.add_edge(START, "ingest")
workflow.add_conditional_edges(
    "ingest", _after_ingest,
    {"audit": "audit", "triage": "triage", "unpack": "unpack", "stop": END},
)
workflow.add_conditional_edges("unpack", _next, {"continue": "triage", "stop": END})
workflow.add_conditional_edges("triage", _next, {"continue": "supervisor", "stop": END})
workflow.add_conditional_edges("supervisor", _next, {"continue": "audit", "stop": END})
workflow.add_conditional_edges("audit", _after_audit, {"emulation": "emulation", "report": "report", "stop": END})
workflow.add_edge("emulation", "report")
workflow.add_edge("report", END)
app = workflow.compile()
