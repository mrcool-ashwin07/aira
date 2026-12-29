"""Strictly Read-Only Model Context Protocol (MCP) Server wrapping AIRAOrchestrator.

Exposes 4 typed, non-mutating JSON-RPC tools for VS Code, Cursor, or internal SRE copilots:
  - diagnose_incident
  - compute_blast_radius
  - verify_receipt
  - simulate_what_if
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from aira.connectors.universal import InMemoryScenarioConnector
from aira.orchestrator import AIRAOrchestrator
from aira.remediation.digital_twin import simulate_what_if
from aira.remediation.risk import compute_blast_radius
from sim.scenarios import load_topology


READ_ONLY_MCP_TOOLS = [
    {
        "name": "diagnose_incident",
        "description": "Runs AIRA's read-only 4-lens root cause investigation and returns a structured brief with Evidence IDs.",
        "readOnlyHint": True,
        "inputSchema": {"type": "object", "properties": {"scenario_id": {"type": "string"}}, "required": ["scenario_id"]},
    },
    {
        "name": "compute_blast_radius",
        "description": "Computes reverse-BFS upstream blast radius for any service in topology.json.",
        "readOnlyHint": True,
        "inputSchema": {"type": "object", "properties": {"service": {"type": "string"}}, "required": ["service"]},
    },
    {
        "name": "verify_receipt",
        "description": "Looks up a single Evidence ID receipt to verify provenance and redaction status.",
        "readOnlyHint": True,
        "inputSchema": {"type": "object", "properties": {"scenario_id": {"type": "string"}, "evidence_id": {"type": "string"}}, "required": ["scenario_id", "evidence_id"]},
    },
    {
        "name": "simulate_what_if",
        "description": "Runs the Digital Twin What-If remediation simulator for a diagnosed incident.",
        "readOnlyHint": True,
        "inputSchema": {"type": "object", "properties": {"scenario_id": {"type": "string"}}, "required": ["scenario_id"]},
    },
]


def handle_mcp_request(req: Dict[str, Any]) -> Dict[str, Any]:
    method = req.get("method", "")
    params = req.get("params", {}) or {}
    req_id = req.get("id", 1)

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": READ_ONLY_MCP_TOOLS}}

    if method == "tools/call":
        name = params.get("name", "")
        args = params.get("arguments", {}) or {}

        if name == "diagnose_incident":
            rep = AIRAOrchestrator(InMemoryScenarioConnector(args.get("scenario_id", "checkout_payment_failure"))).run_investigation()
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": {"status": rep.incident.status, "origin": rep.where_origin, "confidence_index": rep.confidence.total_index, "gate_state": rep.approval_package.gate_state}}}

        if name == "compute_blast_radius":
            br = compute_blast_radius(args.get("service", "payment-adapter"), load_topology())
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": br.model_dump()}}

        if name == "verify_receipt":
            rep = AIRAOrchestrator(InMemoryScenarioConnector(args.get("scenario_id", "checkout_payment_failure"))).run_investigation()
            ev = next((e for e in rep.evidence_store if e.evidence_id == args.get("evidence_id")), None)
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": ev.model_dump() if ev else {"error": "Receipt not found"}}}

        if name == "simulate_what_if":
            rep = AIRAOrchestrator(InMemoryScenarioConnector(args.get("scenario_id", "checkout_payment_failure"))).run_investigation()
            sim = simulate_what_if(rep.approval_package.remediation_options, current_error_rate_pct=14.0)
            return {"jsonrpc": "2.0", "id": req_id, "result": {"content": sim}}

        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Blocked or unknown MCP tool '{name}' (read-only allowlist enforced)."}}

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unsupported MCP method '{method}'."}}


if __name__ == "__main__":  # pragma: no cover
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        resp = handle_mcp_request(json.loads(line))
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
