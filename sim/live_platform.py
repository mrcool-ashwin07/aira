"""Live Read-Only Telemetry Platform Simulator (FastAPI).

Exposes real HTTP GET endpoints for metrics, logs, events, topology, and active alerts,
plus an operator-only simulator fault injector (/sim/inject/{scenario}) for live demos.
Run with: uvicorn sim.live_platform:app --host 127.0.0.1 --port 8001
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Dict

# Ensure project root is importable when launched directly
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from sim.scenarios import SCENARIO_CATALOGUE, get_scenario, load_topology

try:
    from fastapi import FastAPI, HTTPException, Query
    from fastapi.middleware.cors import CORSMiddleware
except ImportError as exc:  # pragma: no cover
    raise RuntimeError(
        "FastAPI is required to run sim/live_platform.py. Install with: pip install -r requirements.txt"
    ) from exc

app = FastAPI(
    title="AIRA Live Telemetry Platform",
    description="Read-only live observability APIs (GET only) + hackathon fault injector.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

# Current active live scenario state
STATE: Dict[str, Any] = {
    "active_scenario": "checkout_auth_failure",
    "custom_webhooks": [],
}


@app.get("/api/v1/health")
def health() -> Dict[str, Any]:
    return {
        "status": "healthy",
        "mode": "read_only_telemetry_api",
        "active_scenario": STATE["active_scenario"],
        "available_scenarios": list(SCENARIO_CATALOGUE.keys()),
    }


@app.get("/api/v1/alerts/active")
def get_active_alerts() -> Dict[str, Any]:
    sc = get_scenario(STATE["active_scenario"])
    alerts = [sc["trigger"]] + list(STATE["custom_webhooks"])
    return {"source": "live-telemetry-platform", "scenario_id": sc["scenario_id"], "alerts": alerts}


@app.get("/api/v1/metrics")
def get_metrics(service: str | None = Query(default=None)) -> Dict[str, Any]:
    sc = get_scenario(STATE["active_scenario"])
    items = sc["metrics"]
    if service:
        items = [m for m in items if m["service"] == service]
    return {"source": "prometheus-live-sim", "items": items}


@app.get("/api/v1/logs")
def get_logs(service: str | None = Query(default=None)) -> Dict[str, Any]:
    sc = get_scenario(STATE["active_scenario"])
    if sc.get("logs_unavailable"):
        raise HTTPException(
            status_code=503,
            detail="Log backend temporarily unreachable (simulated 503 outage for partial-coverage test).",
        )
    items = sc["logs"]
    if service:
        items = [l for l in items if l["service"] == service]
    return {"source": "loki-live-sim", "items": items}


@app.get("/api/v1/events")
def get_events(service: str | None = Query(default=None)) -> Dict[str, Any]:
    sc = get_scenario(STATE["active_scenario"])
    items = sc["events"]
    if service:
        items = [e for e in items if e["service"] == service]
    return {"source": "deploy-events-live-sim", "items": items}


@app.get("/api/v1/topology")
def get_topology() -> Dict[str, Any]:
    return load_topology()


# ---- Universal Push Webhook Intake (accepts external alerts from any platform) ----
@app.post("/ingest/alert")
def ingest_alert_webhook(payload: Dict[str, Any]) -> Dict[str, Any]:
    STATE["custom_webhooks"].append(payload)
    return {"status": "accepted", "queued_webhooks": len(STATE["custom_webhooks"])}


# ---- Demo Operator Controls (strictly separate from AIRA read-only agent) ----
@app.post("/sim/inject/{scenario_id}")
def inject_scenario(scenario_id: str) -> Dict[str, Any]:
    if scenario_id not in SCENARIO_CATALOGUE:
        raise HTTPException(status_code=404, detail=f"Unknown scenario: {scenario_id}")
    STATE["active_scenario"] = scenario_id
    STATE["custom_webhooks"].clear()
    sc = get_scenario(scenario_id)
    return {"status": "injected", "scenario_id": scenario_id, "title": sc["title"]}


@app.post("/sim/reset")
def reset_simulator() -> Dict[str, Any]:
    STATE["active_scenario"] = "checkout_auth_failure"
    STATE["custom_webhooks"].clear()
    return {"status": "reset", "active_scenario": STATE["active_scenario"]}


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    port = int(os.getenv("AIRA_SIM_PORT", "8001"))
    uvicorn.run(app, host="127.0.0.1", port=port)
