"""
Falco webhook receiver.

POST /webhook/falco stores the alert and runs correlation, reachability,
Semgrep rule synthesis, and patch generation before it responds.
"""
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field
from typing import Dict, Any, List, Optional
import logging
import json
import os
import threading
import time

from origintrace_core.pipeline import run_pipeline

logger = logging.getLogger("origintrace-receiver")


class FalcoAlertPayload(BaseModel):
    uuid: Optional[str] = None
    output: str
    priority: str
    rule: str
    time: str
    output_fields: Dict[str, Any] = Field(default_factory=dict)
    tags: List[str] = Field(default_factory=list)
    hostname: Optional[str] = None


class OriginTraceIncidentStore:
    def __init__(self, storage_dir: str = ".origintrace_data"):
        self.storage_dir = storage_dir
        os.makedirs(self.storage_dir, exist_ok=True)
        self.incidents: List[Dict[str, Any]] = []
        self._seq = 0
        self._lock = threading.Lock()
        self._load_from_disk()

    def _load_from_disk(self):
        self.incidents = []
        if not os.path.isdir(self.storage_dir):
            return
        for filename in os.listdir(self.storage_dir):
            if not filename.endswith(".json"):
                continue
            filepath = os.path.join(self.storage_dir, filename)
            try:
                with open(filepath, "r", encoding="utf-8") as handle:
                    data = json.load(handle)
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(data, dict):
                self.incidents.append(data)

    def save_incident(self, incident: Dict[str, Any]) -> str:
        with self._lock:
            self._seq += 1
            incident_id = f"inc-{int(time.time() * 1000)}-{self._seq}"
            stored = dict(incident)
            stored["incident_id"] = incident_id
            stored["received_at"] = time.time()
            self.incidents.append(stored)
            filepath = os.path.join(self.storage_dir, f"{incident_id}.json")
            with open(filepath, "w", encoding="utf-8") as handle:
                json.dump(stored, handle, indent=2)
            return incident_id

    def update_incident(self, incident_id: str, fields: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._load_from_disk()
            for incident in self.incidents:
                if incident.get("incident_id") != incident_id:
                    continue
                incident.update(fields)
                filepath = os.path.join(self.storage_dir, f"{incident_id}.json")
                with open(filepath, "w", encoding="utf-8") as handle:
                    json.dump(incident, handle, indent=2)
                return incident
        raise KeyError(incident_id)

    def list_incidents(self) -> List[Dict[str, Any]]:
        with self._lock:
            self._load_from_disk()
            return sorted(self.incidents, key=lambda item: item.get("received_at", 0), reverse=True)


def create_receiver_app(
    storage_dir: str = ".origintrace_data",
    workspace: Optional[str] = None,
    synthesize_dir: Optional[str] = None,
    store: Optional[OriginTraceIncidentStore] = None,
) -> FastAPI:
    """Build a receiver that correlates every accepted alert."""
    incident_store = store or OriginTraceIncidentStore(storage_dir)
    workspace_path = os.path.abspath(workspace or os.getcwd())
    rule_dir = synthesize_dir if synthesize_dir is not None else os.path.join(
        "security", "semgrep", "synthesized"
    )
    app = FastAPI(
        title="OriginTrace Telemetry Ingestion Receiver",
        description="Accepts Falco webhook alerts and correlates them to source.",
        version="2.0.0",
    )

    @app.post("/webhook/falco", status_code=status.HTTP_200_OK)
    async def receive_falco_alert(payload: FalcoAlertPayload):
        incident_data = payload.model_dump()
        incident_id = incident_store.save_incident(incident_data)
        logger.info(
            "Ingested Falco alert [%s] Rule: %s -> %s",
            payload.priority,
            payload.rule,
            incident_id,
        )
        pipeline_result = run_pipeline(
            incident_data,
            workspace=workspace_path,
            synthesize_dir=rule_dir,
            write_semgrep=True,
        )
        correlation = pipeline_result["correlation"]
        stored = incident_store.update_incident(incident_id, {
            "correlation": correlation,
            "reachability": pipeline_result["reachability"],
            "remediation": pipeline_result["remediation"],
            "synthesis": pipeline_result["synthesis"],
        })
        best = correlation.get("best_match")
        return {
            "status": "processed",
            "incident_id": incident_id,
            "rule": payload.rule,
            "priority": payload.priority,
            "correlation": {
                "confidence": correlation.get("correlation_confidence"),
                "target_category": correlation.get("target_category"),
                "best_match": best,
                "category_match_count": correlation.get("category_match_count"),
                "resolver": correlation.get("resolver"),
            },
            "reachability": pipeline_result["reachability"],
            "remediation": pipeline_result["remediation"],
            "synthesis": pipeline_result["synthesis"],
            "incident": stored,
        }

    @app.get("/api/v1/incidents")
    def get_incidents():
        incidents = incident_store.list_incidents()
        return {"count": len(incidents), "incidents": incidents}

    @app.get("/api/v1/incidents/{incident_id}")
    def get_incident(incident_id: str):
        for incident in incident_store.list_incidents():
            if incident.get("incident_id") == incident_id:
                return incident
        raise HTTPException(status_code=404, detail="incident not found")

    app.state.store = incident_store
    app.state.workspace = workspace_path
    return app


incident_store = OriginTraceIncidentStore()
receiver_app = create_receiver_app(store=incident_store)
