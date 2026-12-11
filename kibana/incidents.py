"""
Turn incidents stored by the Falco receiver into Elasticsearch documents.

The seed, refresh, and live-streamer scripts all read this module. They do
not ship a built-in catalog of attacks.
"""
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from origintrace_core.receiver import OriginTraceIncidentStore


def incident_store_dir(storage_dir: Optional[str] = None) -> str:
    return storage_dir or os.getenv("ORIGINTRACE_DATA_DIR", ".origintrace_data")


def load_incidents(storage_dir: Optional[str] = None) -> List[Dict[str, Any]]:
    directory = incident_store_dir(storage_dir)
    if not os.path.isdir(directory):
        return []
    return OriginTraceIncidentStore(directory).list_incidents()


def load_documents(storage_dir: Optional[str] = None) -> List[Dict[str, Any]]:
    return [to_elasticsearch_document(incident) for incident in load_incidents(storage_dir)]


def to_elasticsearch_document(
    incident: Dict[str, Any],
    timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    fields = incident.get("output_fields") or {}
    correlation = incident.get("correlation") or {}
    reachability = incident.get("reachability") or {}
    best = correlation.get("best_match") or {}
    if not best:
        sinks = correlation.get("matched_ast_sinks") or []
        best = sinks[0] if sinks else {}
    return {
        "@timestamp": timestamp or _timestamp(incident),
        "falco": {
            "rule": incident.get("rule"),
            "priority": incident.get("priority"),
            "output": incident.get("output"),
        },
        "origintrace": {
            "engine": "origintrace",
            "incident_id": incident.get("incident_id"),
            "reachability_score": reachability.get("reachability_score"),
            "reachability_verdict": reachability.get("verdict"),
            "source_origin": {
                "file": best.get("file"),
                "function": best.get("function"),
                "line": best.get("line"),
                "sink": best.get("sink"),
            },
        },
        "process": {
            "name": fields.get("proc.name"),
            "cmdline": fields.get("proc.cmdline"),
            "parent": fields.get("proc.pname"),
        },
        "container": {
            "name": fields.get("container.name"),
            "image": fields.get("container.image.repository") or fields.get("container.image"),
        },
        "kubernetes": {
            "pod_name": fields.get("k8s.pod.name"),
            "namespace": fields.get("k8s.ns.name"),
        },
    }


def _timestamp(incident: Dict[str, Any]) -> str:
    if incident.get("time"):
        return str(incident["time"])
    received = incident.get("received_at")
    if isinstance(received, (int, float)):
        return datetime.fromtimestamp(received, timezone.utc).isoformat()
    return datetime.now(timezone.utc).isoformat()
