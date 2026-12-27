"""Build and import the OriginTrace Kibana saved objects."""
import json
import os
import sys
import time
from pathlib import Path

import httpx

KIBANA_URL = os.getenv("KIBANA_URL", "http://localhost:5601")
HEADERS = {"kbn-xsrf": "true"}
DATA_VIEW_ID = "origintrace-data-view"
DATA_VIEW_TYPE = "index-pattern"
INDEX_REF = "kibanaSavedObjectMeta.searchSourceJSON.index"
NDJSON_PATH = Path(__file__).resolve().parent / "origintrace_dashboard.ndjson"

DASHBOARD_PANELS = [
    {
        "version": "8.15.0",
        "type": "visualization",
        "gridData": {"x": 0, "y": 0, "w": 24, "h": 15, "i": "1"},
        "panelIndex": "1",
        "embeddableConfig": {},
        "panelRefName": "panel_1",
    },
    {
        "version": "8.15.0",
        "type": "visualization",
        "gridData": {"x": 24, "y": 0, "w": 24, "h": 15, "i": "2"},
        "panelIndex": "2",
        "embeddableConfig": {},
        "panelRefName": "panel_2",
    },
    {
        "version": "8.15.0",
        "type": "search",
        "gridData": {"x": 0, "y": 15, "w": 48, "h": 22, "i": "3"},
        "panelIndex": "3",
        "embeddableConfig": {},
        "panelRefName": "panel_3",
    },
]

DASHBOARD_REFERENCES = [
    {"name": "panel_1", "type": "visualization", "id": "origintrace-threat-priority-bar"},
    {"name": "panel_2", "type": "visualization", "id": "origintrace-reachability-donut"},
    {"name": "panel_3", "type": "search", "id": "origintrace-detailed-audit-table"},
]


def _search_source():
    return json.dumps({
        "query": {"query": "", "language": "kuery"},
        "filter": [],
        "indexRefName": INDEX_REF,
    })


def _index_reference():
    return {
        "name": INDEX_REF,
        "type": DATA_VIEW_TYPE,
        "id": DATA_VIEW_ID,
    }


def _histogram_params():
    return {
        "type": "histogram",
        "grid": {"categoryLines": False},
        "categoryAxes": [{
            "id": "CategoryAxis-1",
            "type": "category",
            "position": "bottom",
            "show": True,
            "style": {},
            "scale": {"type": "linear"},
            "labels": {"show": True, "filter": True, "truncate": 100, "rotate": 0},
            "title": {},
        }],
        "valueAxes": [{
            "id": "ValueAxis-1",
            "name": "LeftAxis-1",
            "type": "value",
            "position": "left",
            "show": True,
            "style": {},
            "scale": {"type": "linear", "mode": "normal"},
            "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
            "title": {"text": "Count"},
        }],
        "seriesParams": [{
            "show": True,
            "type": "histogram",
            "mode": "normal",
            "data": {"label": "Count", "id": "1"},
            "valueAxis": "ValueAxis-1",
            "drawLinesBetweenPoints": True,
            "lineWidth": 2,
            "showCircles": True,
        }],
        "addTooltip": True,
        "addLegend": True,
        "legendPosition": "right",
        "times": [],
        "addTimeMarker": False,
        "labels": {"show": False},
        "thresholdLine": {
            "show": False,
            "value": 10,
            "width": 1,
            "style": "full",
            "color": "#E7664C",
        },
    }


def build_saved_objects():
    objects = []

    data_view = {
        "type": DATA_VIEW_TYPE,
        "id": DATA_VIEW_ID,
        "attributes": {
            "title": "origintrace-events-*",
            "name": "OriginTrace Live Events",
            "timeFieldName": "@timestamp",
        },
    }
    objects.append(data_view)

    donut_vis = {
        "type": "visualization",
        "id": "origintrace-reachability-donut",
        "attributes": {
            "title": "[OriginTrace] Reachability Verdicts",
            "description": (
                "Share of indexed incidents by reachability verdict. "
                "The verdict comes from the sink's reachability score: "
                "CONFIRMED_EXPLOITABLE (75-100), THEORETICAL_RISK (50-74), "
                "or STATIC_ONLY (0-49)."
            ),
            "visState": json.dumps({
                "title": "[OriginTrace] Reachability Verdicts",
                "type": "pie",
                "params": {
                    "type": "pie",
                    "addTooltip": True,
                    "addLegend": True,
                    "legendPosition": "right",
                    "isDonut": True,
                    "labels": {"show": False, "values": True, "last_level": True, "truncate": 100},
                },
                "aggs": [
                    {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                    {"id": "2", "enabled": True, "type": "terms", "schema": "segment", "params": {
                        "field": "origintrace.reachability_verdict",
                        "size": 5,
                        "order": "desc",
                        "orderBy": "1",
                        "otherBucket": False,
                        "missingBucket": False,
                    }},
                ],
            }),
            "uiStateJSON": "{}",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": _search_source(),
            },
        },
        "references": [_index_reference()],
    }
    objects.append(donut_vis)

    bar_vis = {
        "type": "visualization",
        "id": "origintrace-threat-priority-bar",
        "attributes": {
            "title": "[OriginTrace] Incidents by Falco Priority",
            "description": "Count of indexed receiver-store incidents grouped by Falco priority.",
            "visState": json.dumps({
                "title": "[OriginTrace] Incidents by Falco Priority",
                "type": "histogram",
                "params": _histogram_params(),
                "aggs": [
                    {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
                    {"id": "2", "enabled": True, "type": "terms", "schema": "segment", "params": {
                        "field": "falco.priority",
                        "size": 5,
                        "order": "desc",
                        "orderBy": "1",
                        "otherBucket": False,
                        "missingBucket": False,
                    }},
                ],
            }),
            "uiStateJSON": "{}",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": _search_source(),
            },
        },
        "references": [_index_reference()],
    }
    objects.append(bar_vis)

    search_obj = {
        "type": "search",
        "id": "origintrace-detailed-audit-table",
        "attributes": {
            "title": "[OriginTrace] Incident Audit Stream",
            "description": (
                "Incidents indexed from the OriginTrace receiver store, with the "
                "correlated source file, function, line, sink, and reachability verdict."
            ),
            "columns": [
                "@timestamp",
                "origintrace.incident_id",
                "falco.priority",
                "falco.rule",
                "process.cmdline",
                "origintrace.source_origin.file",
                "origintrace.source_origin.function",
                "origintrace.source_origin.line",
                "origintrace.source_origin.sink",
                "origintrace.reachability_score",
                "origintrace.reachability_verdict",
            ],
            "sort": [["@timestamp", "desc"]],
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": _search_source(),
            },
        },
        "references": [_index_reference()],
    }
    objects.append(search_obj)

    dashboard_obj = {
        "type": "dashboard",
        "id": "origintrace-kibana-overview",
        "attributes": {
            "title": "[OriginTrace] DevSecOps Runtime-to-Source Intelligence Dashboard",
            "description": "Dashboard of incidents indexed from the OriginTrace receiver store.",
            "panelsJSON": json.dumps(DASHBOARD_PANELS),
            "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
            "version": 1,
            "timeRestore": True,
            "timeFrom": "now-24h",
            "timeTo": "now",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "query": {"query": "", "language": "kuery"},
                    "filter": [],
                }),
            },
        },
        "references": DASHBOARD_REFERENCES,
    }
    objects.append(dashboard_obj)

    return "\n".join(json.dumps(obj) for obj in objects) + "\n"


def wait_for_kibana(kibana_url: str = KIBANA_URL, timeout: float = 180.0) -> None:
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        try:
            response = httpx.get(f"{kibana_url}/api/status", timeout=5.0)
            if response.status_code == 200:
                level = ((response.json().get("status") or {}).get("overall") or {}).get("level")
                if level in (None, "available", "degraded"):
                    return
        except httpx.HTTPError as exc:
            last_error = exc
        time.sleep(2.0)
    raise RuntimeError(f"Kibana did not become ready at {kibana_url}: {last_error}")


def import_to_kibana(kibana_url: str = KIBANA_URL, wait: bool = True):
    ndjson_content = build_saved_objects()
    NDJSON_PATH.write_text(ndjson_content, encoding="utf-8")
    print(f"Generated {NDJSON_PATH}")

    if wait:
        wait_for_kibana(kibana_url)

    url = f"{kibana_url}/api/saved_objects/_import?overwrite=true"
    files = {
        "file": ("origintrace_dashboard.ndjson", ndjson_content.encode("utf-8"), "application/ndjson")
    }
    response = httpx.post(url, headers=HEADERS, files=files, timeout=30.0)
    print(f"Kibana Import Status: {response.status_code}")
    try:
        body = response.json()
    except json.JSONDecodeError:
        print("Response Body:", response.text)
        response.raise_for_status()
        return None
    print("Response Body:", json.dumps(body, indent=2))
    if response.status_code != 200 or not body.get("success"):
        raise RuntimeError(f"Kibana import failed: {body}")
    return body


if __name__ == "__main__":
    try:
        import_to_kibana()
    except Exception as exc:
        print(exc, file=sys.stderr)
        sys.exit(1)
