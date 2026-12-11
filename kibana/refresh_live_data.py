"""Index the receiver's incidents into Elasticsearch and refresh the dashboard time range."""
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx

from kibana.incidents import load_documents

ES_HOST = os.getenv("ELASTICSEARCH_URL", "http://localhost:9200")
KIBANA_URL = os.getenv("KIBANA_URL", "http://localhost:5601")
HEADERS = {"kbn-xsrf": "true", "Content-Type": "application/json"}


def documents_from_store(storage_dir=None):
    return load_documents(storage_dir)


def index_store(storage_dir=None, es_host: str = ES_HOST):
    documents = documents_from_store(storage_dir)
    if not documents:
        print("Incident store is empty. No Elasticsearch documents were written.")
        return 0
    from datetime import datetime, timezone
    index_name = f"origintrace-events-{datetime.now(timezone.utc).strftime('%Y.%m.%d')}"
    indexed = 0
    for document in documents:
        try:
            response = httpx.post(f"{es_host}/{index_name}/_doc", json=document, timeout=10.0)
        except httpx.HTTPError as exc:
            print(f"Elasticsearch write failed: {exc}")
            continue
        if response.status_code in (200, 201):
            indexed += 1
    print(f"Indexed {indexed} of {len(documents)} incident(s) from the receiver store into {index_name}.")
    return indexed


def update_dashboard_time_range(kibana_url: str = KIBANA_URL):
    dash_body = {
        "attributes": {
            "title": "[OriginTrace] DevSecOps Runtime-to-Source Intelligence Dashboard",
            "description": "Dashboard of incidents read from the OriginTrace receiver store",
            "panelsJSON": json.dumps([
                {
                    "version": "8.15.0",
                    "type": "visualization",
                    "gridData": {"x": 0, "y": 0, "w": 24, "h": 14, "i": "1"},
                    "panelIndex": "1",
                    "embeddableConfig": {},
                    "panelRefName": "panel_1"
                },
                {
                    "version": "8.15.0",
                    "type": "visualization",
                    "gridData": {"x": 24, "y": 0, "w": 24, "h": 14, "i": "2"},
                    "panelIndex": "2",
                    "embeddableConfig": {},
                    "panelRefName": "panel_2"
                },
                {
                    "version": "8.15.0",
                    "type": "search",
                    "gridData": {"x": 0, "y": 14, "w": 48, "h": 20, "i": "3"},
                    "panelIndex": "3",
                    "embeddableConfig": {},
                    "panelRefName": "panel_3"
                }
            ]),
            "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
            "version": 1,
            "timeRestore": True,
            "timeFrom": "now-24h",
            "timeTo": "now",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({
                    "query": {"query": "", "language": "kuery"},
                    "filter": []
                })
            }
        },
        "references": [
            {"name": "panel_1", "type": "visualization", "id": "origintrace-reachability-donut"},
            {"name": "panel_2", "type": "visualization", "id": "origintrace-threat-priority-bar"},
            {"name": "panel_3", "type": "search", "id": "origintrace-detailed-audit-table"},
        ]
    }
    try:
        response = httpx.post(
            f"{kibana_url}/api/saved_objects/dashboard/origintrace-kibana-overview?overwrite=true",
            headers=HEADERS,
            json=dash_body,
            timeout=10.0,
        )
    except httpx.HTTPError as exc:
        print(f"Kibana dashboard update failed: {exc}")
        return None
    print(f"Kibana dashboard update returned {response.status_code}")
    return response.status_code


def refresh_data(storage_dir=None):
    indexed = index_store(storage_dir)
    update_dashboard_time_range()
    return indexed


if __name__ == "__main__":
    refresh_data()
