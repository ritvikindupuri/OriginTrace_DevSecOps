#!/usr/bin/env python3
"""Index incidents from the receiver store into Elasticsearch."""
import os
import sys
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx

from kibana.incidents import load_documents

ES_HOST = os.getenv("ELASTICSEARCH_URL", "http://localhost:9200")


def documents_from_store(storage_dir=None):
    return load_documents(storage_dir)


def seed_elasticsearch(storage_dir=None, es_host: str = ES_HOST):
    documents = documents_from_store(storage_dir)
    if not documents:
        print("Incident store is empty. Nothing was indexed.")
        print("Run the demo or POST an alert to the receiver, then seed again.")
        return 0

    client = httpx.Client(timeout=10.0)
    mapping_file = os.path.join(os.path.dirname(__file__), "elasticsearch_mappings.json")
    if os.path.isfile(mapping_file):
        with open(mapping_file, "r", encoding="utf-8") as handle:
            mapping_data = json.load(handle)
        try:
            response = client.put(f"{es_host}/_index_template/origintrace_template", json=mapping_data)
            print(f"[ES] Index template: {response.status_code}")
        except httpx.HTTPError as exc:
            print(f"[ES] Could not apply the index template: {exc}")

    index_name = f"origintrace-events-{datetime.now(timezone.utc).strftime('%Y.%m.%d')}"
    indexed = 0
    for incident in documents:
        try:
            response = client.post(f"{es_host}/{index_name}/_doc", json=incident)
        except httpx.HTTPError as exc:
            print(f"[ES] Failed to index incident {incident.get('origintrace', {}).get('incident_id')}: {exc}")
            continue
        if response.status_code in (200, 201):
            indexed += 1
            priority = (incident.get("falco") or {}).get("priority")
            print(f"[ES] Indexed {incident.get('origintrace', {}).get('incident_id')} [{priority}]")
        else:
            print(f"[ES] Index write returned {response.status_code}")
    print(f"Indexed {indexed} of {len(documents)} incident(s) from the receiver store.")
    return indexed


if __name__ == "__main__":
    seed_elasticsearch()
