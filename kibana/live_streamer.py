"""Poll the receiver incident store and index new incidents into Elasticsearch."""
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import httpx

from kibana.incidents import load_incidents, to_elasticsearch_document

ES_HOST = os.getenv("ELASTICSEARCH_URL", "http://localhost:9200")


def documents_from_store(storage_dir=None):
    return [to_elasticsearch_document(incident) for incident in load_incidents(storage_dir)]


def poll_once(seen, storage_dir=None):
    """Return documents for incident ids that have not been streamed yet."""
    fresh = []
    for incident in load_incidents(storage_dir):
        incident_id = incident.get("incident_id")
        if not incident_id or incident_id in seen:
            continue
        seen.add(incident_id)
        fresh.append(to_elasticsearch_document(incident))
    return fresh


def stream_once(seen, storage_dir=None, es_host: str = ES_HOST):
    documents = poll_once(seen, storage_dir)
    if not documents:
        print("No new incidents in the receiver store.")
        return 0
    indexed = 0
    from datetime import datetime, timezone
    index_name = f"origintrace-events-{datetime.now(timezone.utc).strftime('%Y.%m.%d')}"
    for document in documents:
        try:
            response = httpx.post(f"{es_host}/{index_name}/_doc", json=document, timeout=10.0)
        except httpx.HTTPError as exc:
            print(f"Elasticsearch write failed: {exc}")
            continue
        if response.status_code in (200, 201):
            indexed += 1
    print(f"Indexed {indexed} new incident(s) from the receiver store.")
    return indexed


def stream_continuously(storage_dir=None, es_host: str = ES_HOST, interval: float = 10.0):
    print("OriginTrace incident streamer watching the receiver store.")
    seen = set()
    while True:
        stream_once(seen, storage_dir=storage_dir, es_host=es_host)
        time.sleep(interval)


if __name__ == "__main__":
    stream_continuously()
