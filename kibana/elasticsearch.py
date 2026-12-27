"""Shared Elasticsearch helpers for OriginTrace incident loaders."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import quote

import httpx

ES_HOST = os.getenv("ELASTICSEARCH_URL", "http://localhost:9200")
INDEX_NAME = "origintrace-events-live"
INDEX_PATTERN = "origintrace-events-*"
TEMPLATE_NAME = "origintrace_template"
MAPPINGS_FILE = Path(__file__).resolve().parent / "elasticsearch_mappings.json"


def apply_index_template(client: httpx.Client, es_host: str = ES_HOST) -> int:
    with MAPPINGS_FILE.open("r", encoding="utf-8") as handle:
        mapping_data = json.load(handle)
    response = client.put(f"{es_host}/_index_template/{TEMPLATE_NAME}", json=mapping_data)
    response.raise_for_status()
    return response.status_code


def document_id(document: Dict[str, Any]) -> str:
    incident_id = (document.get("origintrace") or {}).get("incident_id")
    if not incident_id:
        raise ValueError("Elasticsearch documents must include origintrace.incident_id")
    return str(incident_id)


def upsert_document(
    client: httpx.Client,
    document: Dict[str, Any],
    es_host: str = ES_HOST,
    index_name: str = INDEX_NAME,
) -> httpx.Response:
    doc_id = quote(document_id(document), safe="")
    return client.put(f"{es_host}/{index_name}/_doc/{doc_id}", json=document)


def refresh_index(
    client: httpx.Client,
    es_host: str = ES_HOST,
    index_name: str = INDEX_NAME,
) -> None:
    response = client.post(f"{es_host}/{index_name}/_refresh")
    response.raise_for_status()


def index_documents(
    documents: Iterable[Dict[str, Any]],
    es_host: str = ES_HOST,
    client: Optional[httpx.Client] = None,
) -> int:
    """Apply the index template and upsert each incident by its incident id."""
    docs: List[Dict[str, Any]] = list(documents)
    owns_client = client is None
    http = client or httpx.Client(timeout=10.0)
    indexed = 0
    try:
        apply_index_template(http, es_host)
        for document in docs:
            incident_id = (document.get("origintrace") or {}).get("incident_id")
            try:
                response = upsert_document(http, document, es_host=es_host)
            except (httpx.HTTPError, ValueError) as exc:
                print(f"[ES] Failed to index incident {incident_id}: {exc}")
                continue
            if response.status_code in (200, 201):
                indexed += 1
                priority = (document.get("falco") or {}).get("priority")
                print(f"[ES] Indexed {incident_id} [{priority}]")
            else:
                print(f"[ES] Index write returned {response.status_code} for {incident_id}")
        if indexed:
            refresh_index(http, es_host)
    finally:
        if owns_client:
            http.close()
    return indexed
