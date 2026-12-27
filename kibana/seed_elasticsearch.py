#!/usr/bin/env python3
"""Index incidents from the receiver store into Elasticsearch."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from kibana.elasticsearch import ES_HOST, index_documents
from kibana.incidents import load_documents


def documents_from_store(storage_dir=None):
    return load_documents(storage_dir)


def seed_elasticsearch(storage_dir=None, es_host: str = ES_HOST):
    documents = documents_from_store(storage_dir)
    if not documents:
        print("Incident store is empty. Nothing was indexed.")
        print("Run the demo or POST an alert to the receiver, then seed again.")
        return 0

    indexed = index_documents(documents, es_host=es_host)
    print(f"Indexed {indexed} of {len(documents)} incident(s) from the receiver store.")
    return indexed


if __name__ == "__main__":
    seed_elasticsearch()
