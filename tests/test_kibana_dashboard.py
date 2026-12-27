import inspect
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from origintrace_core.receiver import OriginTraceIncidentStore
import kibana.elasticsearch as elasticsearch
import kibana.import_saved_objects as import_saved_objects
import kibana.live_streamer as live_streamer
import kibana.refresh_live_data as refresh_live_data
import kibana.seed_elasticsearch as seed_elasticsearch


ROOT = os.path.dirname(os.path.dirname(__file__))


def _saved_objects():
    ndjson = import_saved_objects.build_saved_objects()
    return [json.loads(line) for line in ndjson.splitlines() if line.strip()]


def _store_one_incident(directory):
    store = OriginTraceIncidentStore(directory)
    incident_id = store.save_incident({
        "rule": "Unique Rule From Store",
        "priority": "WARNING",
        "output": "ping observed",
        "time": "2026-01-01T00:00:00Z",
        "output_fields": {
            "proc.name": "ping",
            "proc.cmdline": "ping -c 1 127.0.0.1",
            "proc.pname": "python",
        },
    })
    store.update_incident(incident_id, {
        "correlation": {
            "best_match": {
                "file": "sample_workload/app.py",
                "function": "diagnostic_ping",
                "line": 36,
                "sink": "os.system",
            }
        },
        "reachability": {
            "reachability_score": 100,
            "verdict": "CONFIRMED_EXPLOITABLE",
        },
    })
    return incident_id


class TestSavedObjects(unittest.TestCase):
    def test_data_view_uses_kibana_index_pattern_type(self):
        objects = {item["id"]: item for item in _saved_objects()}
        data_view = objects["origintrace-data-view"]
        self.assertEqual(data_view["type"], "index-pattern")
        self.assertEqual(data_view["attributes"]["title"], "origintrace-events-*")
        self.assertEqual(data_view["attributes"]["timeFieldName"], "@timestamp")
        for object_id in (
            "origintrace-reachability-donut",
            "origintrace-threat-priority-bar",
            "origintrace-detailed-audit-table",
        ):
            refs = objects[object_id]["references"]
            self.assertEqual(refs[0]["type"], "index-pattern")
            self.assertEqual(refs[0]["id"], "origintrace-data-view")

    def test_bar_chart_uses_segment_for_the_priority_axis_and_complete_params(self):
        objects = {item["id"]: item for item in _saved_objects()}
        vis_state = json.loads(objects["origintrace-threat-priority-bar"]["attributes"]["visState"])
        self.assertEqual(vis_state["type"], "histogram")
        schemas = {agg["id"]: agg["schema"] for agg in vis_state["aggs"]}
        self.assertEqual(schemas["1"], "metric")
        self.assertEqual(schemas["2"], "segment")
        self.assertEqual(vis_state["aggs"][1]["params"]["field"], "falco.priority")
        params = vis_state["params"]
        self.assertTrue(params["seriesParams"])
        self.assertEqual(params["seriesParams"][0]["data"]["id"], "1")
        self.assertEqual(params["seriesParams"][0]["type"], "histogram")
        self.assertTrue(params["addTooltip"])
        self.assertTrue(params["categoryAxes"])
        self.assertTrue(params["valueAxes"])

    def test_donut_description_matches_reachability_score_verdicts(self):
        objects = {item["id"]: item for item in _saved_objects()}
        description = objects["origintrace-reachability-donut"]["attributes"]["description"]
        self.assertIn("reachability score", description)
        self.assertIn("CONFIRMED_EXPLOITABLE", description)
        self.assertIn("STATIC_ONLY", description)
        self.assertNotIn("kernel syscall", description.lower())
        vis_state = json.loads(objects["origintrace-reachability-donut"]["attributes"]["visState"])
        self.assertEqual(vis_state["aggs"][1]["params"]["field"], "origintrace.reachability_verdict")

    def test_dashboard_panel_order_is_stable(self):
        objects = {item["id"]: item for item in _saved_objects()}
        dashboard = objects["origintrace-kibana-overview"]
        refs = dashboard["references"]
        self.assertEqual(
            [ref["id"] for ref in refs],
            [
                "origintrace-threat-priority-bar",
                "origintrace-reachability-donut",
                "origintrace-detailed-audit-table",
            ],
        )
        refresh_source = inspect.getsource(refresh_live_data)
        self.assertNotIn("panelsJSON", refresh_source)
        self.assertNotIn("origintrace-kibana-overview", refresh_source)

    def test_checked_in_ndjson_matches_the_builder(self):
        path = os.path.join(ROOT, "kibana", "origintrace_dashboard.ndjson")
        with open(path, "r", encoding="utf-8") as handle:
            checked_in = handle.read()
        self.assertEqual(checked_in, import_saved_objects.build_saved_objects())


class TestIdempotentIndexing(unittest.TestCase):
    def test_loaders_upsert_by_incident_id_and_apply_the_template(self):
        with tempfile.TemporaryDirectory() as tmp:
            incident_id = _store_one_incident(tmp)
            puts = []
            templates = []

            def fake_put(url, json=None):
                response = MagicMock()
                response.status_code = 200
                response.raise_for_status = MagicMock()
                if "/_index_template/" in url:
                    templates.append(url)
                elif "/_doc/" in url:
                    puts.append((url, json))
                return response

            def fake_post(url, json=None):
                response = MagicMock()
                response.status_code = 200
                response.raise_for_status = MagicMock()
                return response

            client = MagicMock()
            client.put.side_effect = fake_put
            client.post.side_effect = fake_post
            client.close = MagicMock()

            with patch("kibana.elasticsearch.httpx.Client", return_value=client):
                first = seed_elasticsearch.seed_elasticsearch(tmp, es_host="http://es.test")
                second = seed_elasticsearch.seed_elasticsearch(tmp, es_host="http://es.test")
                refreshed = refresh_live_data.refresh_data(tmp, es_host="http://es.test")
                streamed = live_streamer.stream_once(set(), tmp, es_host="http://es.test")

            self.assertEqual(first, 1)
            self.assertEqual(second, 1)
            self.assertEqual(refreshed, 1)
            self.assertEqual(streamed, 1)
            self.assertEqual(len(templates), 4)
            self.assertEqual(len(puts), 4)
            for url, document in puts:
                self.assertTrue(url.endswith(f"/origintrace-events-live/_doc/{incident_id}"))
                self.assertEqual(document["origintrace"]["incident_id"], incident_id)
                self.assertEqual(document["origintrace"]["reachability_verdict"], "CONFIRMED_EXPLOITABLE")

    def test_document_id_is_required(self):
        with self.assertRaises(ValueError):
            elasticsearch.document_id({"falco": {"rule": "x"}})


class TestLogstashCoherence(unittest.TestCase):
    def test_logstash_writes_nested_raw_alerts_outside_the_dashboard_index(self):
        path = os.path.join(ROOT, "kibana", "logstash.conf")
        with open(path, "r", encoding="utf-8") as handle:
            conf = handle.read()
        self.assertIn('"[falco][rule]"', conf)
        self.assertIn('"[falco][priority]"', conf)
        self.assertIn("origintrace-raw-alerts-", conf)
        self.assertNotIn('"falco.rule"', conf)
        self.assertNotIn("origintrace-events-", conf)
        self.assertNotIn("Falco_eBPF", conf)


if __name__ == "__main__":
    unittest.main()
