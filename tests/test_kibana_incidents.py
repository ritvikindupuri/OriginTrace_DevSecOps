import inspect
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from origintrace_core.receiver import OriginTraceIncidentStore
import kibana.live_streamer as live_streamer
import kibana.refresh_live_data as refresh_live_data
import kibana.seed_elasticsearch as seed_elasticsearch


class TestKibanaReadsIncidentStore(unittest.TestCase):
    def test_empty_store_produces_no_documents(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(seed_elasticsearch.documents_from_store(tmp), [])
            self.assertEqual(refresh_live_data.documents_from_store(tmp), [])
            self.assertEqual(live_streamer.documents_from_store(tmp), [])
            self.assertEqual(live_streamer.poll_once(set(), tmp), [])

    def test_documents_come_from_the_receiver_store(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = OriginTraceIncidentStore(tmp)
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
            for loader in (
                seed_elasticsearch.documents_from_store,
                refresh_live_data.documents_from_store,
                live_streamer.documents_from_store,
            ):
                documents = loader(tmp)
                self.assertEqual(len(documents), 1)
                document = documents[0]
                self.assertEqual(document["falco"]["rule"], "Unique Rule From Store")
                self.assertEqual(document["process"]["cmdline"], "ping -c 1 127.0.0.1")
                self.assertEqual(document["origintrace"]["source_origin"]["function"], "diagnostic_ping")
                self.assertEqual(document["origintrace"]["source_origin"]["line"], 36)
                self.assertEqual(document["origintrace"]["reachability_verdict"], "CONFIRMED_EXPLOITABLE")
                self.assertIsNone(document["container"]["image"])

            seen = set()
            first = live_streamer.poll_once(seen, tmp)
            second = live_streamer.poll_once(seen, tmp)
            self.assertEqual(len(first), 1)
            self.assertEqual(second, [])

    def test_scripts_do_not_embed_a_prepared_incident_catalog(self):
        source = "\n".join([
            inspect.getsource(seed_elasticsearch),
            inspect.getsource(refresh_live_data),
            inspect.getsource(live_streamer),
        ])
        self.assertNotIn("Service Account Token", source)
        self.assertNotIn("INCIDENTS =", source)
        self.assertNotIn("random.choice", source)


if __name__ == "__main__":
    unittest.main()
