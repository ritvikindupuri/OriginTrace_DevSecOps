import os
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from fastapi.testclient import TestClient

from origintrace_core.receiver import create_receiver_app


WORKLOAD = """
import os

@app.get("/api/v1/diagnostics/ping")
def diagnostic_ping(host: str):
    result = os.system(f"ping -c 1 {host}")
    return result

def unused_archive():
    return os.system("tar czf /tmp/backup.tgz /var/log")
"""


class TestReceiverPipeline(unittest.TestCase):
    def test_webhook_stores_and_correlates(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = os.path.join(tmp, "ws")
            os.makedirs(workspace)
            with open(os.path.join(workspace, "app.py"), "w", encoding="utf-8") as handle:
                handle.write(textwrap.dedent(WORKLOAD).lstrip("\n"))
            store_dir = os.path.join(tmp, "data")
            rules = os.path.join(tmp, "rules")
            app = create_receiver_app(
                storage_dir=store_dir,
                workspace=workspace,
                synthesize_dir=rules,
            )
            client = TestClient(app)
            response = client.post("/webhook/falco", json={
                "priority": "WARNING",
                "rule": "Process spawned",
                "time": "2026-01-01T00:00:00Z",
                "output": "ping started",
                "output_fields": {
                    "evt.type": "execve",
                    "proc.name": "ping",
                    "proc.cmdline": "ping -c 1 127.0.0.1",
                },
                "tags": ["execve"],
            })
            self.assertEqual(response.status_code, 200)
            body = response.json()
            self.assertEqual(body["status"], "processed")
            best = body["correlation"]["best_match"]
            self.assertEqual(best["function"], "diagnostic_ping")
            self.assertEqual(best["sink"], "os.system")
            self.assertNotEqual(best["function"], "unused_archive")
            self.assertEqual(body["reachability"]["verdict"], "CONFIRMED_EXPLOITABLE")
            self.assertIn("subprocess.run", body["remediation"]["diff"])
            self.assertIn("host", body["remediation"]["new_source"])
            self.assertNotIn('os.system(f"ping -c 1 {host}")', body["remediation"]["new_source"])
            self.assertIn("unused_archive", body["remediation"]["new_source"])
            self.assertTrue(os.path.isfile(body["synthesis"]["file_written"]))

            stored = client.get("/api/v1/incidents").json()
            self.assertEqual(stored["count"], 1)
            incident = stored["incidents"][0]
            self.assertEqual(incident["incident_id"], body["incident_id"])
            self.assertEqual(incident["correlation"]["best_match"]["function"], "diagnostic_ping")
            self.assertIn("reachability", incident)

            fetched = client.get(f"/api/v1/incidents/{body['incident_id']}")
            self.assertEqual(fetched.status_code, 200)
            self.assertEqual(fetched.json()["correlation"]["best_match"]["line"], best["line"])

    def test_webhook_does_not_invent_a_match_for_an_unrelated_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = os.path.join(tmp, "ws")
            os.makedirs(workspace)
            with open(os.path.join(workspace, "app.py"), "w", encoding="utf-8") as handle:
                handle.write(textwrap.dedent(WORKLOAD).lstrip("\n"))
            app = create_receiver_app(
                storage_dir=os.path.join(tmp, "data"),
                workspace=workspace,
                synthesize_dir=os.path.join(tmp, "rules"),
            )
            response = TestClient(app).post("/webhook/falco", json={
                "priority": "WARNING",
                "rule": "Terminal Shell Spawned in Production Container",
                "time": "2026-01-01T00:00:00Z",
                "output": "shell",
                "output_fields": {
                    "evt.type": "execve",
                    "proc.name": "zz-not-a-binary",
                    "proc.cmdline": "zz-not-a-binary --flag",
                },
            })
            body = response.json()
            self.assertEqual(body["status"], "processed")
            self.assertIsNone(body["correlation"]["best_match"])
            self.assertFalse(body["remediation"]["ok"])
            self.assertGreaterEqual(body["correlation"]["category_match_count"], 2)


if __name__ == "__main__":
    unittest.main()
