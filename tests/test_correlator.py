import json
import os
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from origintrace_core.correlator import SyscallCorrelator
from origintrace_core.synthesizer import SemgrepRuleSynthesizer
from origintrace_core.reachability import ExploitReachabilityEngine


ROOT = os.path.dirname(os.path.dirname(__file__))


def _write(directory, relative, source):
    path = os.path.join(directory, relative)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(textwrap.dedent(source).lstrip("\n"))
    return path


class TestOriginTraceCore(unittest.TestCase):
    def setUp(self):
        self.workspace = ROOT

    def test_ast_visitor_detects_command_execution(self):
        correlator = SyscallCorrelator(self.workspace)
        live_telemetry_record = {
            "rule": "Terminal Shell Spawned in Production Container",
            "output": "Interactive shell spawned in container cmdline=ping -c 1 127.0.0.1; id",
            "output_fields": {"proc.cmdline": "ping -c 1 127.0.0.1; id", "proc.name": "ping"},
        }

        result = correlator.correlate_falco_alert(live_telemetry_record)
        self.assertEqual(result["correlation_confidence"], "HIGH")
        self.assertGreater(len(result["matched_ast_sinks"]), 0)
        self.assertEqual(result["best_match"]["function"], "diagnostic_ping")
        self.assertEqual(result["best_match"]["sink"], "os.system")
        self.assertTrue(result["best_match"]["file"].endswith(os.path.join("sample_workload", "app.py")))

    def test_sample_alert_uses_workload_manifest_and_cmdline(self):
        correlator = SyscallCorrelator(self.workspace)
        with open(os.path.join(self.workspace, "sample_alert.json"), "r", encoding="utf-8") as handle:
            alert = json.load(handle)
        result = correlator.correlate_falco_alert(alert)
        self.assertEqual(result["resolver"]["resolution"], "mapped")
        self.assertEqual(result["correlation_confidence"], "HIGH")
        self.assertEqual(result["best_match"]["function"], "diagnostic_ping")
        self.assertIn("ping", result["best_match"]["source_excerpt"])

    def test_semgrep_rule_synthesis(self):
        with tempfile.TemporaryDirectory() as tmp:
            synthesizer = SemgrepRuleSynthesizer(output_dir=tmp)
            correlation = {
                "falco_rule": "Terminal Shell Spawned in Production Container",
                "target_category": "command_execution",
                "matched_ast_sinks": [{"sink": "os.system", "line": 36, "file": "sample_workload/app.py"}],
            }
            res = synthesizer.synthesize_rule_from_correlation(correlation)
            self.assertTrue(res["rule_id"].startswith("auto-origintrace"))
            self.assertTrue(os.path.exists(res["file_written"]))

    def test_exploit_reachability_scoring(self):
        engine = ExploitReachabilityEngine(workspace=self.workspace)
        app_path = os.path.join(self.workspace, "sample_workload", "app.py")
        with open(app_path, "r", encoding="utf-8") as handle:
            line = next(
                index for index, text in enumerate(handle, start=1)
                if "os.system" in text
            )
        static_finding = {"sink": "os.system", "file": app_path, "line": line}
        runtime_events = [{
            "rule": "Terminal Shell Spawned in Production Container",
            "output_fields": {"proc.cmdline": "ping -c 1 127.0.0.1; whoami"},
        }]
        reachability = engine.calculate_reachability(static_finding, runtime_events)
        self.assertGreaterEqual(reachability["reachability_score"], 75)
        self.assertEqual(reachability["verdict"], "CONFIRMED_EXPLOITABLE")
        self.assertTrue(reachability["requires_immediate_hotfix"])
        self.assertTrue(reachability["structure"]["reachable_from_route"])
        self.assertTrue(reachability["structure"]["tainted_from_entry"])


class TestCorrelationRanking(unittest.TestCase):
    def test_cmdline_picks_the_matching_call_not_every_command_sink(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "svc/pinger.py", """
                import os
                def diagnostic_ping(host):
                    return os.system(f"ping -c 1 {host}")
            """)
            _write(tmp, "svc/archive.py", """
                import os
                def unused_archive():
                    return os.system("tar czf /tmp/backup.tgz /var/log")
            """)
            result = SyscallCorrelator(tmp).correlate_falco_alert({
                "rule": "something happened",
                "output": "spawned",
                "output_fields": {
                    "evt.type": "execve",
                    "proc.name": "ping",
                    "proc.cmdline": "ping -c 1 10.1.2.3",
                },
            })
            self.assertEqual(result["category_match_count"], 2)
            self.assertEqual(len(result["matched_ast_sinks"]), 1)
            self.assertTrue(result["best_match"]["file"].endswith("pinger.py"))
            self.assertEqual(result["best_match"]["function"], "diagnostic_ping")
            self.assertEqual(result["correlation_confidence"], "HIGH")

    def test_unrelated_cmdline_does_not_return_category_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "svc/pinger.py", """
                import os
                def diagnostic_ping(host):
                    return os.system(f"ping -c 1 {host}")
            """)
            _write(tmp, "svc/archive.py", """
                import os
                def unused_archive():
                    return os.system("tar czf /tmp/backup.tgz /var/log")
            """)
            result = SyscallCorrelator(tmp).correlate_falco_alert({
                "rule": "Terminal Shell Spawned in Production Container",
                "output": "shell words should not be enough",
                "output_fields": {
                    "evt.type": "execve",
                    "proc.name": "zz-not-a-binary",
                    "proc.cmdline": "zz-not-a-binary --flag",
                },
            })
            self.assertGreaterEqual(result["category_match_count"], 2)
            self.assertEqual(result["matched_ast_sinks"], [])
            self.assertIsNone(result["best_match"])
            self.assertEqual(result["correlation_confidence"], "LOW")

    def test_more_specific_command_outranks_a_partial_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "app.py", """
                import os
                def loose(host):
                    return os.system(f"ping {host}")
                def exact(host):
                    return os.system(f"ping -c 1 {host}")
            """)
            result = SyscallCorrelator(tmp).correlate_falco_alert({
                "rule": "exec",
                "output": "exec",
                "output_fields": {"proc.name": "ping", "proc.cmdline": "ping -c 1 10.0.0.8"},
            })
            self.assertEqual(result["best_match"]["function"], "exact")
            self.assertGreater(
                result["best_match"]["match_score"],
                next(item["match_score"] for item in result["ranked_candidates"] if item["function"] == "loose"),
            )

    def test_file_path_field_selects_the_open_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "reads.py", """
                def read_secret():
                    return open("/etc/passwd")
                def read_cache():
                    return open("/tmp/cache")
            """)
            result = SyscallCorrelator(tmp).correlate_falco_alert({
                "rule": "file open",
                "output": "open",
                "output_fields": {"evt.type": "openat", "fd.name": "/etc/passwd", "proc.name": "python"},
            })
            self.assertEqual(result["target_category"], "file_access")
            self.assertEqual(result["best_match"]["function"], "read_secret")
            self.assertEqual(result["correlation_confidence"], "HIGH")

    def test_resolver_mapping_hides_a_better_cmdline_match_outside_the_workload(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "kept/app.py", """
                import os
                def health():
                    return os.system("echo ok")
            """)
            _write(tmp, "other/app.py", """
                import os
                def diagnostic_ping(host):
                    return os.system(f"ping -c 1 {host}")
            """)
            with open(os.path.join(tmp, "origintrace.workloads.json"), "w", encoding="utf-8") as handle:
                handle.write('{"images": {"ghcr.io/example/kept": ["kept"]}}')
            result = SyscallCorrelator(tmp).correlate_falco_alert({
                "rule": "exec",
                "output": "exec",
                "output_fields": {
                    "proc.cmdline": "ping -c 1 10.0.0.1",
                    "container.image.repository": "ghcr.io/example/kept:1.2.3",
                },
            })
            self.assertEqual(result["resolver"]["resolution"], "mapped")
            self.assertEqual(result["resolver"]["candidate_count"], 1)
            self.assertIsNone(result["best_match"])


if __name__ == "__main__":
    unittest.main()
