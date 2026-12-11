import os
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from origintrace_core.reachability import ExploitReachabilityEngine


def _write(source):
    handle = tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8")
    handle.write(textwrap.dedent(source).lstrip("\n"))
    handle.close()
    return handle.name


def _line(path, needle):
    with open(path, "r", encoding="utf-8") as handle:
        for index, text in enumerate(handle, start=1):
            if needle in text:
                return index
    raise AssertionError(needle)


class TestStructuralReachability(unittest.TestCase):
    def setUp(self):
        self.engine = ExploitReachabilityEngine()
        self.files = []

    def tearDown(self):
        for path in self.files:
            if os.path.exists(path):
                os.remove(path)

    def _score(self, source, needle, events):
        path = _write(source)
        self.files.append(path)
        finding = {"sink": "os.system", "file": path, "line": _line(path, needle)}
        return self.engine.calculate_reachability(finding, events)

    def test_route_parameter_flow_is_confirmed(self):
        source = """
            import os
            @app.get("/api/v1/diagnostics/ping")
            def diagnostic_ping(host: str):
                return os.system(f"ping -c 1 {host}")
        """
        scary = [{"rule": "Terminal Shell Spawned", "output_fields": {"proc.cmdline": "ping -c 1 x; whoami"}}]
        bland = [{"rule": "scheduled inventory", "output_fields": {"proc.cmdline": "nothing relevant"}}]
        left = self._score(source, "os.system", scary)
        right = self._score(source, "os.system", bland)
        self.assertEqual(left["reachability_score"], right["reachability_score"])
        self.assertGreaterEqual(left["reachability_score"], 75)
        self.assertEqual(left["verdict"], "CONFIRMED_EXPLOITABLE")
        self.assertTrue(left["structure"]["reachable_from_route"])
        self.assertTrue(left["structure"]["tainted_from_entry"])

    def test_dead_sink_stays_static_even_if_the_alert_says_shell(self):
        source = """
            import os
            @app.get("/healthz")
            def healthz():
                return {"status": "ok"}
            def unused():
                return os.system("ping -c 1 127.0.0.1; whoami")
        """
        result = self._score(source, "os.system", [{
            "rule": "Terminal Shell Spawned in Production Container",
            "output_fields": {"proc.cmdline": "ping -c 1 127.0.0.1; whoami"},
        }])
        self.assertLess(result["reachability_score"], 50)
        self.assertEqual(result["verdict"], "STATIC_ONLY")
        self.assertFalse(result["structure"]["reachable_from_entry"])
        self.assertFalse(result["requires_immediate_hotfix"])

    def test_helper_called_from_a_route_is_tainted(self):
        source = """
            import os
            @app.post("/run")
            def route(host: str):
                return helper(host)
            def helper(cmd: str):
                return os.system(f"ping -c 1 {cmd}")
        """
        result = self._score(source, "os.system", [])
        self.assertEqual(result["verdict"], "CONFIRMED_EXPLOITABLE")
        self.assertTrue(result["structure"]["reachable_from_route"])
        self.assertTrue(result["structure"]["tainted_from_entry"])
        self.assertEqual(result["structure"]["function"], "helper")

    def test_main_entry_without_a_route_is_theoretical(self):
        source = """
            import os
            def helper():
                os.system("echo hi")
            if __name__ == "__main__":
                helper()
        """
        result = self._score(source, "os.system", [])
        self.assertEqual(result["verdict"], "THEORETICAL_RISK")
        self.assertTrue(result["structure"]["reachable_from_entry"])
        self.assertFalse(result["structure"]["reachable_from_route"])
        self.assertGreaterEqual(result["reachability_score"], 50)
        self.assertLess(result["reachability_score"], 75)


if __name__ == "__main__":
    unittest.main()
