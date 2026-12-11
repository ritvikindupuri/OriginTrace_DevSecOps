import json
import os
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from origintrace_core.resolver import WorkloadResolver, _image_repository


def _write(directory, relative, source="x = 1\n"):
    path = os.path.join(directory, relative)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(textwrap.dedent(source).lstrip("\n"))
    return path


class TestWorkloadResolver(unittest.TestCase):
    def test_image_repository_strips_a_tag(self):
        self.assertEqual(
            _image_repository("ghcr.io/enterprise/data-gateway:v1.2.3"),
            "ghcr.io/enterprise/data-gateway",
        )

    def test_manifest_limits_candidates_to_the_mapped_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            kept = _write(tmp, "sample_workload/app.py")
            _write(tmp, "other/app.py")
            with open(os.path.join(tmp, "origintrace.workloads.json"), "w", encoding="utf-8") as handle:
                json.dump({"images": {"ghcr.io/enterprise/data-gateway": ["sample_workload"]}}, handle)
            resolved = WorkloadResolver(tmp).resolve_source_target({
                "container.image.repository": "ghcr.io/enterprise/data-gateway:v1",
                "proc.cmdline": "ping -c 1 127.0.0.1",
            })
            self.assertEqual(resolved["resolution"], "mapped")
            self.assertEqual(resolved["candidate_source_files"], [kept])

    def test_container_and_pod_mappings(self):
        with tempfile.TemporaryDirectory() as tmp:
            kept = _write(tmp, "sample_workload/app.py")
            _write(tmp, "other/app.py")
            with open(os.path.join(tmp, "origintrace.workloads.json"), "w", encoding="utf-8") as handle:
                json.dump({
                    "containers": {"data-gateway": ["sample_workload"]},
                    "pods": {"data-gateway": ["sample_workload"]},
                }, handle)
            by_container = WorkloadResolver(tmp).resolve_source_target({"container.name": "data-gateway"})
            by_pod = WorkloadResolver(tmp).resolve_source_target({
                "k8s.pod.name": "data-gateway-659f8-x2k41",
            })
            self.assertEqual(by_container["candidate_source_files"], [kept])
            self.assertEqual(by_pod["resolution"], "mapped")
            self.assertEqual(by_pod["candidate_source_files"], [kept])

    def test_alert_source_path_pins_one_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            inside = _write(tmp, "inside/app.py")
            _write(tmp, "outside/app.py")
            resolved = WorkloadResolver(tmp).resolve_source_target({"fd.name": inside})
            self.assertEqual(resolved["resolution"], "pinned")
            self.assertEqual(resolved["candidate_source_files"], [inside])

    def test_unmapped_alert_searches_the_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            _write(tmp, "a.py")
            _write(tmp, "b.py")
            resolved = WorkloadResolver(tmp).resolve_source_target({"proc.cmdline": "ping"})
            self.assertEqual(resolved["resolution"], "workspace")
            self.assertEqual(len(resolved["candidate_source_files"]), 2)

    def test_manifest_paths_outside_the_workspace_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            inside = _write(tmp, "app.py")
            with open(os.path.join(tmp, "origintrace.workloads.json"), "w", encoding="utf-8") as handle:
                json.dump({"images": {"example/app": ["../outside"]}}, handle)
            resolved = WorkloadResolver(tmp).resolve_source_target({
                "container.image.repository": "example/app",
            })
            self.assertIn(inside, resolved["candidate_source_files"])
            self.assertTrue(all(path.startswith(os.path.abspath(tmp)) for path in resolved["candidate_source_files"]))


if __name__ == "__main__":
    unittest.main()
