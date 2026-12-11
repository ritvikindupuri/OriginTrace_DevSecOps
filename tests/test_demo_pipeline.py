import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import demo_attack_to_patch
from origintrace_core.remediation import apply_patch_on_branch


ROOT = os.path.dirname(os.path.dirname(__file__))


class TestDemoPipeline(unittest.TestCase):
    def test_demo_posts_an_observed_alert_and_the_patch_is_not_a_fixed_string(self):
        with open(demo_attack_to_patch.__file__, "r", encoding="utf-8") as handle:
            demo_source = handle.read()
        self.assertNotIn("sample_workload/app.py (Vulnerable)", demo_source)
        self.assertNotIn("sample_workload/app.py (Hardened)", demo_source)

        with tempfile.TemporaryDirectory() as tmp:
            detection = demo_attack_to_patch.run_detection(
                ROOT,
                os.path.join(tmp, "data"),
                os.path.join(tmp, "rules"),
                host="127.0.0.1",
            )
            alert = detection["alert"]
            body = detection["response"]
            cmdline = alert["output_fields"]["proc.cmdline"]
            self.assertIn("ping", cmdline)
            self.assertIn("127.0.0.1", cmdline)
            self.assertEqual(detection["http_status"], 200)
            self.assertEqual(body["status"], "processed")
            best = body["correlation"]["best_match"]
            self.assertEqual(best["function"], "diagnostic_ping")
            self.assertEqual(best["sink"], "os.system")
            self.assertTrue(best["file"].endswith(os.path.join("sample_workload", "app.py")))
            remediation = body["remediation"]
            self.assertTrue(remediation["ok"])
            self.assertIn("subprocess.run", remediation["diff"])
            self.assertIn("host", remediation["new_source"])
            self.assertNotIn("os.system", remediation["new_source"])

            repo = os.path.join(tmp, "repo")
            os.makedirs(os.path.join(repo, "sample_workload"))
            original = os.path.join(ROOT, "sample_workload", "app.py")
            target = os.path.join(repo, "sample_workload", "app.py")
            with open(original, "r", encoding="utf-8") as handle:
                original_source = handle.read()
            with open(target, "w", encoding="utf-8") as handle:
                handle.write(original_source)
            env = dict(os.environ)
            env.update({
                "GIT_AUTHOR_NAME": "OriginTrace Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "OriginTrace Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            })
            subprocess.check_call(["git", "init", "-b", "main"], cwd=repo, env=env)
            subprocess.check_call(["git", "add", "sample_workload/app.py"], cwd=repo, env=env)
            subprocess.check_call(
                ["git", "-c", "commit.gpgsign=false", "commit", "-m", "base"],
                cwd=repo,
                env=env,
            )
            applied = apply_patch_on_branch(
                repo,
                remediation["relative_path"],
                remediation["new_source"],
                branch="origintrace/fix-demo-test",
                message="Apply demo patch",
                worktree_parent=os.path.join(tmp, "worktrees"),
            )
            self.assertIn("subprocess.run", applied["diff"])
            self.assertNotIn("(Hardened)", applied["diff"])


if __name__ == "__main__":
    unittest.main()
