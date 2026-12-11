import ast
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from origintrace_core.remediation import (
    PatchSynthesizer,
    apply_patch_on_branch,
    github_cli_authenticated,
    open_pull_request,
)


def _source(body):
    return textwrap.dedent(body).lstrip("\n")


def _line(source, needle):
    for index, text in enumerate(source.splitlines(), start=1):
        if needle in text:
            return index
    raise AssertionError(needle)


class TestPatchSynthesizer(unittest.TestCase):
    def test_patch_is_built_from_the_matched_call(self):
        ping = _source("""
            import os
            def diagnostic_ping(host):
                result = os.system(f"ping -c 1 {host}")
                return result
        """)
        curl = ping.replace("ping -c 1", "curl")
        with tempfile.TemporaryDirectory() as tmp:
            ping_path = os.path.join(tmp, "ping_app.py")
            curl_path = os.path.join(tmp, "curl_app.py")
            with open(ping_path, "w", encoding="utf-8") as handle:
                handle.write(ping)
            with open(curl_path, "w", encoding="utf-8") as handle:
                handle.write(curl)
            ping_patch = PatchSynthesizer().synthesize_patch(ping_path, _line(ping, "os.system"), tmp)
            curl_patch = PatchSynthesizer().synthesize_patch(curl_path, _line(curl, "os.system"), tmp)

        self.assertTrue(ping_patch["ok"])
        self.assertIn("['ping', '-c', '1', host]", ping_patch["new_source"])
        self.assertIn("subprocess.run", ping_patch["diff"])
        self.assertIn("-", ping_patch["diff"])
        self.assertNotIn("os.system", ping_patch["new_source"])
        ast.parse(ping_patch["new_source"])
        self.assertIn("['curl', host]", curl_patch["new_source"])
        self.assertNotIn("ping -c 1", curl_patch["new_source"])
        self.assertNotEqual(ping_patch["diff"], curl_patch["diff"])

    def test_shell_operator_in_the_source_is_not_copied_into_argv(self):
        source = _source("""
            import os
            def diagnostic_ping(host):
                return os.system(f"ping -c 1 {host}; id")
        """)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "app.py")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(source)
            patch = PatchSynthesizer().synthesize_patch(path, _line(source, "os.system"), tmp)
        self.assertTrue(patch["ok"])
        self.assertTrue(patch["shell_syntax_removed"])
        self.assertIn("['ping', '-c', '1', host]", patch["new_source"])
        self.assertNotIn("; id", patch["new_source"])
        ast.parse(patch["new_source"])

    def test_apply_patch_on_branch_produces_a_real_commit_diff(self):
        source = _source("""
            import os
            def diagnostic_ping(host):
                result = os.system(f"ping -c 1 {host}")
                return result
        """)
        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.join(tmp, "repo")
            os.makedirs(os.path.join(repo, "sample_workload"))
            relative = "sample_workload/app.py"
            original = os.path.join(repo, relative)
            with open(original, "w", encoding="utf-8") as handle:
                handle.write(source)
            env = dict(os.environ)
            env.update({
                "GIT_AUTHOR_NAME": "OriginTrace Test",
                "GIT_AUTHOR_EMAIL": "test@example.com",
                "GIT_COMMITTER_NAME": "OriginTrace Test",
                "GIT_COMMITTER_EMAIL": "test@example.com",
            })
            subprocess.check_call(["git", "init", "-b", "main"], cwd=repo, env=env)
            subprocess.check_call(["git", "add", relative], cwd=repo, env=env)
            subprocess.check_call(["git", "-c", "commit.gpgsign=false", "commit", "-m", "vulnerable"], cwd=repo, env=env)
            patch = PatchSynthesizer().synthesize_patch(original, _line(source, "os.system"), repo)
            applied = apply_patch_on_branch(
                repo,
                patch["relative_path"],
                patch["new_source"],
                branch="origintrace/fix-test",
                message="Fix command sink",
                worktree_parent=os.path.join(tmp, "worktrees"),
            )
            self.assertEqual(applied["branch"], "origintrace/fix-test")
            self.assertIn("subprocess.run", applied["diff"])
            self.assertIn("os.system", applied["diff"])
            self.assertTrue(applied["commit"])
            show = subprocess.check_output(
                ["git", "show", "--format=%s", "--stat", applied["commit"]],
                cwd=repo,
                text=True,
            )
            self.assertIn("Fix command sink", show)
            self.assertIn("sample_workload/app.py", show)


class TestPullRequestFlag(unittest.TestCase):
    def test_open_pull_request_uses_gh_and_reports_failure(self):
        calls = []

        def runner(command, **kwargs):
            calls.append(command)
            class Result:
                returncode = 1 if command[0] == "gh" else 0
                stdout = "https://example.test/pull/1\n" if command[0] == "gh" else ""
                stderr = "auth failed" if command[0] == "gh" else ""
            return Result()

        opened = open_pull_request(
            "/tmp/repo",
            "origintrace/fix-inc",
            "title",
            "body",
            worktree="/tmp/wt",
            runner=runner,
        )
        self.assertFalse(opened["opened"])
        self.assertIn("auth failed", opened["error"])
        self.assertEqual(calls[0][:3], ["git", "push", "-u"])
        self.assertEqual(calls[1][0], "gh")

    def test_missing_gh_auth_is_reported(self):
        def runner(command, **kwargs):
            class Result:
                returncode = 1
                stdout = ""
                stderr = "not logged in"
            return Result()

        self.assertFalse(github_cli_authenticated(runner=runner))


if __name__ == "__main__":
    unittest.main()
