#!/usr/bin/env python3
"""
Run the sample workload, observe the process it spawns, and POST that alert
to the OriginTrace receiver.

The receiver correlates the alert, scores reachability, writes a Semgrep rule,
and returns a patch built from the matched call. By default this script
commits that patch on a new local branch. Pass --open-pr to push the branch
and open a GitHub pull request (requires `gh auth`).
"""
import argparse
import getpass
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone

import httpx
import uvicorn

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient

from origintrace_core.receiver import create_receiver_app
from origintrace_core.remediation import apply_patch_on_branch, github_cli_authenticated, open_pull_request
from sample_workload.app import app as workload_app

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))


def _proc_info(pid):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as handle:
            cmdline = handle.read().replace(b"\x00", b" ").decode(errors="replace").strip()
        with open(f"/proc/{pid}/comm", "r", encoding="utf-8") as handle:
            comm = handle.read().strip()
        ppid = None
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("PPid:"):
                    ppid = int(line.split()[1])
                    break
    except OSError:
        return None
    if ppid is None:
        return None
    return {"pid": pid, "ppid": ppid, "comm": comm, "cmdline": cmdline}


def _child_pids(pid):
    children = []
    task_dir = f"/proc/{pid}/task"
    try:
        tasks = os.listdir(task_dir)
    except OSError:
        return children
    for tid in tasks:
        try:
            with open(f"{task_dir}/{tid}/children", "r", encoding="utf-8") as handle:
                raw = handle.read()
        except OSError:
            continue
        children.extend(int(part) for part in raw.split() if part.isdigit())
    return children


def _descendant_processes(root_pid):
    """Walk /proc/<pid>/task/*/children instead of scanning every process."""
    found = []
    stack = [root_pid]
    seen = {root_pid}
    while stack:
        pid = stack.pop()
        for child in _child_pids(pid):
            if child in seen:
                continue
            seen.add(child)
            stack.append(child)
            info = _proc_info(child)
            if info and info["cmdline"]:
                found.append(info)
    return found


def _select_process(processes, host):
    with_host = [item for item in processes if host in item["cmdline"]]
    pool = with_host or [item for item in processes if "ping" in item["cmdline"]]
    if not pool:
        return None
    pool.sort(key=lambda item: len(item["cmdline"]), reverse=True)
    return pool[0]


def exercise_workload(host="127.0.0.1"):
    """Call the diagnostic route and record a child process from /proc."""
    client = TestClient(workload_app)
    last_response = None
    for _attempt in range(3):
        found = {}
        stop = threading.Event()
        ready = threading.Event()
        root = os.getpid()

        def watch():
            ready.set()
            while not stop.is_set():
                for info in _descendant_processes(root):
                    found[info["pid"]] = info

        thread = threading.Thread(target=watch, daemon=True)
        thread.start()
        ready.wait(1.0)
        last_response = client.get("/api/v1/diagnostics/ping", params={"host": host})
        time.sleep(0.05)
        stop.set()
        thread.join(0.5)
        chosen = _select_process(list(found.values()), host)
        if chosen is not None:
            return {"process": chosen, "response": last_response}
    return {"process": None, "response": last_response}


def alert_from_process(process, host):
    observed = process["cmdline"]
    return {
        "uuid": f"demo-{uuid.uuid4()}",
        "priority": "WARNING",
        "rule": "Process spawned",
        "time": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "output": (
            f"Process spawned pid={process['pid']} comm={process['comm']} "
            f"cmdline={observed} host={host}"
        ),
        "output_fields": {
            "evt.type": "execve",
            "proc.name": process["comm"],
            "proc.pid": process["pid"],
            "proc.ppid": process["ppid"],
            "proc.cmdline": observed,
            "proc.pname": "python",
            "user.name": getpass.getuser(),
        },
        "tags": ["process", "execve"],
        "hostname": os.uname().nodename,
    }


def post_alert(receiver_app, alert):
    """POST the alert over HTTP to the receiver's /webhook/falco route."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    config = uvicorn.Config(receiver_app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    server.install_signal_handlers = False
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{port}/webhook/falco"
    deadline = time.time() + 5
    response = None
    last_error = None
    while time.time() < deadline:
        if getattr(server, "started", False):
            try:
                response = httpx.post(url, json=alert, timeout=10.0)
                break
            except httpx.HTTPError as exc:
                last_error = exc
        time.sleep(0.05)
    server.should_exit = True
    thread.join(2)
    if response is None:
        raise RuntimeError(f"receiver did not accept the alert: {last_error}")
    if response.status_code != 200:
        raise RuntimeError(f"receiver returned {response.status_code}: {response.text}")
    body = response.json()
    if body.get("status") != "processed":
        raise RuntimeError(f"receiver did not process the alert: {body}")
    return body


def run_detection(workspace, store_dir, synthesize_dir, host="127.0.0.1"):
    exercised = exercise_workload(host)
    process = exercised["process"]
    if process is None:
        raise RuntimeError(
            "The diagnostic request returned "
            f"{None if exercised['response'] is None else exercised['response'].status_code}, "
            "but no child process was visible in /proc."
        )
    alert = alert_from_process(process, host)
    receiver = create_receiver_app(
        storage_dir=store_dir,
        workspace=workspace,
        synthesize_dir=synthesize_dir,
    )
    body = post_alert(receiver, alert)
    return {
        "alert": alert,
        "response": body,
        "http_status": exercised["response"].status_code,
    }


def maybe_run_semgrep(rule_file, workspace):
    executable = shutil.which("semgrep")
    if not executable or not rule_file or not os.path.isfile(rule_file):
        return None
    proc = subprocess.run(
        [executable, "scan", f"--config={rule_file}", "--metrics=off", "--disable-version-check", "sample_workload"],
        cwd=workspace,
        capture_output=True,
        text=True,
    )
    return (proc.stdout or "") + (proc.stderr or "")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Send an observed alert through the OriginTrace receiver and remediate it.")
    parser.add_argument(
        "--local-branch",
        action="store_true",
        help="Commit the generated patch on a new local branch. This is the default.",
    )
    parser.add_argument(
        "--open-pr",
        action="store_true",
        help="Push the fix branch and open a GitHub pull request. Requires gh authentication.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Host passed to the diagnostic route.")
    args = parser.parse_args(argv)
    if args.open_pr and args.local_branch:
        parser.error("Use either --open-pr or --local-branch.")
    open_pr = args.open_pr
    if open_pr and not github_cli_authenticated():
        print("Cannot open a pull request: gh is not authenticated. Re-run with --local-branch.")
        return 2

    store_dir = os.path.join(PROJECT_ROOT, ".origintrace_data")
    synthesize_dir = os.path.join(store_dir, "synthesized")
    print("== OriginTrace demo ==")
    print(f"Workspace: {PROJECT_ROOT}")
    detection = run_detection(PROJECT_ROOT, store_dir, synthesize_dir, host=args.host)
    alert = detection["alert"]
    body = detection["response"]
    fields = alert["output_fields"]
    print(f"Workload HTTP status: {detection['http_status']}")
    print(
        f"Observed process pid={fields['proc.pid']} comm={fields['proc.name']} "
        f"cmdline={fields['proc.cmdline']}"
    )
    print(f"Posted alert {alert['uuid']} to POST /webhook/falco")
    print(f"Incident: {body['incident_id']}")

    best = (body.get("correlation") or {}).get("best_match") or {}
    if not best:
        print("Receiver stored the alert but did not match a source line.")
        print(f"Correlation: {body.get('correlation')}")
        return 1
    print(
        f"Matched {best.get('sink')} in {best.get('function')} "
        f"at {best.get('file')}:{best.get('line')} "
        f"(score {best.get('match_score')}, {body['correlation'].get('confidence')})"
    )
    for reason in best.get("match_reasons") or []:
        print(f"  reason: {reason}")
    reach = body.get("reachability") or {}
    print(f"Reachability: {reach.get('verdict')} ({reach.get('reachability_score')})")
    for item in reach.get("evidence_trail") or []:
        print(f"  evidence: {item}")
    synthesis = body.get("synthesis") or {}
    if synthesis.get("file_written"):
        print(f"Semgrep rule: {synthesis.get('rule_id')} -> {synthesis.get('file_written')}")
        semgrep_output = maybe_run_semgrep(synthesis.get("file_written"), PROJECT_ROOT)
        if semgrep_output is None:
            print("Semgrep CLI is not on PATH; the rule file was written and not executed.")
        else:
            print(semgrep_output.strip())

    remediation = body.get("remediation") or {}
    if not remediation.get("ok"):
        print(f"No patch was generated: {remediation.get('reason')}")
        return 1
    print(f"Patch: {remediation.get('summary')}")

    branch = f"origintrace/fix-{body['incident_id']}"
    applied = apply_patch_on_branch(
        PROJECT_ROOT,
        remediation["relative_path"],
        remediation["new_source"],
        branch=branch,
        message=f"Fix {remediation['relative_path']} for {body['incident_id']}",
        worktree_parent=os.path.join(PROJECT_ROOT, ".origintrace_worktrees"),
    )
    print(f"Committed {applied['commit']} on {applied['branch']}")
    print(f"Worktree: {applied['worktree']}")
    print(applied["diff"])
    if not open_pr:
        print("Local branch only. Pass --open-pr to push and open a GitHub pull request.")
        return 0

    opened = open_pull_request(
        PROJECT_ROOT,
        applied["branch"],
        title=f"OriginTrace fix for {body['incident_id']}",
        body=remediation.get("summary") or "Automated fix from a correlated Falco alert.",
        worktree=applied["worktree"],
    )
    if not opened.get("opened"):
        print(f"Pull request was not opened: {opened.get('error')}")
        print(f"The patch remains on local branch {applied['branch']}.")
        return 1
    print(f"Pull request: {opened.get('url')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
