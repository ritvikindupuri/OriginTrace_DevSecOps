# OriginTrace — Runtime-to-Source DevSecOps Engine

OriginTrace accepts a Falco-shaped alert, stores it, and tries to name the Python call that produced it. It then scores whether that call is reachable from a route or other entry point, writes a Semgrep rule for the sink it found, and builds a unified diff from that call. The demo can commit the diff on a local branch. Opening a GitHub pull request is a separate flag and needs the `gh` CLI.

This repository does not ship Falco, an eBPF probe, or a Kubernetes cluster. Alerts are JSON documents posted to the receiver.

<p align="center">
  <img src="./assets/architecture_diagram.png" alt="OriginTrace architecture diagram" width="950" />
</p>

## Pipeline

1. A Falco-shaped JSON alert is posted to `POST /webhook/falco` (`origintrace_core/receiver.py`). The demo builds that JSON from a process it observed, then sends it to a receiver it starts on localhost.
2. The receiver stores the alert as `.origintrace_data/inc-<id>.json`.
3. `WorkloadResolver` (`origintrace_core/resolver.py`) chooses which files to read. A path on the alert (`fd.name`, `fs.path.name`, or `proc.exepath`) pins one file when that path is a Python file inside the workspace. Otherwise an image, container, or pod entry in `origintrace.workloads.json` limits the search. With no match, the resolver searches the workspace and says so.
4. `SyscallCorrelator` parses Python calls in those files. It keeps calls whose category fits the alert (`evt.type` / `syscall`, then process name, then words in the rule name only if the alert has neither). It ranks the remaining calls by overlap between the command line and the call's string literals, by the process name, and by file paths such as `fd.name`. The response's match is the top score. Category-only hits are not returned when nothing in the alert lines up with a call.
5. `ExploitReachabilityEngine` scores that call from the file that contains it. The rule name and command line are not inputs to the score.
6. `SemgrepRuleSynthesizer` writes a YAML rule for the matched sink. The demo writes it under `.origintrace_data/synthesized/` so a local run does not modify the tree. The synthesizer's own default directory is `security/semgrep/synthesized/`.
7. `PatchSynthesizer` rewrites the matched `os.system` / `os.popen` call into `subprocess.run([...])` and returns a unified diff. Interpolated names get an allow-list check. A static `;` or pipe in the command string is not copied into the argument list.
8. `demo_attack_to_patch.py --local-branch` (the default) commits that patch on a new branch in a git worktree. `--open-pr` pushes the branch and runs `gh pr create`. Without `gh` authentication that flag exits and does not pretend a pull request exists.
9. `kibana/seed_elasticsearch.py`, `kibana/refresh_live_data.py`, and `kibana/live_streamer.py` read the incident store and index those documents. An empty store indexes nothing.

Tooling directories (`origintrace_core`, `tests`, `kibana`, `cli`, `mcp_server`) are skipped while resolving files, so the engine does not treat itself as the workload.

## Reachability score

The score is the sum of the rows that apply. It is computed inside the sink's file only.

| Condition | Points |
| :--- | ---: |
| The sink call is present | 20 |
| Its function is reachable from a route, an `if __name__ == "__main__"` call, or a module-level call | +35 |
| That path starts at a route handler (`@app.get`, `@app.post`, `@router.route`, and the other common verb decorators) | +25 |
| A route parameter flows into the sink arguments, including through other calls in the same file | +20 |

| Score | Verdict |
| :--- | :--- |
| 75–100 | `CONFIRMED_EXPLOITABLE` |
| 50–74 | `THEORETICAL_RISK` |
| 0–49 | `STATIC_ONLY` |

A route whose parameter is interpolated into `os.system` scores 100. A function that nothing calls scores 20 even when the alert text says "shell". A function used only from `__main__` scores 55 (`THEORETICAL_RISK`) when the sink arguments are constants.

## Workload manifest

`origintrace.workloads.json` maps images, container names, and pod-name prefixes to directories:

```json
{
  "images": {"ghcr.io/enterprise/data-gateway": ["sample_workload"]},
  "containers": {"data-gateway": ["sample_workload"]},
  "pods": {"data-gateway": ["sample_workload"]}
}
```

`sample_alert.json` uses container name `data-gateway`, so correlation stays inside `sample_workload`. An image tag (`:v1`) is stripped before the lookup. Pod `data-gateway-659f8-x2k41` matches the `data-gateway` prefix. Paths that escape the workspace are ignored.

## Sample workload

`sample_workload/app.py` exposes `GET /api/v1/diagnostics/ping`. `diagnostic_ping` passes the `host` query parameter to `os.system` through an f-string. The demo calls it with `host=127.0.0.1` and records the `ping` or `sh -c` process from `/proc/<pid>/task/*/children`. That observed command line is the alert. The checked-in app stays vulnerable; the fix is committed only on the demo branch.

## Setup

* Python 3.10+
* `pip install -r requirements.txt`
* Git, for the local fix branch
* Optional: Semgrep CLI on `PATH` (the demo skips the scan when it is absent)
* Optional: Docker, for the Elasticsearch and Kibana compose file
* Optional: `gh auth login`, and only if you pass `--open-pr`

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python demo_attack_to_patch.py --local-branch
```

`--local-branch` is the default, including when the flag is omitted. It works without GitHub credentials. The branch is created under `.origintrace_worktrees/` and named `origintrace/fix-<incident-id>`.

```bash
python demo_attack_to_patch.py --open-pr
```

That pushes `origintrace/fix-<incident-id>` and opens a pull request with `gh`. If `gh` is not authenticated, the process exits with status 2 before creating the branch.

Run the receiver on its own with:

```bash
uvicorn origintrace_core.receiver:receiver_app --host 0.0.0.0 --port 9000
```

The workspace is the process working directory. Rules are written to `security/semgrep/synthesized/`.

## CLI and MCP

```bash
python cli/origintrace_cli.py list
python cli/origintrace_cli.py correlate sample_alert.json
python cli/origintrace_cli.py synthesize sample_alert.json
```

`mcp_server/server.py` is a stdio JSON-RPC loop with `tools/list` and `tools/call`. It does not implement the MCP initialize handshake. The tools are `query_runtime_incidents`, `correlate_incident_to_code`, and `synthesize_semgrep_rule`. Point the client at this repo:

```json
{
  "mcpServers": {
    "origintrace": {
      "command": "python",
      "args": ["-m", "mcp_server.server"],
      "cwd": "/absolute/path/to/OriginTrace_DevSecOps"
    }
  }
}
```

## Elasticsearch and Kibana

`docker-compose.elk.yml` starts Elasticsearch 8.15, Kibana 8.15, and Logstash. Logstash listens for raw JSON on port 8080 and writes nested Falco fields into `origintrace-raw-alerts-*`. It does not correlate alerts, does not read the incident store, and does not write into the dashboard index `origintrace-events-*`.

After the demo or another webhook has written incidents:

```bash
docker compose -f docker-compose.elk.yml up -d
python kibana/import_saved_objects.py
python kibana/seed_elasticsearch.py
```

Wait until Kibana is available, then open `http://localhost:5601/app/dashboards#/view/origintrace-kibana-overview`.

`seed_elasticsearch.py`, `refresh_live_data.py`, and `live_streamer.py` apply the `origintrace-events-*` index template and upsert each incident by `origintrace.incident_id`. Rerunning a loader replaces the same document. An empty store indexes nothing. `refresh_live_data.py` does not rewrite the dashboard. The saved objects use Kibana's `index-pattern` type for the `origintrace-events-*` data view, a priority bar chart, a reachability donut, a saved search, and a dashboard. The donut groups incidents by the reachability verdict computed from the sink score. Counts in Kibana are the indexed incidents, not a fixed catalog.

<p align="center">
  <img src="./assets/kibana_dashboard.png" alt="OriginTrace Kibana dashboard showing a demo incident" width="950" />
</p>

The screenshot is the dashboard after `python demo_attack_to_patch.py --local-branch` and `python kibana/seed_elasticsearch.py`.

## Tests

```bash
python -m unittest discover -s tests -v
```

The tests cover ranking, the resolver manifest, structural reachability, the webhook's call into correlation, patch generation and the local branch commit, the Kibana loaders and saved objects, and the demo's observe-and-POST path.

## Limits

* Correlation and reachability read Python only.
* Reachability does not follow imports into other files.
* A sink such as `os.system(cmd)` with no literal command text is not selected when several command sinks exist and the alert command line does not appear in the call.
* Semgrep is not installed by `requirements.txt`. A missing `semgrep` binary skips the scan.
* The PDF at `docs/OriginTrace_Technical_Documentation.pdf` was not updated with this pipeline.
