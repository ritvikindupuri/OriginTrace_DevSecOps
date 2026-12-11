#!/usr/bin/env python3
"""
OriginTrace CLI.

`list` reads the receiver incident store. `correlate` runs the pipeline and
prints the match, reachability score, and patch. `synthesize` also writes a
Semgrep rule under security/semgrep/synthesized.
"""
import sys
import os
import argparse
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from origintrace_core.receiver import incident_store
from origintrace_core.pipeline import run_pipeline

def main():
    parser = argparse.ArgumentParser(
        description="OriginTrace CLI: Shift-Left <-> Runtime Threat Intelligence Bridge"
    )
    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    list_p = subparsers.add_parser("list", help="List recent runtime Falco eBPF incidents")
    list_p.add_argument("--limit", type=int, default=10, help="Number of records to show")

    corr_p = subparsers.add_parser("correlate", help="Correlate a Falco alert JSON file into codebase AST")
    corr_p.add_argument("alert_file", type=str, help="Path to Falco alert JSON file")

    syn_p = subparsers.add_parser("synthesize", help="Synthesize a Semgrep Taint rule from correlation")
    syn_p.add_argument("alert_file", type=str, help="Path to Falco alert JSON file")

    args = parser.parse_args()

    if args.command == "list":
        incidents = incident_store.list_incidents()[:args.limit]
        print(json.dumps({"total": len(incidents), "incidents": incidents}, indent=2))

    elif args.command in ("correlate", "synthesize"):
        if not os.path.exists(args.alert_file):
            print(f"Error: file '{args.alert_file}' not found.")
            sys.exit(1)
        with open(args.alert_file, "r", encoding="utf-8") as f:
            alert = json.load(f)

        result = run_pipeline(
            alert,
            workspace=os.getcwd(),
            write_semgrep=(args.command == "synthesize"),
        )
        if args.command == "correlate":
            print(json.dumps(result, indent=2))
        else:
            print(json.dumps(result.get("synthesis"), indent=2))

    else:
        parser.print_help()

if __name__ == "__main__":
    main()
