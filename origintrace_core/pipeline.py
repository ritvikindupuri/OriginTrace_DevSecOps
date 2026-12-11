"""
Run resolve, correlate, reachability, Semgrep synthesis, and patch generation
for one Falco alert. The receiver calls this after it stores the alert.
"""
import os
from typing import Any, Dict, Optional

from origintrace_core.correlator import SyscallCorrelator
from origintrace_core.reachability import ExploitReachabilityEngine
from origintrace_core.remediation import PatchSynthesizer
from origintrace_core.synthesizer import SemgrepRuleSynthesizer


def run_pipeline(
    alert: Dict[str, Any],
    workspace: Optional[str] = None,
    synthesize_dir: Optional[str] = None,
    write_semgrep: bool = True,
) -> Dict[str, Any]:
    workspace = os.path.abspath(workspace or os.getcwd())
    correlator = SyscallCorrelator(workspace)
    correlation = correlator.correlate_falco_alert(alert)
    best = correlation.get("best_match")

    reachability = None
    remediation: Dict[str, Any] = {"ok": False, "reason": "no sink matched the alert fields"}
    synthesis = None

    if best:
        reachability = ExploitReachabilityEngine(workspace).calculate_reachability(best, [alert])
        remediation = PatchSynthesizer().synthesize_patch(best["file"], best["line"], workspace=workspace)
        if write_semgrep:
            output_dir = synthesize_dir or os.path.join("security", "semgrep", "synthesized")
            try:
                written = SemgrepRuleSynthesizer(output_dir=output_dir).synthesize_rule_from_correlation(correlation)
                synthesis = {
                    "rule_id": written.get("rule_id"),
                    "file_written": written.get("file_written"),
                    "rule_yaml": written.get("rule_yaml"),
                }
            except OSError as exc:
                synthesis = {"error": str(exc)}

    return {
        "correlation": correlation,
        "reachability": reachability,
        "remediation": remediation,
        "synthesis": synthesis,
    }
