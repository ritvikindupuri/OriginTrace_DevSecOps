"""
Map a Falco alert onto the Python call that most likely produced it.

Category keywords are only a fallback when the alert has no syscall, process,
or path fields. Among calls of that category, the correlator keeps the ones
whose literal arguments agree with the alert's process name, command line,
or file path, and returns the top-scoring line.
"""
import ast
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from origintrace_core.resolver import WorkloadResolver

SHELL_WRAPPERS = {"sh", "bash", "dash", "zsh", "ash", "busybox"}
SHELL_FLAGS = {"-c", "-lc", "-l", "--login", "--"}
SHELL_PROCS = SHELL_WRAPPERS | {"busybox"}

COMMAND_SINKS = {
    "os.system",
    "os.popen",
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
}
FILE_SINKS = {"open", "builtins.open", "os.open", "pathlib.Path.open"}
NETWORK_SINKS = {
    "requests.get",
    "requests.post",
    "requests.put",
    "requests.request",
    "httpx.get",
    "httpx.post",
    "urllib.request.urlopen",
    "socket.create_connection",
}
DATABASE_SINKS = {"cursor.execute", "db.execute", "sqlite3.execute"}

EXEC_EVENTS = {"execve", "execveat"}
FILE_EVENTS = {"open", "openat", "openat2", "unlink", "unlinkat", "rename", "renameat"}
NET_EVENTS = {"connect", "sendto", "sendmsg", "sendmmsg"}


class SyscallASTVisitor(ast.NodeVisitor):
    def __init__(self, filename: str, source: str):
        self.filename = filename
        self.source_lines = source.splitlines()
        self.findings: List[Dict[str, Any]] = []
        self._function_stack: List[str] = []

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self._visit_function(node)

    def _visit_function(self, node):
        self._function_stack.append(node.name)
        self.generic_visit(node)
        self._function_stack.pop()

    def visit_Call(self, node: ast.Call):
        func_name = _call_name(node.func)
        category = _sink_category(func_name)
        if category:
            excerpt = ""
            if 1 <= node.lineno <= len(self.source_lines):
                excerpt = self.source_lines[node.lineno - 1].strip()
            self.findings.append({
                "type": category,
                "sink": func_name,
                "line": node.lineno,
                "col": node.col_offset,
                "end_line": getattr(node, "end_lineno", node.lineno),
                "function": self._function_stack[-1] if self._function_stack else "<module>",
                "file": self.filename,
                "source_excerpt": excerpt,
                "argument_literals": _argument_literals(node),
            })
        self.generic_visit(node)


class SyscallCorrelator:
    def __init__(self, workspace_path: Optional[str] = None, resolver: Optional[WorkloadResolver] = None):
        self.workspace_path = os.path.abspath(workspace_path or os.getcwd())
        self.resolver = resolver or WorkloadResolver(self.workspace_path)

    def correlate_falco_alert(self, falco_alert: Dict[str, Any]) -> Dict[str, Any]:
        alert = falco_alert or {}
        fields = dict(alert.get("output_fields") or {})
        resolved = self.resolver.resolve_source_target(fields)
        categories = infer_categories(alert)
        cmdline = str(fields.get("proc.cmdline") or alert.get("output") or "")
        proc_name = os.path.basename(str(fields.get("proc.name") or ""))
        path_values = [
            str(fields.get(key))
            for key in ("fd.name", "fs.path.name", "fd.directory")
            if fields.get(key)
        ]
        primary_tokens, extra_tokens = command_tokens(cmdline)

        scored: List[Dict[str, Any]] = []
        for path in resolved.get("candidate_source_files") or []:
            if not str(path).endswith(".py"):
                continue
            for finding in _scan_file(path):
                if finding["type"] not in categories:
                    continue
                score, reasons = _score_finding(
                    finding, primary_tokens, extra_tokens, proc_name, path_values,
                )
                enriched = dict(finding)
                enriched["match_score"] = score
                enriched["match_reasons"] = reasons
                scored.append(enriched)

        scored.sort(key=lambda item: (-item["match_score"], item["file"], item["line"]))
        positive = [item for item in scored if item["match_score"] > 0]
        if not positive and resolved.get("resolution") == "pinned" and len(scored) == 1:
            only = dict(scored[0])
            only["match_score"] = 10
            only["match_reasons"] = ["alert file path pinned a file with a single matching sink"]
            positive = [only]

        if positive:
            top_score = positive[0]["match_score"]
            matched = [item for item in positive if item["match_score"] == top_score]
            if top_score >= 25:
                confidence = "HIGH"
            elif top_score >= 10:
                confidence = "MEDIUM"
            else:
                confidence = "LOW"
        else:
            matched = []
            confidence = "LOW"

        best = matched[0] if matched else None
        return {
            "falco_rule": alert.get("rule", ""),
            "target_category": categories[0] if categories else "",
            "categories_considered": categories,
            "runtime_cmdline": cmdline,
            "process_name": proc_name,
            "matched_ast_sinks": matched,
            "best_match": best,
            "ranked_candidates": positive[:10],
            "category_match_count": len(scored),
            "correlation_confidence": confidence,
            "resolver": {
                "resolution": resolved.get("resolution"),
                "candidate_count": len(resolved.get("candidate_source_files") or []),
                "reasons": resolved.get("reasons") or [],
                "container_image": resolved.get("container_image") or "",
                "container_name": resolved.get("container_name") or "",
            },
        }


def infer_categories(alert: Dict[str, Any]) -> List[str]:
    """Prefer syscall, process, and path fields over words in the rule name."""
    fields = alert.get("output_fields") or {}
    event = str(fields.get("evt.type") or fields.get("syscall") or "").lower()
    proc = os.path.basename(str(fields.get("proc.name") or "")).lower()
    fd_name = str(fields.get("fd.name") or fields.get("fs.path.name") or "")
    rule = str(alert.get("rule") or "").lower()
    categories: List[str] = []

    if event in EXEC_EVENTS:
        categories.append("command_execution")
    if event in FILE_EVENTS:
        categories.append("file_access")
    if event in NET_EVENTS or any(key in fields for key in ("fd.rip", "fd.sip")):
        categories.append("network_outbound")

    if not categories:
        if proc in {"sh", "bash", "dash", "zsh", "ash", "nc", "ncat", "netcat", "curl", "wget", "ping"}:
            categories.append("command_execution")
        elif fd_name and not fd_name.startswith("socket:"):
            categories.append("file_access")

    if not categories:
        if any(word in rule for word in ("shell", "exec", "command", "terminal", "process")):
            categories.append("command_execution")
        elif any(word in rule for word in ("file", "read", "tamper")):
            categories.append("file_access")
        elif any(word in rule for word in ("network", "connect", "outbound", "reverse shell")):
            categories.append("network_outbound")

    if not categories:
        categories.append("command_execution")
    return categories


def command_tokens(cmdline: str) -> Tuple[List[str], List[str]]:
    """Split a command line into primary tokens (len >= 3) and shorter extras."""
    cleaned = re.sub(r"[;|&<>()`$]+", " ", cmdline or "")
    parts = [part for part in cleaned.split() if part]
    if parts and os.path.basename(parts[0]) in SHELL_WRAPPERS:
        parts = parts[1:]
        while parts and parts[0] in SHELL_FLAGS:
            parts = parts[1:]
    primary: List[str] = []
    extra: List[str] = []
    for token in parts:
        if token.isdigit():
            continue
        if len(token) >= 3:
            primary.append(token)
        elif len(token) >= 2:
            extra.append(token)
    return primary, extra


def _score_finding(
    finding: Dict[str, Any],
    primary_tokens: List[str],
    extra_tokens: List[str],
    proc_name: str,
    path_values: List[str],
) -> Tuple[int, List[str]]:
    literals = _literal_token_set(finding.get("argument_literals") or [])
    blob = "\n".join(finding.get("argument_literals") or [])
    score = 0
    reasons: List[str] = []

    primary_hits = [token for token in primary_tokens if token in literals]
    extra_hits = [token for token in extra_tokens if token in literals]
    if primary_hits:
        score += 25 + 10 * (len(primary_hits) - 1) + 10 * len(extra_hits)
        shown = primary_hits + extra_hits
        reasons.append(f"command tokens {shown} appear in the sink arguments")

    proc = os.path.basename(proc_name or "")
    if proc and proc.lower() not in SHELL_PROCS and proc in literals:
        score += 20
        reasons.append(f"process name {proc} appears in the sink arguments")

    for raw in path_values:
        if raw and raw in blob:
            score += 40
            reasons.append(f"alert path {raw} appears in the sink arguments")
            break

    return score, reasons


def _literal_token_set(literals: List[str]) -> set:
    tokens = set()
    for literal in literals:
        for token in re.findall(r"[A-Za-z0-9_./:-]+", literal):
            tokens.add(token)
    return tokens


def _scan_file(path: str) -> List[Dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            source = handle.read()
        tree = ast.parse(source, filename=path)
    except (OSError, SyntaxError, UnicodeError):
        return []
    visitor = SyscallASTVisitor(path, source)
    visitor.visit(tree)
    return visitor.findings


def _sink_category(func_name: str) -> Optional[str]:
    if func_name in COMMAND_SINKS:
        return "command_execution"
    if func_name in FILE_SINKS:
        return "file_access"
    if func_name in NETWORK_SINKS:
        return "network_outbound"
    if func_name in DATABASE_SINKS:
        return "database_query"
    return None


def _call_name(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        value = _call_name(node.value)
        return f"{value}.{node.attr}" if value else node.attr
    return ""


def _argument_literals(node: ast.Call) -> List[str]:
    literals: List[str] = []

    class Collector(ast.NodeVisitor):
        def visit_Constant(self, const: ast.Constant):
            if isinstance(const.value, str):
                literals.append(const.value)

    for arg in list(node.args) + [keyword.value for keyword in node.keywords]:
        Collector().visit(arg)
    return literals
