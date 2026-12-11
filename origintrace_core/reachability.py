"""
Score whether a sink call is reachable from an entry point in the same file.

The score does not use the Falco rule name or the command line. Those fields
are used to choose the sink. This module only looks at the function's place
in the file: route decorators, ``__main__`` and module-level calls, and
whether a route parameter flows into the sink arguments.
"""
import ast
import os
from typing import Any, Dict, List, Optional, Set, Tuple

SCORE_SINK_PRESENT = 20
SCORE_ENTRY_REACHABLE = 35
SCORE_ROUTE_REACHABLE = 25
SCORE_TAINTED = 20

ROUTE_ATTRS = {
    "get", "post", "put", "delete", "patch", "route", "api_route",
    "head", "options", "websocket",
}


class ExploitReachabilityEngine:
    def __init__(self, workspace: Optional[str] = None):
        self.workspace = os.path.abspath(workspace or os.getcwd())

    def calculate_reachability(
        self,
        static_finding: Dict[str, Any],
        runtime_events: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        file_path = static_finding.get("file", "") or ""
        line = int(static_finding.get("line") or 0)
        resolved = self._resolve_file(file_path)
        evidence = ["Score uses the sink's position in the file, not alert wording"]
        if runtime_events:
            evidence.append(
                f"{len(runtime_events)} runtime event(s) were attached and were not used to compute the score"
            )

        if resolved is None or line <= 0:
            return _result(0, evidence + ["Source file for the sink is not available"], file_path, line, {})

        try:
            with open(resolved, "r", encoding="utf-8") as handle:
                source = handle.read()
            tree = ast.parse(source, filename=resolved)
        except (OSError, SyntaxError, UnicodeError) as exc:
            return _result(0, evidence + [f"Could not parse source: {exc}"], file_path, line, {})

        structure = _analyze(tree, line)
        score = SCORE_SINK_PRESENT
        evidence.append("Static sink call is present in the file")
        if structure["reachable_from_entry"]:
            score += SCORE_ENTRY_REACHABLE
            evidence.append(
                f"Function {structure['function']} is reachable from an entry point "
                f"({', '.join(structure['entry_kinds']) or 'entry'})"
            )
        else:
            evidence.append(
                f"Function {structure['function']} is not reachable from a route, "
                "__main__ guard, or module-level call"
            )
        if structure["reachable_from_route"]:
            score += SCORE_ROUTE_REACHABLE
            evidence.append(f"Function {structure['function']} is reachable from a route handler")
        if structure["tainted_from_entry"]:
            score += SCORE_TAINTED
            evidence.append("A route parameter flows into the sink arguments")

        score = min(score, 100)
        return _result(score, evidence, resolved, line, structure)

    def _resolve_file(self, file_path: str) -> Optional[str]:
        if not file_path:
            return None
        if os.path.isabs(file_path) and os.path.isfile(file_path):
            return file_path
        joined = os.path.join(self.workspace, file_path)
        if os.path.isfile(joined):
            return joined
        if os.path.isfile(file_path):
            return os.path.abspath(file_path)
        return None


def _result(score: int, evidence: List[str], file_path: str, line: int, structure: Dict[str, Any]) -> Dict[str, Any]:
    if score >= 75:
        verdict = "CONFIRMED_EXPLOITABLE"
    elif score >= 50:
        verdict = "THEORETICAL_RISK"
    else:
        verdict = "STATIC_ONLY"
    return {
        "reachability_score": score,
        "verdict": verdict,
        "evidence_trail": evidence,
        "static_target": f"{file_path}:{line}",
        "requires_immediate_hotfix": score >= 75,
        "structure": structure,
    }


def _analyze(tree: ast.AST, line: int) -> Dict[str, Any]:
    functions = _collect_functions(tree)
    owner = _function_at_line(functions, line)
    route_entries = {name for name, info in functions.items() if info["is_route"]}
    main_entries, module_entries = _module_entries(tree)
    entry_names = set(route_entries) | set(main_entries) | set(module_entries)

    reachable_any = _reachable_from(functions, entry_names)
    reachable_route = _reachable_from(functions, route_entries)
    tainted = _tainted_params(functions, route_entries)

    if owner is None:
        # A call at module level runs on import.
        sink_names = _names_on_line(tree, line)
        return {
            "function": "<module>",
            "reachable_from_entry": True,
            "reachable_from_route": False,
            "tainted_from_entry": False,
            "entry_kinds": ["module"],
            "sink_names": sorted(sink_names),
        }

    name = owner["name"]
    kinds: List[str] = []
    if name in route_entries or name in reachable_route:
        kinds.append("route")
    if name in main_entries or _reaches(functions, main_entries, name):
        kinds.append("__main__")
    if name in module_entries or _reaches(functions, module_entries, name):
        kinds.append("module")

    sink_names = _names_on_line(tree, line)
    tainted_here = bool(sink_names & tainted.get(name, set()))
    return {
        "function": name,
        "reachable_from_entry": name in reachable_any or name in entry_names,
        "reachable_from_route": name in reachable_route or name in route_entries,
        "tainted_from_entry": tainted_here,
        "entry_kinds": kinds,
        "sink_names": sorted(sink_names),
    }


def _collect_functions(tree: ast.AST) -> Dict[str, Dict[str, Any]]:
    functions: Dict[str, Dict[str, Any]] = {}

    class Collector(ast.NodeVisitor):
        def visit_FunctionDef(self, node: ast.FunctionDef):
            self._add(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
            self._add(node)

        def visit_ClassDef(self, node: ast.ClassDef):
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self._add(child)
                elif isinstance(child, ast.ClassDef):
                    self.visit(child)

        def _add(self, node):
            functions[node.name] = {
                "name": node.name,
                "lineno": node.lineno,
                "end_lineno": getattr(node, "end_lineno", node.lineno),
                "params": _parameter_names(node),
                "param_order": _parameter_order(node),
                "is_route": any(_is_route_decorator(dec) for dec in node.decorator_list),
                "calls": _calls_in_function(node),
            }
            for child in node.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self._add(child)

    Collector().visit(tree)
    return functions


def _function_at_line(functions: Dict[str, Dict[str, Any]], line: int) -> Optional[Dict[str, Any]]:
    owners = [
        info for info in functions.values()
        if info["lineno"] <= line <= info["end_lineno"]
    ]
    if not owners:
        return None
    return min(owners, key=lambda info: (info["end_lineno"] - info["lineno"], -info["lineno"]))


def _module_entries(tree: ast.AST) -> Tuple[Set[str], Set[str]]:
    main_entries: Set[str] = set()
    module_entries: Set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.If) and _is_main_guard(stmt):
            main_entries.update(name for name, _args in _calls_in_nodes(stmt.body))
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom)):
            continue
        else:
            module_entries.update(name for name, _args in _calls_in_nodes([stmt]))
    return main_entries, module_entries


def _reachable_from(functions: Dict[str, Dict[str, Any]], origins: Set[str]) -> Set[str]:
    seen: Set[str] = set()
    stack = [name for name in origins if name in functions]
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        for callee, _args in functions[name]["calls"]:
            if callee in functions and callee not in seen:
                stack.append(callee)
    return seen


def _reaches(functions: Dict[str, Dict[str, Any]], origins: Set[str], target: str) -> bool:
    return target in _reachable_from(functions, origins)


def _tainted_params(functions: Dict[str, Dict[str, Any]], route_entries: Set[str]) -> Dict[str, Set[str]]:
    tainted = {name: set(info["params"]) if info["is_route"] else set() for name, info in functions.items()}
    changed = True
    while changed:
        changed = False
        for name, info in functions.items():
            for callee, arg_names in info["calls"]:
                if callee not in functions:
                    continue
                params = functions[callee]["param_order"]
                for param, arg in zip(params, arg_names):
                    if arg and arg in tainted.get(name, set()) and param not in tainted[callee]:
                        tainted[callee].add(param)
                        changed = True
    # route_entries is already reflected by is_route; keep the argument for callers.
    _ = route_entries
    return tainted


def _names_on_line(tree: ast.AST, line: int) -> Set[str]:
    names: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node, "lineno", None) == line:
            for arg in list(node.args) + [kw.value for kw in node.keywords]:
                for child in ast.walk(arg):
                    if isinstance(child, ast.Name):
                        names.add(child.id)
    return names


def _parameter_names(node) -> Set[str]:
    return set(_parameter_order(node))


def _parameter_order(node) -> List[str]:
    args = node.args
    ordered = [arg.arg for arg in list(args.posonlyargs) + list(args.args)]
    if args.vararg:
        ordered.append(args.vararg.arg)
    ordered.extend(arg.arg for arg in args.kwonlyargs)
    return [name for name in ordered if name not in {"self", "cls"}]


def _is_route_decorator(decorator) -> bool:
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    if isinstance(target, ast.Attribute) and target.attr in ROUTE_ATTRS:
        return True
    if isinstance(target, ast.Name) and target.id in ROUTE_ATTRS:
        return True
    return False


def _is_main_guard(node: ast.If) -> bool:
    test = node.test
    if not isinstance(test, ast.Compare) or not test.ops or not isinstance(test.ops[0], ast.Eq):
        return False
    if not isinstance(test.left, ast.Name) or test.left.id != "__name__":
        return False
    for comparator in test.comparators:
        if isinstance(comparator, ast.Constant) and comparator.value == "__main__":
            return True
    return False


def _calls_in_function(node) -> List[Tuple[str, List[Optional[str]]]]:
    return _calls_in_nodes(node.body)


def _calls_in_nodes(nodes: List[ast.AST]) -> List[Tuple[str, List[Optional[str]]]]:
    calls: List[Tuple[str, List[Optional[str]]]] = []

    class Collector(ast.NodeVisitor):
        def visit_FunctionDef(self, nested):
            return

        def visit_AsyncFunctionDef(self, nested):
            return

        def visit_ClassDef(self, nested):
            return

        def visit_Call(self, call: ast.Call):
            name = _simple_name(call.func)
            if name:
                arg_names: List[Optional[str]] = []
                for arg in call.args:
                    arg_names.append(arg.id if isinstance(arg, ast.Name) else None)
                calls.append((name, arg_names))
            self.generic_visit(call)

    for node in nodes:
        Collector().visit(node)
    return calls


def _simple_name(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""
