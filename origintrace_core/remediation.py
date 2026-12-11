"""
Build a unified diff that replaces a shell command sink with an argument list.

The edit is derived from the call at the correlated line. os.system("...") and
os.system(f"...{var}") become subprocess.run([...], check=False). Interpolated
names get an allow-list check. Static shell operators in the command string
are not copied into the argument vector.
"""
import ast
import difflib
import os
import re
import subprocess
from typing import Any, Dict, List, Optional, Sequence

_SHELL_METACHARACTERS = re.compile(r"[;&|<>()`]")
_ARGUMENT_PATTERN = "[A-Za-z0-9._:-]+"


class PatchSynthesizer:
    def synthesize_patch(self, file_path: str, line: int, workspace: Optional[str] = None) -> Dict[str, Any]:
        workspace = os.path.abspath(workspace or os.getcwd())
        absolute = file_path if os.path.isabs(file_path) else os.path.join(workspace, file_path)
        if not os.path.isfile(absolute):
            return {"ok": False, "reason": f"source file not found: {file_path}"}
        try:
            with open(absolute, "r", encoding="utf-8") as handle:
                source = handle.read()
            tree = ast.parse(source, filename=absolute)
        except (OSError, SyntaxError, UnicodeError) as exc:
            return {"ok": False, "reason": f"could not read source: {exc}"}

        call = _shell_call_on_line(tree, line)
        if call is None or not call.args:
            return {"ok": False, "reason": f"no shell sink call on line {line}"}

        sink_name = _call_name(call.func)
        try:
            argv_src, variables, removed_shell = _argv_expression(call.args[0], source)
        except ValueError as exc:
            return {"ok": False, "reason": str(exc)}

        if sink_name == "os.popen":
            replacement = f"subprocess.run({argv_src}, check=False, capture_output=True, text=True).stdout"
        else:
            replacement = f"subprocess.run({argv_src}, check=False).returncode"

        rewritten = _replace_span(source, call, replacement)
        statement = _statement_for(tree, call)
        indent = _indent_of(source, statement.lineno if statement else call.lineno)
        exception = _raise_expression(tree)
        guard = _guard_block(variables, indent, exception)
        if guard:
            insert_at = statement.lineno if statement else call.lineno
            rewritten = _insert_before_line(rewritten, insert_at, guard)
        rewritten = _ensure_imports(rewritten, ["re", "subprocess"] if variables else ["subprocess"])

        try:
            ast.parse(rewritten)
        except SyntaxError as exc:
            return {"ok": False, "reason": f"generated patch does not parse: {exc}"}

        relative = _relative_path(absolute, workspace)
        diff = "".join(difflib.unified_diff(
            source.splitlines(keepends=True),
            rewritten.splitlines(keepends=True),
            fromfile=f"a/{relative}",
            tofile=f"b/{relative}",
        ))
        summary = f"Replaced {sink_name} with subprocess.run argument list at {relative}:{line}"
        if removed_shell:
            summary += "; dropped shell operators from the static command text"
        return {
            "ok": True,
            "file": absolute,
            "relative_path": relative,
            "line": line,
            "sink": sink_name,
            "summary": summary,
            "shell_syntax_removed": removed_shell,
            "diff": diff,
            "new_source": rewritten,
        }


def apply_patch_on_branch(
    repo_root: str,
    relative_path: str,
    new_source: str,
    *,
    branch: str,
    message: str,
    worktree_parent: Optional[str] = None,
) -> Dict[str, Any]:
    """Commit new_source on a new branch in a linked worktree. Does not push."""
    repo_root = os.path.abspath(repo_root)
    parent = worktree_parent or os.path.join(repo_root, ".origintrace_worktrees")
    os.makedirs(parent, exist_ok=True)
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", branch).strip("-") or "fix"
    worktree = os.path.join(parent, slug)
    if os.path.exists(worktree):
        raise FileExistsError(f"worktree path already exists: {worktree}")

    _git(["git", "worktree", "add", "-b", branch, worktree, "HEAD"], repo_root)
    destination = os.path.join(worktree, relative_path)
    os.makedirs(os.path.dirname(destination), exist_ok=True)
    with open(destination, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(new_source)
    _git(["git", "add", "--", relative_path], worktree)
    _git(
        [
            "git",
            "-c", "user.email=origintrace@localhost",
            "-c", "user.name=OriginTrace",
            "-c", "commit.gpgsign=false",
            "commit",
            "-m", message,
        ],
        worktree,
    )
    diff = _git(["git", "show", "--format=", "HEAD"], worktree)
    commit = _git(["git", "rev-parse", "HEAD"], worktree).strip()
    return {"branch": branch, "worktree": worktree, "commit": commit, "diff": diff}


def open_pull_request(
    repo_root: str,
    branch: str,
    title: str,
    body: str,
    *,
    worktree: str,
    runner=None,
) -> Dict[str, Any]:
    """Push the fix branch and open a GitHub pull request with gh."""
    run = runner or subprocess.run
    push = run(
        ["git", "push", "-u", "origin", branch],
        cwd=worktree,
        capture_output=True,
        text=True,
    )
    if push.returncode != 0:
        detail = _redact((push.stderr or "") + (push.stdout or ""))
        return {"opened": False, "branch": branch, "error": detail.strip() or "git push failed"}
    pull = run(
        ["gh", "pr", "create", "--title", title, "--body", body, "--head", branch],
        cwd=repo_root,
        capture_output=True,
        text=True,
    )
    if pull.returncode != 0:
        detail = _redact((pull.stderr or "") + (pull.stdout or ""))
        return {"opened": False, "branch": branch, "error": detail.strip() or "gh pr create failed"}
    return {"opened": True, "branch": branch, "url": (pull.stdout or "").strip()}


def github_cli_authenticated(runner=None) -> bool:
    run = runner or subprocess.run
    try:
        result = run(["gh", "auth", "status"], capture_output=True, text=True)
    except OSError:
        return False
    return result.returncode == 0


def _argv_expression(arg: ast.AST, source: str) -> tuple:
    """Return (python list expression, variable names, shell syntax removed)."""
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        words, removed = _static_words(arg.value)
        if not words:
            raise ValueError("command string has no static arguments")
        return "[" + ", ".join(repr(word) for word in words) + "]", [], removed

    if isinstance(arg, ast.JoinedStr):
        items: List[str] = []
        variables: List[str] = []
        removed = False
        for value in arg.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                words, chunk_removed = _static_words(value.value)
                removed = removed or chunk_removed
                items.extend(repr(word) for word in words)
            elif isinstance(value, ast.FormattedValue):
                segment = ast.get_source_segment(source, value.value)
                if not segment:
                    raise ValueError("could not read an interpolated command expression")
                items.append(segment)
                if isinstance(value.value, ast.Name) and value.value.id not in variables:
                    variables.append(value.value.id)
            else:
                raise ValueError("unsupported f-string command segment")
        if not items:
            raise ValueError("f-string command produced an empty argument list")
        return "[" + ", ".join(items) + "]", variables, removed

    if isinstance(arg, ast.Name):
        # shlex.split does not invoke a shell. A whole-command variable cannot
        # be checked with the per-argument allow-list, which rejects spaces.
        return f"shlex.split({arg.id})", [], False

    raise ValueError("command argument is not a string, f-string, or variable name")


def _static_words(text: str) -> tuple:
    removed = _SHELL_METACHARACTERS.search(text) is not None
    head = _SHELL_METACHARACTERS.split(text, maxsplit=1)[0]
    return head.split(), removed


def _guard_block(variables: Sequence[str], indent: str, exception: str) -> str:
    lines: List[str] = []
    for name in variables:
        if not name.isidentifier():
            continue
        lines.append(f'{indent}if not re.fullmatch(r"{_ARGUMENT_PATTERN}", {name}):')
        lines.append(f"{indent}    raise {exception}")
    if not lines:
        return ""
    return "\n".join(lines) + "\n"


def _raise_expression(tree: ast.AST) -> str:
    imported = _imported_names(tree)
    if "HTTPException" in imported:
        return 'HTTPException(status_code=400, detail="rejected untrusted command argument")'
    return 'ValueError("rejected untrusted command argument")'


def _ensure_imports(source: str, modules: Sequence[str]) -> str:
    tree = ast.parse(source)
    present = set()
    last_import_line = 0
    docstring_end = 0
    for node in tree.body:
        if isinstance(node, ast.Expr) and isinstance(getattr(node, "value", None), ast.Constant) and docstring_end == 0 and last_import_line == 0:
            if isinstance(node.value.value, str):
                docstring_end = node.end_lineno
        if isinstance(node, ast.Import):
            last_import_line = node.end_lineno
            for alias in node.names:
                present.add((alias.asname or alias.name).split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            last_import_line = node.end_lineno
            present.add(node.module.split(".")[0])
    missing = [module for module in modules if module not in present]
    if "shlex.split" in source and "shlex" not in present and "shlex" not in missing:
        missing.append("shlex")
    if not missing:
        return source
    block = "".join(f"import {module}\n" for module in missing)
    insert_at = last_import_line or docstring_end
    return _insert_before_line(source, insert_at + 1, block)


def _imported_names(tree: ast.AST) -> set:
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                names.add(alias.asname or alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.asname or alias.name.split(".")[0])
    return names


def _shell_call_on_line(tree: ast.AST, line: int) -> Optional[ast.Call]:
    found = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node, "lineno", None) == line:
            name = _call_name(node.func)
            if name in {"os.system", "os.popen"} or name.startswith("subprocess."):
                found = node
    return found


def _statement_for(tree: ast.AST, call: ast.Call) -> Optional[ast.AST]:
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if not isinstance(body, list):
            continue
        for stmt in body:
            if getattr(stmt, "lineno", 0) <= call.lineno <= getattr(stmt, "end_lineno", stmt.lineno):
                if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    return stmt
    return None


def _replace_span(source: str, node: ast.AST, replacement: str) -> str:
    lines = source.splitlines(keepends=True)
    start = _offset(lines, node.lineno, node.col_offset)
    end = _offset(lines, node.end_lineno, node.end_col_offset)
    return source[:start] + replacement + source[end:]


def _offset(lines: Sequence[str], lineno: int, col: int) -> int:
    return sum(len(lines[index]) for index in range(lineno - 1)) + col


def _insert_before_line(source: str, lineno: int, text: str) -> str:
    if not text:
        return source
    if not text.endswith("\n"):
        text += "\n"
    lines = source.splitlines(keepends=True)
    index = max(lineno - 1, 0)
    lines.insert(index, text)
    return "".join(lines)


def _indent_of(source: str, lineno: int) -> str:
    lines = source.splitlines()
    if lineno < 1 or lineno > len(lines):
        return ""
    match = re.match(r"[ \t]*", lines[lineno - 1])
    return match.group(0) if match else ""


def _relative_path(absolute: str, workspace: str) -> str:
    relative = os.path.relpath(os.path.abspath(absolute), os.path.abspath(workspace))
    return relative.replace(os.sep, "/")


def _call_name(node) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        value = _call_name(node.value)
        return f"{value}.{node.attr}" if value else node.attr
    return ""


def _git(command: Sequence[str], cwd: str) -> str:
    proc = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    if proc.returncode != 0:
        detail = _redact((proc.stderr or "") + (proc.stdout or "")).strip()
        raise RuntimeError(f"{' '.join(command)} failed: {detail}")
    return proc.stdout


def _redact(text: str) -> str:
    text = re.sub(r"x-access-token:[^@\s]+", "x-access-token:REDACTED", text)
    text = re.sub(r"ghp_[A-Za-z0-9]+", "ghp_REDACTED", text)
    text = re.sub(r"github_pat_[A-Za-z0-9_]+", "github_pat_REDACTED", text)
    return text

