"""
Map a Falco alert's workload fields onto source files in a workspace.

The resolver uses, in order:
- a source path carried on the alert (fd.name / fs.path.name) when it points at a file in the workspace
- origintrace.workloads.json image, container, and pod mappings
- a path heuristic when the image repository name appears in a relative path
- the whole workspace when none of those narrow the search
"""
import json
import os
from typing import Any, Dict, Iterable, List, Optional

SKIP_DIR_NAMES = frozenset({
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".origintrace_data",
    ".origintrace_worktrees",
    "node_modules",
    "origintrace_core",
    "mcp_server",
    "kibana",
    "cli",
    "tests",
})

SOURCE_SUFFIXES = (".py",)


def iter_source_files(root: str, suffixes: Iterable[str] = SOURCE_SUFFIXES) -> List[str]:
    """Return absolute source paths under root, skipping tooling directories."""
    root = os.path.abspath(root)
    found: List[str] = []
    if not os.path.isdir(root):
        return found
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIR_NAMES and not name.startswith(".")]
        for filename in filenames:
            if filename.endswith(tuple(suffixes)):
                found.append(os.path.join(dirpath, filename))
    found.sort()
    return found


class WorkloadResolver:
    def __init__(self, workspace_root: Optional[str] = None, manifest_path: Optional[str] = None):
        self.workspace_root = os.path.abspath(workspace_root or os.getcwd())
        self.manifest_path = manifest_path or os.path.join(self.workspace_root, "origintrace.workloads.json")
        self.manifest = self._load_manifest()

    def _load_manifest(self) -> Dict[str, Any]:
        if not os.path.isfile(self.manifest_path):
            return {}
        try:
            with open(self.manifest_path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, json.JSONDecodeError):
            return {}
        return data if isinstance(data, dict) else {}

    def resolve_source_target(self, alert_fields: Dict[str, Any]) -> Dict[str, Any]:
        fields = alert_fields or {}
        image = _image_repository(
            fields.get("container.image.repository") or fields.get("container.image") or ""
        )
        container = str(fields.get("container.name") or "")
        pod = str(fields.get("k8s.pod.name") or "")
        proc_name = str(fields.get("proc.name") or "")
        cmdline = str(fields.get("proc.cmdline") or "")

        all_files = iter_source_files(self.workspace_root)
        reasons: List[str] = []

        pinned = self._pinned_files(fields)
        if pinned:
            return self._result(
                image, container, pod, proc_name, cmdline, pinned, "pinned",
                ["alert path points at a source file in the workspace"],
            )

        mapped, map_reason = self._mapped_dirs(image, container, pod)
        if mapped:
            files = self._files_under(mapped)
            if files:
                return self._result(
                    image, container, pod, proc_name, cmdline, files, "mapped",
                    [map_reason],
                )
            reasons.append(f"{map_reason}, but those paths contain no Python files")

        heuristic = self._heuristic_files(all_files, image)
        if heuristic:
            return self._result(
                image, container, pod, proc_name, cmdline, heuristic, "heuristic",
                [f"image name {image.rsplit('/', 1)[-1]!r} appears in the relative path"],
            )

        if not reasons:
            reasons.append("no image, container, pod, or source path narrowed the search")
        return self._result(
            image, container, pod, proc_name, cmdline, all_files, "workspace", reasons,
        )

    def _result(
        self,
        image: str,
        container: str,
        pod: str,
        proc_name: str,
        cmdline: str,
        files: List[str],
        resolution: str,
        reasons: List[str],
    ) -> Dict[str, Any]:
        return {
            "workspace_root": self.workspace_root,
            "container_image": image,
            "container_name": container,
            "pod_name": pod,
            "process_binary": proc_name,
            "command_line": cmdline,
            "candidate_source_files": files,
            "resolution": resolution,
            "reasons": reasons,
        }

    def _pinned_files(self, fields: Dict[str, Any]) -> List[str]:
        pins: List[str] = []
        for key in ("fd.name", "fs.path.name", "proc.exepath"):
            pinned = self._pin_path(fields.get(key))
            if pinned and pinned not in pins:
                pins.append(pinned)
        return pins

    def _pin_path(self, value: Any) -> Optional[str]:
        if not isinstance(value, str) or not value.strip():
            return None
        raw = value.strip()
        candidates = [raw]
        if not os.path.isabs(raw):
            candidates.append(os.path.join(self.workspace_root, raw))
        for candidate in candidates:
            absolute = os.path.abspath(candidate)
            if absolute.endswith(".py") and os.path.isfile(absolute) and self._is_inside(absolute):
                return absolute
        return None

    def _mapped_dirs(self, image: str, container: str, pod: str) -> tuple:
        images = self.manifest.get("images") or {}
        containers = self.manifest.get("containers") or {}
        pods = self.manifest.get("pods") or {}
        if image and image in images:
            return list(images[image]), f"image {image} is mapped in origintrace.workloads.json"
        if container and container in containers:
            return list(containers[container]), f"container {container} is mapped in origintrace.workloads.json"
        pod_paths, pod_key = _match_pod(pod, pods)
        if pod_paths:
            return pod_paths, f"pod {pod} matches workload mapping {pod_key}"
        return [], ""

    def _files_under(self, relative_roots: List[str]) -> List[str]:
        files: List[str] = []
        for relative in relative_roots:
            if not isinstance(relative, str) or not relative.strip():
                continue
            base = os.path.abspath(os.path.join(self.workspace_root, relative))
            if not self._is_inside(base):
                continue
            if os.path.isfile(base) and base.endswith(".py"):
                files.append(base)
            elif os.path.isdir(base):
                files.extend(iter_source_files(base))
        # Stable unique list.
        unique = sorted(set(files))
        return unique

    def _heuristic_files(self, all_files: List[str], image: str) -> List[str]:
        basename = image.rstrip("/").rsplit("/", 1)[-1].lower() if image else ""
        if len(basename) < 3:
            return []
        hits = []
        for path in all_files:
            relative = os.path.relpath(path, self.workspace_root).lower()
            if basename in relative:
                hits.append(path)
        return hits

    def _is_inside(self, path: str) -> bool:
        root = os.path.abspath(self.workspace_root)
        path = os.path.abspath(path)
        try:
            return os.path.commonpath([root, path]) == root
        except ValueError:
            return False


def _image_repository(image: str) -> str:
    image = str(image or "").strip()
    if ":" not in image:
        return image
    repo, _, tag = image.rpartition(":")
    # A colon in the registry port (example.com:5000/app) has a slash in the tag side.
    if "/" in tag:
        return image
    return repo


def _match_pod(pod: str, pods: Dict[str, Any]) -> tuple:
    if not pod or not isinstance(pods, dict):
        return [], ""
    best_key = ""
    best_paths: List[str] = []
    for key, value in pods.items():
        if not isinstance(key, str):
            continue
        if pod == key or pod.startswith(key + "-"):
            if len(key) > len(best_key):
                best_key = key
                best_paths = list(value) if isinstance(value, list) else []
    return best_paths, best_key
