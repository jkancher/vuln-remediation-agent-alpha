"""Sandbox-workspace helpers for the web UI (no Streamlit / Claude imports, fully testable).

Flow:  copy the target repo into a temp sandbox -> let the agent work there ->
       diff sandbox vs. original -> a human reviews -> apply only the approved files.
The original codebase is never touched until ``apply_changes`` is called.
"""
from __future__ import annotations

import difflib
import io
import shutil
import stat
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

IGNORE_DIRS = {
    ".git", ".venv", "venv", "env", "node_modules", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".tox", "dist", "build", ".idea", ".vscode",
}
IGNORE_FILES = {".DS_Store"}
MAX_UNCOMPRESSED_BYTES = 200 * 1024 * 1024
MAX_FILES = 20_000


class WorkspaceError(ValueError):
    """Unsafe or invalid input (bad zip, missing directory, ...)."""


def _ignored(name: str) -> bool:
    return name in IGNORE_DIRS or name in IGNORE_FILES or name.endswith(".pyc")


# --------------------------------------------------------------------------- #
# Zip handling
# --------------------------------------------------------------------------- #
def extract_zip(data: bytes, dest: Path) -> Path:
    """Safely extract an uploaded codebase zip into `dest`; return the project root.

    Rejects path traversal ("zip slip"), absolute paths, symlinks, and zip bombs. If the
    archive wraps everything in one top-level folder, that folder is returned as the root.
    """
    dest = Path(dest).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise WorkspaceError("not a valid zip file") from exc

    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_FILES:
            raise WorkspaceError(f"zip has too many entries (limit {MAX_FILES})")
        if sum(i.file_size for i in infos) > MAX_UNCOMPRESSED_BYTES:
            raise WorkspaceError("zip expands to more than 200 MB")
        for info in infos:
            name = info.filename
            if name.startswith(("/", "\\")) or ".." in Path(name).parts or ":" in name.split("/")[0]:
                raise WorkspaceError(f"unsafe path in zip: {name!r}")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise WorkspaceError(f"symlinks are not allowed in uploaded zips: {name!r}")
            target = (dest / name).resolve()
            if not target.is_relative_to(dest):
                raise WorkspaceError(f"unsafe path in zip: {name!r}")
        for info in infos:
            if any(_ignored(part) for part in Path(info.filename).parts) or info.filename.startswith("__MACOSX"):
                continue
            archive.extract(info, dest)

    entries = [p for p in dest.iterdir() if not _ignored(p.name)]
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return dest


def zip_directory(root: Path) -> bytes:
    """Zip a directory (skipping caches / VCS dirs) and return the bytes."""
    root = Path(root)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(_iter_files(root)):
            zf.write(root / path, Path(root.name) / path)
    return buf.getvalue()


# --------------------------------------------------------------------------- #
# Sandbox, diff, apply
# --------------------------------------------------------------------------- #
def _iter_files(root: Path):
    """Yield file paths relative to `root`, skipping ignored directories."""
    if not root.is_dir():
        return
    for path in root.rglob("*"):
        rel = path.relative_to(root)
        if any(_ignored(part) for part in rel.parts) or not path.is_file():
            continue
        yield rel


@dataclass
class Workspace:
    root: Path                                  # temp directory holding the sandbox
    repo: Path                                  # sandbox copy of the target repo
    workdir: Path                               # where the agent runs / tests run from
    extra_allowed: list[Path] = field(default_factory=list)
    pairs: list[tuple[Path, Path]] = field(default_factory=list)  # (original dir, sandbox dir)

    def cleanup(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)


def _copy(src: Path, dst: Path) -> None:
    if src.is_dir():
        shutil.copytree(src, dst, symlinks=True,
                        ignore=lambda _d, names: [n for n in names if _ignored(n)])
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def prepare_workspace(repo: Path, companions: list[Path] | None = None,
                      base_dir: Path | None = None) -> Workspace:
    """Copy `repo` (plus any `companions`, e.g. a sibling tests dir) into a fresh sandbox.

    Companions must live next to `repo` (same parent); the layout is preserved so relative
    paths and test discovery keep working.
    """
    repo = Path(repo).resolve()
    if not repo.is_dir():
        raise WorkspaceError(f"repository directory not found: {repo}")
    companions = [Path(c).resolve() for c in (companions or []) if Path(c).exists()]
    for c in companions:
        if c.parent != repo.parent:
            raise WorkspaceError(f"companion {c} must be next to {repo}")

    root = Path(tempfile.mkdtemp(prefix="vulnfix-", dir=base_dir))
    ws = Workspace(root=root, repo=root / repo.name, workdir=root / repo.name)
    _copy(repo, ws.repo)
    ws.pairs.append((repo, ws.repo))
    if companions:
        ws.workdir = root
        for c in companions:
            _copy(c, root / c.name)
            if c.is_dir():
                ws.extra_allowed.append(root / c.name)
                ws.pairs.append((c, root / c.name))
    return ws


@dataclass
class FileChange:
    path: str          # display path, e.g. "sample_app/app.py"
    status: str        # modified | added | deleted
    original: Path
    sandbox: Path
    diff: str          # unified diff (or a note for binary files)


def _read_text(path: Path) -> list[str] | None:
    try:
        return path.read_text(encoding="utf-8").splitlines(keepends=True)
    except UnicodeDecodeError:
        return None


def collect_changes(ws: Workspace) -> list[FileChange]:
    """Compare every (original, sandbox) pair and return the files the agent changed."""
    changes: list[FileChange] = []
    for orig_dir, sand_dir in ws.pairs:
        files = set(_iter_files(orig_dir)) | set(_iter_files(sand_dir))
        for rel in sorted(files):
            orig, sand = orig_dir / rel, sand_dir / rel
            shown = f"{orig_dir.name}/{rel.as_posix()}"
            if orig.is_file() and sand.is_file():
                if orig.read_bytes() == sand.read_bytes():
                    continue
                status = "modified"
            elif sand.is_file():
                status = "added"
            else:
                status = "deleted"

            a = _read_text(orig) if orig.is_file() else []
            b = _read_text(sand) if sand.is_file() else []
            if a is None or b is None:
                diff = f"Binary file {shown} differs\n"
            else:
                diff = "".join(difflib.unified_diff(
                    a, b,
                    fromfile="/dev/null" if status == "added" else f"a/{shown}",
                    tofile="/dev/null" if status == "deleted" else f"b/{shown}",
                ))
            changes.append(FileChange(shown, status, orig, sand, diff))
    return changes


def combined_patch(changes: list[FileChange]) -> str:
    return "\n".join(c.diff for c in changes)


def apply_changes(changes: list[FileChange], approved: set[str] | None = None) -> list[str]:
    """Copy the approved sandbox files over the originals. Returns the paths applied."""
    applied: list[str] = []
    for change in changes:
        if approved is not None and change.path not in approved:
            continue
        if change.status == "deleted":
            change.original.unlink(missing_ok=True)
        else:
            change.original.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(change.sandbox, change.original)
        applied.append(change.path)
    return applied
