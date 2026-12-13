"""The bin/ launchers run wagyu and wagyu-lab straight from a clone, from any folder."""
import os
import subprocess
import sys
from pathlib import Path

BIN = Path(__file__).resolve().parent.parent / "bin"


def _run(name, *args, cwd):
    return subprocess.run([sys.executable, str(BIN / name), *args], cwd=cwd,
                          capture_output=True, text=True, timeout=60)


def test_launchers_are_executable():
    for name in ("wagyu", "wagyu-lab"):
        assert os.access(BIN / name, os.X_OK), name


def test_wagyu_runs_from_another_folder(tmp_path):
    r = _run("wagyu", "--version", cwd=tmp_path)
    assert r.returncode == 0 and r.stdout.startswith("wagyu ")


def test_wagyu_runs_through_a_symlink(tmp_path):
    link = tmp_path / "wagyu"
    link.symlink_to(BIN / "wagyu")
    r = subprocess.run([sys.executable, str(link), "checklist", "--no-banner"], cwd=tmp_path,
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "C11" in r.stdout


def test_exit_code_passes_through(tmp_path):
    # An active scan of a remote host without --authorize is refused with exit 2.
    r = _run("wagyu", "active", "https://example.com/token", "--no-banner", cwd=tmp_path)
    assert r.returncode == 2


def test_wagyu_lab_launcher_runs(tmp_path):
    r = _run("wagyu-lab", "--help", cwd=tmp_path)
    assert r.returncode == 0 and "--port" in r.stdout
