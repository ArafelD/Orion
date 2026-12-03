import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HAS_TSHARK = shutil.which("tshark") is not None


@pytest.fixture()
def lab_root(tmp_path):
    """Cópia isolada de data/ para rodar o CLI sem tocar no repositório."""
    shutil.copytree(ROOT / "data", tmp_path / "data")
    (tmp_path / "output").mkdir()
    return tmp_path


def run_cli(lab_root: Path, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "LAB_ROOT": str(lab_root), "PYTHONPATH": str(ROOT / "src")}
    return subprocess.run([sys.executable, "-m", "oriontk", *args], env=env, capture_output=True, text=True, check=True)
