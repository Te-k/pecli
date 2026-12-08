import sys
from pathlib import Path

import pytest

from pecli.main import main

SAMPLES = Path(__file__).parent / "samples"

# 32-bit console launcher from setuptools (Rich header, manifest resource)
CLI32 = SAMPLES / "cli-32.exe"
# 64-bit console launcher from distlib (debug info, icons, version info)
T64 = SAMPLES / "t64.exe"
# .NET assembly from NuGet, Authenticode signed (signature = overlay)
DOTNET = SAMPLES / "System.ValueTuple.dll"
# 64-bit native DLL (Python extension) with an export
PYD = SAMPLES / "markupsafe_speedups.pyd"

ALL_SAMPLES = [CLI32, T64, DOTNET, PYD]


@pytest.fixture
def pecli(monkeypatch, capsys):
    """
    Run the pecli command line with the given arguments.
    Returns (exit_code, stdout)
    """
    def run(*args):
        monkeypatch.setattr(sys, "argv", ["pecli"] + [str(a) for a in args])
        code = 0
        try:
            main()
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 0
        return code, capsys.readouterr().out
    return run
