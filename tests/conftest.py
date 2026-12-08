import struct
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


def pe_header_offset(data):
    """Offset of the PE signature (e_lfanew)"""
    return struct.unpack_from("<I", data, 0x3c)[0]


def rename_section(data, old, new):
    """Rename a section in the section table (names are 8 bytes, NUL padded)"""
    old_raw = old.encode().ljust(8, b"\x00")
    pos = data.find(old_raw, 0, 0x400)
    assert pos != -1, old
    data[pos:pos + 8] = new.encode().ljust(8, b"\x00")


def set_timestamp(data, timestamp):
    struct.pack_into("<I", data, pe_header_offset(data) + 8, timestamp)


def set_number_of_sections(data, count):
    struct.pack_into("<H", data, pe_header_offset(data) + 6, count)


@pytest.fixture
def make_sample(tmp_path):
    """
    Write a modified copy of a sample: modify(data) gets a bytearray to change
    """
    def make(sample, modify=None, name="modified.exe"):
        data = bytearray(sample.read_bytes())
        if modify:
            modify(data)
        path = tmp_path / name
        path.write_bytes(bytes(data))
        return path
    return make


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
