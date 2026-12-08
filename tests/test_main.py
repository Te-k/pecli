import pytest

from conftest import CLI32


def test_no_plugin_prints_help(pecli):
    code, out = pecli()
    assert code == 0
    assert "usage:" in out


def test_invalid_pe(pecli, tmp_path):
    f = tmp_path / "notape.exe"
    f.write_bytes(b"This is not a PE file" * 100)
    code, out = pecli("info", f)
    assert code == 1
    assert "Invalid PE file" in out


def test_missing_file(pecli, tmp_path):
    code, out = pecli("info", tmp_path / "nope.exe")
    assert code == 1
    assert "File not found" in out


@pytest.mark.parametrize("args", [["strings"], ["sig", "info"], ["sig", "extract"]])
def test_missing_file_self_opening_plugins(pecli, tmp_path, args):
    """Plugins opening the file themselves don't crash on a missing file"""
    missing = tmp_path / "nope.exe"
    code, out = pecli(*args, missing)
    assert code == 1
    assert out == "File not found: {}\n".format(missing)


def test_all_plugins_registered(pecli):
    code, out = pecli()
    for name in ["check", "checksize", "crypto", "dump", "info", "richpe",
                 "search", "shell", "sig", "strings", "vt"]:
        assert name in out
    assert code == 0
    # Sanity check that the samples exist
    assert CLI32.is_file()
