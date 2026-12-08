from conftest import T64


def test_strings_ascii(pecli):
    code, out = pecli("strings", "-a", T64)
    lines = out.splitlines()
    assert lines[0] == "!This program cannot be run in DOS mode."
    assert "KERNEL32.dll" in lines
    assert "UTF-16LE" not in lines


def test_strings_wide(pecli):
    code, out = pecli("strings", "-w", T64)
    lines = out.splitlines()
    assert lines[:3] == ["UTF-8", "UTF-16LE", "UNICODE"]
    assert "KERNEL32.dll" not in lines


def test_strings_min_len(pecli):
    code, out = pecli("strings", "-n", "30", T64)
    assert all(len(line) >= 30 for line in out.splitlines())
    code, out_all = pecli("strings", T64)
    assert len(out_all) > len(out)
