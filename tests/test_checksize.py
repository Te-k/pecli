from conftest import CLI32, DOTNET


def test_checksize_correct(pecli):
    code, out = pecli("checksize", "-q", CLI32)
    assert out == "Correct size\n"


def test_checksize_sections(pecli):
    code, out = pecli("checksize", CLI32)
    assert out.startswith("Name      RWX")
    assert ".rsrc     R--  0x1e0      0x5000     0x2a00    0x200       4.70 4dde323af9808a00b376d6895922dc1f" in out


def test_checksize_extra_data(pecli, tmp_path):
    fixed = tmp_path / "fixed.dll"
    extra = tmp_path / "extra.bin"
    code, out = pecli("checksize", "-q", "-w", fixed, "-e", extra, DOTNET)
    assert "16016 bytes of extra data (25232 while it should be 9216)" in out
    data = DOTNET.read_bytes()
    assert fixed.read_bytes() == data[:9216]
    assert extra.read_bytes() == data[9216:]


def test_checksize_too_short(pecli, tmp_path):
    f = tmp_path / "short.exe"
    f.write_bytes(CLI32.read_bytes()[:-0x100])
    code, out = pecli("checksize", "-q", f)
    assert "File too short (11520 while it should be 11776)" in out
