import hashlib

from conftest import CLI32, DOTNET


def test_sig_info_signed(pecli):
    code, out = pecli("sig", "info", DOTNET)
    assert "This PE file is signed" in out


def test_sig_info_unsigned(pecli):
    code, out = pecli("sig", "info", CLI32)
    assert out == "This PE file is not signed\n"


def test_sig_extract(pecli, tmp_path):
    out_file = tmp_path / "sig.der"
    code, out = pecli("sig", "extract", "-o", out_file, DOTNET)
    data = out_file.read_bytes()
    # PKCS#7 SignedData
    assert data.startswith(b"\x30\x82")
    assert b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02" in data[:20]
    assert hashlib.md5(data).hexdigest() == "7c68971252558f5abaded6f8043f3e12"


def test_sig_extract_unsigned(pecli, tmp_path):
    out_file = tmp_path / "sig.der"
    code, out = pecli("sig", "extract", "-o", out_file, CLI32)
    assert "This PE file is not signed" in out
    assert not out_file.exists()


def test_sig_without_subcommand(pecli):
    code, out = pecli("sig")
    assert "usage:" in out
