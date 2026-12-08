import hashlib
import struct

from conftest import CLI32, DOTNET


def test_sig_info_signed(pecli):
    code, out = pecli("sig", "info", DOTNET)
    assert "This PE file is signed" in out


def test_sig_info_unsigned(pecli):
    code, out = pecli("sig", "info", CLI32)
    assert out == "This PE file is not signed\n"


SIG_MD5 = "1e1bbb22d0d221db3433d4a3ec099d7f"


def test_sig_extract(pecli, tmp_path):
    out_file = tmp_path / "sig.der"
    code, out = pecli("sig", "extract", "-o", out_file, DOTNET)
    assert "Signature written in" in out
    data = out_file.read_bytes()
    # PKCS#7 SignedData, exactly the DER structure without the alignment padding
    assert data.startswith(b"\x30\x82")
    assert len(data) == struct.unpack(">H", data[2:4])[0] + 4
    assert b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02" in data[:20]
    assert hashlib.md5(data).hexdigest() == SIG_MD5


def test_sig_extract_with_appended_data(pecli, tmp_path, make_sample):
    """Data appended after the certificate table is not part of the signature"""
    sample = make_sample(DOTNET, lambda d: d.extend(b"APPENDED-AFTER-SIGNATURE"), name="appended.dll")
    out_file = tmp_path / "sig.der"
    pecli("sig", "extract", "-o", out_file, sample)
    data = out_file.read_bytes()
    assert b"APPENDED" not in data
    assert hashlib.md5(data).hexdigest() == SIG_MD5


def test_sig_extract_unsigned(pecli, tmp_path):
    out_file = tmp_path / "sig.der"
    code, out = pecli("sig", "extract", "-o", out_file, CLI32)
    assert "This PE file is not signed" in out
    assert not out_file.exists()


def test_sig_without_subcommand(pecli):
    code, out = pecli("sig")
    assert "usage:" in out
