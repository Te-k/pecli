import hashlib

from conftest import CLI32, T64


def md5(path):
    return hashlib.md5(path.read_bytes()).hexdigest()


def test_dump_section(pecli, tmp_path):
    out_file = tmp_path / "text.bin"
    code, out = pecli("dump", "-s", ".text", "-o", out_file, CLI32)
    assert code == 0
    assert "Section .text written in" in out
    assert md5(out_file) == "833919a808f35db532f3d390f86ad414"


def test_dump_section_default_name(pecli, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    code, out = pecli("dump", "-s", ".reloc", T64)
    assert md5(tmp_path / "reloc") == "ebf43775376785bfec14a5ba3dcd7e99"


def test_dump_section_not_found(pecli, tmp_path):
    code, out = pecli("dump", "-s", ".nope", "-o", tmp_path / "x", CLI32)
    assert "Section not found" in out


def test_dump_resource(pecli, tmp_path):
    out_file = tmp_path / "manifest.xml"
    code, out = pecli("dump", "-r", "24/1/1033", "-o", out_file, CLI32)
    assert "data found, size 381" in out
    assert md5(out_file) == "1e4a89b11eae0fcf8bb5fdd5ec3b6f61"
    assert out_file.read_bytes().startswith(b"<?xml")


def test_dump_resource_without_lang(pecli, tmp_path):
    out_file = tmp_path / "version.bin"
    code, out = pecli("dump", "-r", "16/102", "-o", out_file, T64)
    assert "data found, size 776" in out
    assert md5(out_file) == "8916a3708ca182fa399cde78fb02dcf3"
    # Directories not on the path are only reported in debug mode
    assert "not explored" not in out


def test_dump_resource_not_found(pecli, tmp_path):
    code, out = pecli("dump", "-r", "99/1/0", "-o", tmp_path / "x", T64)
    assert "This resource was not found" in out


def test_dump_without_option(pecli):
    code, out = pecli("dump", CLI32)
    assert "usage:" in out
