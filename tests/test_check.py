import pytest

from conftest import (ALL_SAMPLES, CLI32, DOTNET, PYD, T64, rename_section, set_number_of_sections,
                      set_timestamp)


def test_check_entropy_single(pecli):
    code, out = pecli("check", CLI32)
    assert "[+] Suspicious section's entropy: .data - 0.280" in out
    assert "Abnormal section names" not in out
    assert "extra bytes" not in out
    assert "Nothing suspicious found" not in out


def test_check_entropy_multiple(pecli):
    code, out = pecli("check", PYD)
    assert "[+] Suspicious entropy in the following sections:" in out
    assert "\t- .data - 0.910055" in out
    assert "\t- .reloc - 0.763712" in out


def test_check_clean_x64(pecli):
    """.pdata is a standard section of x64 binaries"""
    code, out = pecli("check", T64)
    assert "Abnormal section names" not in out
    assert out.endswith("Nothing suspicious found\n")


def test_check_abnormal_section_names(pecli, make_sample):
    sample = make_sample(CLI32, lambda d: rename_section(d, ".rdata", ".foo"))
    code, out = pecli("check", sample)
    assert "[+] Abnormal section names: .foo\n" in out


@pytest.mark.parametrize("name", [".edata", ".rodata", ".xdata", ".idata", ".tls", ".bss"])
def test_check_standard_section_names(pecli, make_sample, name):
    """Sections from standard toolchains are neither abnormal nor known malicious"""
    sample = make_sample(CLI32, lambda d: rename_section(d, ".rdata", name))
    code, out = pecli("check", sample)
    assert "Abnormal section names" not in out
    assert "Known malicious sections" not in out


def test_check_known_suspicious_section(pecli, make_sample):
    sample = make_sample(CLI32, lambda d: rename_section(d, ".rdata", "UPX1"))
    code, out = pecli("check", sample)
    assert "[+] Known malicious sections\n\t-UPX1: UPX packer\n" in out


def test_check_signature_is_not_extra_data(pecli):
    code, out = pecli("check", DOTNET)
    assert "extra bytes" not in out
    assert "[+] Suspicious section's entropy: .reloc - 0.082" in out


def test_check_overlay(pecli, make_sample):
    sample = make_sample(DOTNET, lambda d: d.extend(b"A" * 24))
    code, out = pecli("check", sample)
    assert "[+] 24 extra bytes in the file" in out
    sample = make_sample(T64, lambda d: d.extend(b"A" * 100))
    code, out = pecli("check", sample)
    assert "[+] 100 extra bytes in the file" in out


def test_check_timestamp(pecli, make_sample):
    sample = make_sample(T64, lambda d: set_timestamp(d, 0x10000000))
    code, out = pecli("check", sample)
    assert "[+] Suspicious timestamp : 1978-07-04 21:24:16" in out
    assert "Nothing suspicious found" not in out


def test_check_yara_only(pecli, make_sample):
    """A yara match alone makes the file suspicious"""
    def add_go_build_id(data):
        # Padding at the end of the .text section of t64.exe
        offset = 0x400 + 0xee21
        build_id = b'Go build ID: "' + b"a" * 60 + b'"'
        assert data[offset:offset + len(build_id)] == b"\x00" * len(build_id)
        data[offset:offset + len(build_id)] = build_id
    sample = make_sample(T64, add_go_build_id)
    code, out = pecli("check", sample)
    assert "[+] Yara matches:\n\t- GoBuildID at 0xf221 (.text - 0x14000fe21)" in out
    assert "Nothing suspicious found" not in out


def test_check_no_sections(pecli, make_sample):
    sample = make_sample(CLI32, lambda d: set_number_of_sections(d, 0))
    code, out = pecli("check", sample)
    assert out.startswith("Running checks on ")
    assert "extra bytes in the file" in out


@pytest.mark.parametrize("sample", ALL_SAMPLES, ids=lambda x: x.name)
def test_check_no_false_positive(pecli, sample):
    code, out = pecli("check", sample)
    assert out.startswith("Running checks on ")
    for unexpected in ["TLS Callback", "PE header in", "PeID packer", "Known malicious sections",
                       "Known suspicious import hash", "Suspicious resource name", "Yara matches",
                       "Abnormal section names", "Suspicious timestamp", "extra bytes"]:
        assert unexpected not in out


def test_check_pe_in_resource(pecli, tmp_path):
    """Builds a PE file with an embedded PE in a resource by patching the manifest of cli-32.exe"""
    data = bytearray(CLI32.read_bytes())
    manifest_offset = 0x2a60
    assert data[manifest_offset:manifest_offset + 5] == b"<?xml"
    data[manifest_offset:manifest_offset + 6] = b"\x4d\x5a\x90\x00\x03\x00"
    f = tmp_path / "embedded.exe"
    f.write_bytes(bytes(data))
    code, out = pecli("check", f)
    assert "[+] PE header in resource 24/1/1033" in out
