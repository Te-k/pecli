import subprocess
import sys

from conftest import CLI32, DOTNET, set_number_of_sections
from pecli.lib.dotnet_guid import get_guid
from pecli.lib.utils import convert_physical_addr, load_pe, pe_size, search_section_va


def load(path):
    data = path.read_bytes()
    return load_pe(data), data


def test_convert_physical_addr_boundaries():
    pe, _ = load(CLI32)
    # .text is 0x400-0x1a00, .rdata starts at 0x1a00 (VA 0x403000)
    assert convert_physical_addr(pe, 0x400) == (".text", 0x401000)
    assert convert_physical_addr(pe, 0x19ff) == (".text", 0x4025ff)
    assert convert_physical_addr(pe, 0x1a00) == (".rdata", 0x403000)
    # Headers and data after the last section are not in a section
    assert convert_physical_addr(pe, 0x10) == (None, None)
    assert convert_physical_addr(pe, 0x2e00) == (None, None)


def test_search_section_va_boundaries():
    pe, _ = load(CLI32)
    assert search_section_va(pe, 0x401000) == ".text"
    assert search_section_va(pe, 0x401000 + 0x15c5) == ".text"
    assert search_section_va(pe, 0x401000 + 0x15c6) is None
    assert search_section_va(pe, 0x403000) == ".rdata"


def test_pe_size_without_sections(make_sample):
    sample = make_sample(CLI32, lambda d: set_number_of_sections(d, 0))
    pe, _ = load(sample)
    assert len(pe.sections) == 0
    assert pe_size(pe) == pe.optional_header.sizeof_headers


def test_dotnet_guid_truncated(make_sample):
    """Metadata truncated in a stream name used to hang forever"""
    data = DOTNET.read_bytes()
    cut = data.find(b"#Strings") + 4
    sample = make_sample(DOTNET, lambda d: d.__delitem__(slice(cut, None)), name="trunc.dll")
    # Check in a subprocess first, a regression fails with a timeout instead of hanging the tests
    result = subprocess.run([sys.executable, "-m", "pecli.main", "info", str(sample)],
                            capture_output=True, text=True, timeout=60)
    assert "Impossible to parse .NET GUID" in result.stdout
    pe, truncated = load(sample)
    assert get_guid(pe, truncated) == {}
