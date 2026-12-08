from conftest import CLI32, DOTNET, T64


def test_search_in_section(pecli):
    code, out = pecli("search", "KERNEL32", CLI32)
    assert out == "Position in the file : 0x22c6\nIn section .rdata at address 0x4038c6\n"
    code, out = pecli("search", "KERNEL32", T64)
    assert out == "Position in the file : 0x127a8\nIn section .rdata at address 0x1400133a8\n"


def test_search_not_found(pecli):
    code, out = pecli("search", "KERNEL32", DOTNET)
    assert code == 1
    assert out == "String not found...\n"
