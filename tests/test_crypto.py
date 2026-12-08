from conftest import CLI32, DOTNET


def test_crypto_found(pecli):
    code, out = pecli("crypto", DOTNET)
    assert out == "Found : Big_Numbers1 at 0x1ad8 (.rsrc - 0x100044d8)\n"


def test_crypto_not_found(pecli):
    code, out = pecli("crypto", CLI32)
    assert out == "No cryptographic data found!\n"
