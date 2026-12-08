from conftest import CLI32, DOTNET, PYD, T64


def test_richpe_entries(pecli):
    code, out = pecli("richpe", CLI32)
    assert out == (
        "ProdId\tVersion\tCount\tProduct\n"
        "147\t30729\t16\tImplib900\n"
        "257\t32420\t2\tImplib1400\n"
        "253\t32420\t4\t\n"
        "261\t32420\t19\tUtc1900_CPP\n"
        "260\t32420\t12\tUtc1900_C\n"
        "259\t32420\t1\tMasm1400\n"
        "257\t30795\t3\tImplib1400\n"
        "1\t0\t66\tImport0\n"
        "260\t32532\t1\tUtc1900_C\n"
        "255\t32532\t1\tCvtres1400\n"
        "258\t32532\t1\tLinker1400\n"
        "\n"
        "RichPE Hash: 102eba5ef41cff6b112b3a6b29044a99\n"
    )


def test_richpe_hashes(pecli):
    for sample, h in [(T64, "ed01a53fe0acacb3c8d9931d3fa38150"), (PYD, "3c9c13227cd6dcdf09f4a9bec29c7efa")]:
        code, out = pecli("richpe", sample)
        assert out.endswith("RichPE Hash: {}\n".format(h))


def test_richpe_absent(pecli):
    code, out = pecli("richpe", DOTNET)
    assert out == "No RichPE Header\n"
