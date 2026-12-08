from conftest import CLI32, DOTNET, PYD, T64


def test_info_metadata_pe32(pecli):
    code, out = pecli("info", CLI32)
    assert "MD5:            46e9a273d6587191b512fd1050dc1fc4" in out
    assert "SHA1:           015535f3274f28cf0b01a3e858de4ecf9fb4ef34" in out
    assert "SHA256:         32acc1bc543116cbe2cff10cb867772df2f254ff2634c870aef0b46c4b696fdb" in out
    assert "Imphash:        e38062877caac65585afa2d2c3200df4" in out
    assert "Size:\t\t11776 bytes" in out
    assert "Compile Time:\t2023-05-20 01:52:26 (UTC - 0x646827DA)" in out
    assert "Entry point:\t0x401b87 (section .text)" in out
    assert "RichPE Hash\t102eba5ef41cff6b112b3a6b29044a99" in out
    assert "DLL File!" not in out
    assert "Signed PE file" not in out


def test_info_metadata_pe32plus(pecli):
    code, out = pecli("info", T64)
    assert "SHA256:         81a618f21cb87db9076134e70388b6e9cb7c2106739011b6a51772d22cae06b7" in out
    assert "Imphash:        c51d659b4b1142d4af3795d09f1d63f7" in out
    assert "Compile Time:\t2022-08-06 06:41:05 (UTC - 0x62EE0D01)" in out
    assert "Entry point:\t0x14000427c (section .text)" in out
    assert "RichPE Hash\ted01a53fe0acacb3c8d9931d3fa38150" in out


def test_info_debug(pecli):
    code, out = pecli("info", T64)
    assert "Debug Filename:\tC:\\Users\\Vinay\\Projects\\simple_launcher\\dist\\t64.pdb\n" in out
    assert "Debug GUID:\tbd2b7c95-c8dd-4547-99f6-0dbbfedf5a30" in out
    assert "Error in computing Debug GUID" not in out


def test_info_dll(pecli):
    code, out = pecli("info", PYD)
    assert "DLL File!" in out
    assert "Imphash:        065b2e935a5d35d97e13633202f512c8" in out
    assert "Entry point:\t0x180001b00 (section .text)" in out
    assert "0x1800017a0 PyInit__speedups 1" in out


def test_info_dotnet_signed(pecli):
    code, out = pecli("info", DOTNET)
    assert "DLL File!" in out
    assert "Imphash:        dae02f32a21e03ce65412f6e56942daa" in out
    assert ".NET MVid\t850d20a0-023a-4ee8-854a-c380d9a66b35" in out
    # This assembly has no TypeLib id, it should not be reported as an error
    assert "Impossible to parse .NET GUID" not in out
    assert "Debug GUID:\t30e85ea9-4452-47a7-805f-dbe602ddaa5f" in out
    assert "Signed PE file" in out
    assert "No RichPE" not in out
    assert "RichPE Hash" not in out


def test_info_sections(pecli):
    code, out = pecli("info", "-s", T64)
    assert code == 0
    lines = out.splitlines()
    assert lines[0].split() == ["Name", "RWX", "VirtSize", "VirtAddr", "RawAddr", "RawSize", "Entropy", "md5"]
    assert lines[1].split() == [".text", "R-X", "0xee21", "0x1000", "0x400", "0xf000", "6.39",
                                "99c2b04e1191945ffc2644e47c53d0d6"]
    assert lines[3].split() == [".data", "RW-", "0x4144", "0x14000", "0x12e00", "0x1400", "1.98",
                                "df61aeee62abbdfcfa3746a03e6b5962"]
    assert lines[6].split() == [".reloc", "R--", "0x354", "0x20000", "0x1a200", "0x400", "2.55",
                                "ebf43775376785bfec14a5ba3dcd7e99"]
    assert len([x for x in lines if x.strip()]) == 7


def test_info_imports(pecli):
    code, out = pecli("info", "-i", CLI32)
    assert code == 0
    assert out.startswith("KERNEL32.dll\n\t0x403000 CreateFileA\n\t0x403004 GetFinalPathNameByHandleA\n")
    code, out = pecli("info", "-i", T64)
    assert "KERNEL32.dll\n\t0x140010000 ExitProcess\n" in out
    assert "SHLWAPI.dll\n\t0x1400102a0 StrStrIW\n" in out
    code, out = pecli("info", "-i", DOTNET)
    assert out == "mscoree.dll\n\t0x10002000 _CorDllMain\n"


def test_info_exports(pecli):
    code, out = pecli("info", "-e", PYD)
    assert code == 0
    assert out == "0x1800017a0 PyInit__speedups 1\n"
    code, out = pecli("info", "-e", CLI32)
    assert out == ""


def test_info_resources(pecli):
    code, out = pecli("info", "-r", T64)
    assert code == 0
    lines = out.splitlines()
    assert lines[0] == "Resources:"
    rows = [x.split()[:5] for x in lines[3:]]
    assert rows[0] == ["3-1-0", "None", "744", "B", "LANG_NEUTRAL"]
    assert ["14-101-0", "None", "104", "B", "LANG_NEUTRAL"] in rows
    assert ["24-1-1033", "None", "346", "B", "LANG_ENGLISH"] in rows
    assert len(rows) == 10
    assert "SUBLANG_ENGLISH_US" in lines[-1]
    assert lines[-1].endswith("24d3b502e1846356b0263f945ddd5529")


def test_info_resources_duplicated_path(pecli):
    # The .NET sample has two version resources with the same 16/1/0 path
    code, out = pecli("info", "-r", DOTNET)
    assert "e7ac1bfe8a3351a0ba81599cefd2dd26" in out
    assert "68c107286a0d183b49938f1f3a829a7c" in out


def test_info_full(pecli):
    code, out = pecli("info", "-f", CLI32)
    assert code == 0
    assert len(out) > 1000
    assert "CreateFileA" in out
