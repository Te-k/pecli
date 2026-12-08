import sys

import pytest

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from conftest import CLI32, DOTNET, T64
from pecli.main import init_plugins


class FakeVT:
    """Fake VirusTotal API recording the searches done"""
    instances: list = []
    # Report returned by get_file_report, None for "file not in VT"
    next_report = None

    def __init__(self, apikey):
        self.apikey = apikey
        self.queries = []
        self.report = FakeVT.next_report or {"response_code": 200, "results": {"response_code": 0}}
        FakeVT.instances.append(self)

    def get_file_report(self, sha256):
        return self.report

    def file_search(self, query):
        self.queries.append(query)
        return {"response_code": 200, "results": {"hashes": ["deadbeef"]}}


@pytest.fixture
def vt_module(tmp_path, monkeypatch):
    """Use a temporary HOME, replace the VT API with a fake one and disable prompts"""
    monkeypatch.setenv("HOME", str(tmp_path))
    FakeVT.instances = []
    FakeVT.next_report = None
    plugins = init_plugins()
    module = sys.modules[type(plugins["vt"]).__module__]
    monkeypatch.setattr(module, "PrivateApi", FakeVT)
    monkeypatch.setattr(module, "PublicApi", FakeVT)
    monkeypatch.setattr(module, "is_interactive", lambda: False)
    return module


@pytest.fixture
def vt_home(tmp_path, vt_module):
    return tmp_path


@pytest.fixture
def prompt(monkeypatch, vt_module):
    """Simulate a user typing the given answer when asked for the API key"""
    def set_answer(answer):
        monkeypatch.setattr(vt_module, "is_interactive", lambda: True)
        monkeypatch.setattr(vt_module.getpass, "getpass", lambda prompt="": answer)
    return set_answer


def read_toml(path):
    with open(path, "rb") as f:
        return tomllib.load(f)


def test_vt_config(pecli, vt_home):
    code, out = pecli("vt", "config", "KEY123")
    assert "Config file" in out
    assert read_toml(vt_home / ".vt.toml") == {"apikey": "KEY123"}
    assert (vt_home / ".vt.toml").stat().st_mode & 0o777 == 0o600
    assert not (vt_home / ".vtapi").exists()


def test_vt_config_public(pecli, vt_home):
    pecli("vt", "config", "--type", "public", "KEY123")
    assert read_toml(vt_home / ".vt.toml") == {"apikey": "KEY123", "pecli_api_type": "public"}
    # Going back to a private key removes the type
    pecli("vt", "config", "KEY456")
    assert read_toml(vt_home / ".vt.toml") == {"apikey": "KEY456"}


def test_vt_config_keeps_other_settings(pecli, vt_home):
    """Other vt-cli settings in ~/.vt.toml are kept"""
    (vt_home / ".vt.toml").write_text('apikey="OLD"\nproxy = "http://proxy:3128"\n\n[extra]\nfoo = 1\n')
    pecli("vt", "config", "NEW")
    assert read_toml(vt_home / ".vt.toml") == {
        "apikey": "NEW", "proxy": "http://proxy:3128", "extra": {"foo": 1}}


def test_vt_config_prompt(pecli, vt_home, prompt):
    prompt("SECRET")
    code, out = pecli("vt", "config")
    assert "SECRET" not in out
    assert read_toml(vt_home / ".vt.toml") == {"apikey": "SECRET"}


def test_vt_config_without_key(pecli, vt_home):
    code, out = pecli("vt", "config")
    assert code == 1
    assert not (vt_home / ".vt.toml").exists()


def test_vt_reads_vt_cli_config(pecli, vt_home):
    """~/.vt.toml written by vt-cli is used as is"""
    (vt_home / ".vt.toml").write_text('apikey="VTCLIKEY"\n')
    code, out = pecli("vt", "check", CLI32)
    assert out == "File not found\n"
    assert FakeVT.instances[0].apikey == "VTCLIKEY"


def test_vt_reads_legacy_config(pecli, vt_home):
    """~/.vtapi from previous pecli versions is still read"""
    (vt_home / ".vtapi").write_text("[vt]\napikey = LEGACY\ntype = private\n")
    code, out = pecli("vt", "check", CLI32)
    assert FakeVT.instances[0].apikey == "LEGACY"


def test_vt_check_without_config(pecli, vt_home):
    code, out = pecli("vt", "check", CLI32)
    assert code == 1
    assert "pecli vt config" in out
    assert FakeVT.instances == []


def test_vt_check_asks_key(pecli, vt_home, prompt):
    """Without configuration, the key is asked, stored and used"""
    prompt("ASKED")
    code, out = pecli("vt", "check", CLI32)
    assert "API key stored in" in out
    assert out.endswith("File not found\n")
    assert FakeVT.instances[0].apikey == "ASKED"
    assert read_toml(vt_home / ".vt.toml") == {"apikey": "ASKED"}


def test_vt_check_not_found(pecli, vt_home):
    pecli("vt", "config", "KEY123")
    code, out = pecli("vt", "check", CLI32)
    assert out == "File not found\n"
    assert FakeVT.instances[0].apikey == "KEY123"


def test_vt_similar_local_info(pecli, vt_home):
    """File not in VT: the information is extracted locally"""
    pecli("vt", "config", "KEY123")
    code, out = pecli("vt", "similar", T64)
    assert "File not in VT, computing imphash only" in out
    queries = FakeVT.instances[0].queries
    assert queries == [
        'imphash:"c51d659b4b1142d4af3795d09f1d63f7"',
        '"C:\\Users\\Vinay\\Projects\\simple_launcher\\dist\\t64.pdb"',
        '"bd2b7c95-c8dd-4547-99f6-0dbbfedf5a30"',
    ]
    assert out.count("1 samples found") == 3


def test_vt_similar_dotnet(pecli, vt_home):
    pecli("vt", "config", "KEY123")
    code, out = pecli("vt", "similar", DOTNET)
    queries = FakeVT.instances[0].queries
    assert 'imphash:"dae02f32a21e03ce65412f6e56942daa"' in queries
    assert 'netguid:"850d20a0-023a-4ee8-854a-c380d9a66b35"' in queries


def test_vt_similar_public_api(pecli, vt_home):
    pecli("vt", "config", "--type", "public", "KEY123")
    code, out = pecli("vt", "similar", T64)
    assert code == 1
    assert "you need a private VT access" in out


def test_vt_similar_api_error(pecli, vt_home):
    """Errors from the API (quota, invalid key...) are reported instead of crashing"""
    pecli("vt", "config", "KEY123")
    FakeVT.next_report = {"error": "API quota exceeded", "response_code": 204}
    code, out = pecli("vt", "similar", T64)
    assert code == 1
    assert "Error with the request (response code 204): API quota exceeded" in out


def test_vt_similar_partial_report(pecli, vt_home):
    """File known by VT, .NET without TypeLib, no vhash and no debug info"""
    pecli("vt", "config", "KEY123")
    FakeVT.next_report = {"response_code": 200, "results": {
        "response_code": 1, "permalink": "https://vt/file", "authentihash": "AUTH",
        "additional_info": {"pe-imphash": "IMP", "netguids": {"mvid": "MVID"}}}}
    code, out = pecli("vt", "similar", DOTNET)
    assert "File identified in VT: https://vt/file" in out
    assert FakeVT.instances[0].queries == ['imphash:"IMP"', 'authentihash:"AUTH"', 'netguid:"MVID"']


def test_vt_config_ignores_keys_in_tables(pecli, vt_home):
    """Only the top-level apikey is changed, not one in a table"""
    (vt_home / ".vt.toml").write_text('proxy = "p"\n[profile]\napikey = "TABLE"\n')
    pecli("vt", "config", "NEW")
    assert read_toml(vt_home / ".vt.toml") == {
        "proxy": "p", "apikey": "NEW", "profile": {"apikey": "TABLE"}}
