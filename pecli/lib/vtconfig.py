"""
VirusTotal API key configuration

The key is stored in ~/.vt.toml, the configuration file of the official
VirusTotal command line tool (vt-cli), as `apikey = "..."`.
pecli also stores `pecli_api_type = "public"` in it when the key is a public API key.
"""
import configparser
import os
import re
import sys
from typing import Optional, Tuple

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

API_TYPE_KEY = "pecli_api_type"


def config_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".vt.toml")


def legacy_config_path() -> str:
    """Configuration file used by previous versions of pecli"""
    return os.path.join(os.path.expanduser("~"), ".vtapi")


def read_config() -> Optional[Tuple[str, str]]:
    """
    Read the VT API key and type (private or public)
    Returns None if no key is configured
    """
    path = config_path()
    if os.path.isfile(path):
        with open(path, "rb") as f:
            try:
                config = tomllib.load(f)
            except tomllib.TOMLDecodeError as e:
                print("Invalid configuration file {}: {}".format(path, e))
                return None
        if config.get("apikey"):
            return str(config["apikey"]), str(config.get(API_TYPE_KEY, "private"))

    # Fallback on the configuration file of previous pecli versions
    legacy = legacy_config_path()
    if os.path.isfile(legacy):
        cp = configparser.ConfigParser()
        cp.read(legacy)
        if "vt" in cp and cp["vt"].get("apikey"):
            return cp["vt"]["apikey"], cp["vt"].get("type", "private")
    return None


def _toml_string(value: str) -> str:
    return '"{}"'.format(value.replace("\\", "\\\\").replace('"', '\\"'))


def _set_key(content: str, key: str, value: Optional[str]) -> str:
    """
    Set (or remove if value is None) a top-level key in a TOML document,
    keeping everything else in the file untouched
    """
    # Top-level keys are the ones defined before the first [table]
    table = re.search(r"^[ \t]*\[", content, re.MULTILINE)
    split = table.start() if table else len(content)
    top, tables = content[:split], content[split:]

    pattern = re.compile(r"^[ \t]*{}[ \t]*=.*$\n?".format(re.escape(key)), re.MULTILINE)
    if value is None:
        return pattern.sub("", top) + tables
    line = "{} = {}\n".format(key, _toml_string(value))
    if pattern.search(top):
        return pattern.sub(lambda m: line, top, count=1) + tables
    if top and not top.endswith("\n"):
        top += "\n"
    return top + line + tables


def write_config(apikey: str, api_type: str = "private") -> str:
    """
    Store the API key in ~/.vt.toml, return the path of the file
    """
    path = config_path()
    content = ""
    if os.path.isfile(path):
        with open(path) as f:
            content = f.read()
    content = _set_key(content, "apikey", apikey)
    content = _set_key(content, API_TYPE_KEY, None if api_type == "private" else api_type)
    # The file contains a secret, only readable by the user
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(content)
    return path
