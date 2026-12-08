#! /usr/bin/env python
import getpass
import hashlib
import json
import sys

from virus_total_apis import PrivateApi, PublicApi

from pecli.lib import vtconfig
from pecli.lib.dotnet_guid import get_guid, is_dot_net_assembly
from pecli.lib.utils import debug_filename, debug_guid, get_imphash, load_pe
from pecli.plugins.base import Plugin


def is_interactive() -> bool:
    return sys.stdin.isatty()


class PluginVirusTotal(Plugin):
    name = "vt"
    description = "Check PE information in VirusTotal"
    on_pe = False

    def add_arguments(self, parser):
        subparsers = parser.add_subparsers(help='Subcommand')
        parser_a = subparsers.add_parser('check', help='Check if the binary is in VT')
        parser_a.add_argument('PEFILE', help='a PE file')
        parser_a.set_defaults(subcommand='check')
        parser_a.add_argument('--raw', '-r', help='Raw data', action='store_true')
        parser_b = subparsers.add_parser('similar', help='Check for similar files in VT')
        parser_b.add_argument('PEFILE', help='a PE file')
        parser_b.set_defaults(subcommand='similar')
        parser_c = subparsers.add_parser(
            'config', help='Configure VirusTotal API key (stored in ~/.vt.toml)')
        parser_c.add_argument('APIKEY', nargs='?', help='API Key (asked if not given)')
        parser_c.add_argument('--type', help='API Type', choices=['private', 'public'], default='private')
        parser_c.set_defaults(subcommand='config')
        self.parser = parser

    def ask_key(self, api_type='private'):
        """
        Ask the API key to the user and store it, return None if no key was entered
        """
        if not is_interactive():
            return None
        apikey = getpass.getpass("VirusTotal API key: ").strip()
        if not apikey:
            return None
        path = vtconfig.write_config(apikey, api_type)
        print("API key stored in {}".format(path))
        return apikey

    def get_config(self):
        """
        Return (apikey, api_type), asking the key if it is not configured yet
        """
        config = vtconfig.read_config()
        if config is not None:
            return config
        print("No VirusTotal API key configured in {}".format(vtconfig.config_path()))
        apikey = self.ask_key()
        if apikey is None:
            print("Please use pecli vt config to configure your VT API key")
            sys.exit(1)
        return apikey, 'private'

    def print_results(self, res, sha256):
        """
        Print VT search results
        """
        if res['response_code'] != 200:
            print("Something went wrong, response code {}".format(res['response_code']))
            sys.exit(-1)
        if 'hashes' not in res['results']:
            print('No sample found')
        elif res['results']['hashes'] == [sha256]:
            print('No other sample found')
        else:
            if sha256 in res['results']['hashes']:
                print('{} samples found'.format(len(res['results']['hashes']) - 1))
            else:
                print('{} samples found'.format(len(res['results']['hashes'])))
            if len(res['results']['hashes']) < 15:
                for h in res['results']['hashes']:
                    if h != sha256:
                        print(h)

    def run(self, args):
        if hasattr(args, 'subcommand'):
            if args.subcommand in ('check', 'similar'):
                apikey, api_type = self.get_config()
                if api_type == 'private':
                    vt = PrivateApi(apikey)
                else:
                    vt = PublicApi(apikey)
                if args.subcommand == 'check':
                    with open(args.PEFILE, 'rb') as f:
                        data = f.read()
                    m = hashlib.sha256()
                    m.update(data)
                    sha256 = m.hexdigest()
                    response = vt.get_file_report(sha256)
                    if args.raw:
                        print(json.dumps(response, sort_keys=False, indent=4))
                    else:
                        if response["response_code"] != 200:
                            print("Error with the request (reponse code %i)" % response["response_code"])
                            sys.exit(1)

                        if response["results"]["response_code"] == 0:
                            print("File not found")
                        else:
                            print("[+] Detection: %i / %i" % (
                                    response["results"]["positives"],
                                    response["results"]["total"]
                                )
                            )
                            print("[+] MD5: %s" % response["results"]["md5"])
                            print("[+] SHA1: %s" % response["results"]["sha1"])
                            print("[+] SHA256: %s" % response["results"]["sha256"])
                            if "first_seen" in response['results']:
                                print("[+] First Seen: %s" % response["results"]["first_seen"])
                            if "last_seen" in response['results']:
                                print("[+] Last Seen: %s" % response["results"]["last_seen"])
                            print("[+] Link: %s" % response["results"]["permalink"])
                elif args.subcommand == 'similar':
                    if api_type != 'private':
                        print('I am sorry, you need a private VT access to do that')
                        sys.exit(1)
                    with open(args.PEFILE, 'rb') as f:
                        data = f.read()
                    m = hashlib.sha256()
                    m.update(data)
                    sha256 = m.hexdigest()
                    # Check if this PE file is in VT first
                    response = vt.get_file_report(sha256)
                    if response["results"]["response_code"] == 0:
                        print("File not in VT, computing imphash only")
                        pe = load_pe(data)
                        if pe is None:
                            print("Invalid PE file")
                            sys.exit(1)
                        imphash = get_imphash(pe)
                        vhash = None
                        authentihash = None
                        dbg_filename = debug_filename(pe)
                        dbg_guid = debug_guid(pe)
                        dotnet_mvid = None
                        dotnet_typelib = None
                        if is_dot_net_assembly(pe):
                            try:
                                res = get_guid(pe, data) or {}
                            except Exception:
                                res = {}
                            dotnet_mvid = res.get("mvid")
                            dotnet_typelib = res.get("typelib_id")
                    else:
                        print("File identified in VT: {}".format(response['results']['permalink']))
                        vhash = response['results']['vhash']
                        authentihash = response['results']['authentihash']
                        imphash = response['results']['additional_info']["pe-imphash"]
                        dbg_guid = None
                        dbg_filename = None
                        if "pe-debug" in response['results']['additional_info']:
                            if "codeview" in response['results']['additional_info']["pe-debug"][0]:
                                if "guid" in response['results']['additional_info']["pe-debug"][0]["codeview"]:
                                    dbg_guid = response['results']['additional_info']["pe-debug"][0]["codeview"]["guid"]
                                if "name" in response['results']['additional_info']["pe-debug"][0]["codeview"]:
                                    dbg_filename = response['results']['additional_info']['pe-debug'][0]['codeview']['name']  # noqa: E501

                        if "netguids" in response['results']['additional_info']:
                            dotnet_mvid = response['results']['additional_info']['netguids']['mvid']
                            dotnet_typelib = response['results']['additional_info']['netguids']['typelib_id']
                        else:
                            dotnet_mvid = None
                            dotnet_typelib = None

                    # Start with imphash
                    print("# Searching for imphash: {}".format(imphash))
                    res = vt.file_search('imphash:"{}"'.format(imphash))
                    self.print_results(res, sha256)
                    # authentihash
                    if authentihash:
                        print("# Searching for authentihash: {}".format(authentihash))
                        res = vt.file_search('authentihash:"{}"'.format(authentihash))
                        self.print_results(res, sha256)
                    # vhash
                    if vhash:
                        print("# Searching for vhash: {}".format(vhash))
                        res = vt.file_search('vhash:"{}"'.format(vhash))
                        self.print_results(res, sha256)
                    # .NET GUIDs
                    if dotnet_mvid:
                        print("# Searching for .NET Module Version id: {}".format(dotnet_mvid))
                        res = vt.file_search('netguid:"{}"'.format(dotnet_mvid))
                        self.print_results(res, sha256)
                    if dotnet_typelib:
                        print("# Searching for .NET TypeLib id: {}".format(dotnet_typelib))
                        res = vt.file_search('netguid:"{}"'.format(dotnet_typelib))
                        self.print_results(res, sha256)
                    # Debug
                    if dbg_filename:
                        print("# Searching for Debug Filename: {}".format(dbg_filename))
                        res = vt.file_search('"{}"'.format(dbg_filename))
                        self.print_results(res, sha256)
                    if dbg_guid:
                        print("# Searching for Debug GUID: {}".format(dbg_guid))
                        res = vt.file_search('"{}"'.format(dbg_guid))
                        self.print_results(res, sha256)
            elif args.subcommand == 'config':
                if args.APIKEY:
                    path = vtconfig.write_config(args.APIKEY.strip(), args.type)
                    print("Config file {} updated".format(path))
                elif self.ask_key(args.type) is None:
                    print("No API key given, configuration not changed")
                    sys.exit(1)
            else:
                self.parser.print_help()
        else:
            self.parser.print_help()
