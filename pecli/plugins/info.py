#! /usr/bin/env python
import hashlib
import sys

import magic

from pecli.lib.display import display_sections
from pecli.lib.dotnet_guid import get_guid, is_dot_net_assembly
from pecli.lib.resource_lang import get_lang_name, get_sublang_name
from pecli.lib.richpe import get_richpe_hash
from pecli.lib.utils import (compile_time, debug_filename, debug_guid, get_imphash, is_dll, is_signed,
                             iter_resources, resource_content, resource_node_name, search_section_va,
                             tls_callbacks, to_str)
from pecli.plugins.base import Plugin


class PluginInfo(Plugin):
    name = "info"
    description = "Extract info from the PE file"

    def display_hashes(self, data, pe):
        """Display md5, sha1 and sh256 of the data given"""
        for algo in ["md5", "sha1", "sha256"]:
            m = getattr(hashlib, algo)()
            m.update(data)
            print("%-15s %s" % (algo.upper()+":", m.hexdigest()))
        print("%-15s %s" % ("Imphash:", get_imphash(pe)))

    def display_headers(self, pe):
        """Display header information"""
        if is_dll(pe):
            print("DLL File! ")
        print("Compile Time:\t%s (UTC - 0x%-8X)" % (
            str(compile_time(pe)),
            pe.header.time_date_stamps))

    def display_imports(self, pe):
        """Display imports"""
        imagebase = pe.optional_header.imagebase
        for imp in pe.imports:
            print(imp.name)
            for entry in imp.entries:
                address = hex(imagebase + entry.iat_address)
                if entry.is_ordinal:
                    print('\t%s %s' % (address, str(entry.ordinal)))
                else:
                    print('\t%s %s' % (address, entry.name))

    def display_exports(self, pe):
        """Display exports"""
        if not pe.has_exports:
            return
        for exp in pe.get_export().entries:
            print("%s %s %s" % (
                hex(pe.optional_header.imagebase + exp.address),
                exp.name,
                exp.ordinal
            ))

    def display_debug(self, pe):
        """Display debug infos"""
        debug_fn = debug_filename(pe)
        debug_g = debug_guid(pe)
        if debug_fn:
            print("Debug Filename:\t{}".format(debug_fn))
        if debug_g:
            print("Debug GUID:\t{}".format(debug_g))

    def display_resources(self, pe):
        """Display resources"""
        resources = [(parents, node) for parents, node in iter_resources(pe) if node.is_data]
        if len(resources) == 0:
            return
        print("Resources:")
        print("=" * 80)
        print("%-12s %-7s %-9s %-14s %-17s %-14s %-9s" % (
            "Id", "Name", "Size", "Lang", "Sublang", "Type", "MD5"))
        for parents, node in resources:
            data = resource_content(node)
            # The id of data nodes is the language id
            lang = node.id & 0x3ff
            sublang = node.id >> 10
            print("%-12s %-7s %-9s %-14s %-17s %-14s %-9s" % (
                    "-".join(parents + [resource_node_name(node)]),
                    str(to_str(node.name) if node.has_name else None),
                    "%i B" % len(data),
                    get_lang_name(lang),
                    get_sublang_name(lang, sublang),
                    magic.from_buffer(data),
                    hashlib.md5(data).hexdigest()
                )
            )

    def add_arguments(self, parser):
        parser.add_argument('--sections', '-s', action='store_true', help='Only display sections')
        parser.add_argument('--imports', '-i',  action='store_true', help='Display imports only')
        parser.add_argument('--exports', '-e',  action='store_true', help='Display exports only')
        parser.add_argument('--resources', '-r',  action='store_true', help='Display resources only')
        parser.add_argument('--full', '-f',  action='store_true', help='Full dump of all lief infos')
        self.parser = parser

    def run(self, args, pe, data):
        if args.sections:
            display_sections(pe, data)
            sys.exit(0)
        if args.imports:
            self.display_imports(pe)
            sys.exit(0)
        if args.exports:
            self.display_exports(pe)
            sys.exit(0)
        if args.resources:
            self.display_resources(pe)
            sys.exit(0)
        if args.full:
            print(pe)
            sys.exit(0)

        # Metadata
        print("Metadata")
        print("=" * 80)
        self.display_hashes(data, pe)
        print("Size:\t\t%d bytes" % len(data))
        print("Type:\t\t%s" % magic.from_buffer(data))
        self.display_headers(pe)
        entry_point = pe.optional_header.addressof_entrypoint + pe.optional_header.imagebase
        section = search_section_va(pe, entry_point)
        print("Entry point:\t0x%x (section %s)" % (entry_point, section))
        res = tls_callbacks(pe)
        if len(res) > 0:
            if len(res) == 1:
                section = search_section_va(pe, res[0])
                print("TLS Callback:\t0x%x (section %s)" % (res[0], section))
            else:
                print("TLS Callback:")
                for r in res:
                    section = search_section_va(pe, r)
                    print("\t\t0x%x (section %s)" % (r, section))
        if is_dot_net_assembly(pe):
            try:
                res = get_guid(pe, data)
            except Exception:
                res = None
            if res and "mvid" in res:
                print(".NET MVid\t{}".format(res["mvid"]))
                if "typelib_id" in res:
                    print(".NET TypeLib\t{}".format(res['typelib_id']))
            else:
                print("Impossible to parse .NET GUID")

        self.display_debug(pe)
        richpe = get_richpe_hash(pe)
        if richpe:
            print("RichPE Hash\t{}".format(richpe))
        if is_signed(pe):
            print("Signed PE file")

        # Sections
        print("")
        print("Sections")
        print("=" * 80)
        display_sections(pe, data)
        print("")
        print("Imports")
        print("=" * 80)
        self.display_imports(pe)
        print("")
        self.display_exports(pe)
        print("")
        self.display_resources(pe)
