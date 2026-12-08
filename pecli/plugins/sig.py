#! /usr/bin/env python
import lief

from pecli.lib.utils import load_pe
from pecli.plugins.base import Plugin


class PluginSig(Plugin):
    name = "sig"
    description = "Handle PE Signature"
    on_pe = False

    def add_arguments(self, parser):
        subparsers = parser.add_subparsers(help='Subcommand')
        parser_a = subparsers.add_parser('info', help='Extract information on the signature')
        parser_a.add_argument('PEFILE', help='a PE file')
        parser_a.set_defaults(subcommand='info')
        parser_b = subparsers.add_parser('extract', help='Extract the siganture of a PE file')
        parser_b.add_argument('PEFILE', help='a PE file')
        parser_b.add_argument('--output', '-o', help='Output file')
        parser_b.set_defaults(subcommand='extract')
        self.parser = parser

    def load(self, path):
        with open(path, 'rb') as f:
            data = f.read()
        pe = load_pe(data)
        if pe is None:
            print("Invalid PE file")
        return pe, data

    def signature_address(self, pe):
        """
        File offset of the certificate table (0 if the file is not signed)
        """
        return pe.data_directory(lief.PE.DataDirectory.TYPES.CERTIFICATE_TABLE).rva

    def run(self, args):
        if hasattr(args, 'subcommand'):
            if args.subcommand == 'info':
                pe, data = self.load(args.PEFILE)
                if pe is None:
                    return
                if self.signature_address(pe) == 0:
                    print("This PE file is not signed")
                else:
                    print("This PE file is signed")
                    # TODO : implement parsing of the signature
            elif args.subcommand == 'extract':
                if args.output:
                    output = args.output
                else:
                    output = args.PEFILE + '.sig'
                pe, data = self.load(args.PEFILE)
                if pe is None:
                    return

                address = self.signature_address(pe)
                if address == 0:
                    print('This PE file is not signed')
                else:
                    # Skip the WIN_CERTIFICATE header (length, revision, type)
                    signature = data[address+8:]
                    with open(output, 'wb+') as f:
                        f.write(signature)
            else:
                self.parser.print_help()
        else:
            self.parser.print_help()
