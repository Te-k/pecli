#! /usr/bin/env python
import struct
import sys

import lief

from pecli.lib.utils import data_directory_rva, load_pe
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
        return data_directory_rva(pe, lief.PE.DataDirectory.TYPES.CERTIFICATE_TABLE)

    def extract_signature(self, pe, data):
        """
        Return the PKCS#7 signature of the first WIN_CERTIFICATE entry
        of the certificate table, None if it is invalid
        """
        directory = pe.data_directory(lief.PE.DataDirectory.TYPES.CERTIFICATE_TABLE)
        address, table_size = directory.rva, directory.size
        if address + 8 > len(data):
            return None
        # WIN_CERTIFICATE: dwLength (including this 8 bytes header), wRevision, wCertificateType
        length = struct.unpack("<I", data[address:address + 4])[0]
        if length < 8 or length > table_size:
            return None
        signature = data[address + 8:address + length]
        # The entry is padded to 8 bytes, only keep the DER encoded PKCS#7
        der_size = self.der_size(signature)
        if der_size is not None and der_size <= len(signature):
            return signature[:der_size]
        return signature

    def der_size(self, der):
        """Size of a DER encoded structure from its header, None if invalid"""
        if len(der) < 2:
            return None
        if der[1] & 0x80 == 0:
            return 2 + der[1]
        n = der[1] & 0x7f
        if n == 0 or len(der) < 2 + n:
            return None
        return 2 + n + int.from_bytes(der[2:2 + n], "big")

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
                    signature = self.extract_signature(pe, data)
                    if signature is None:
                        print('Invalid certificate table')
                        sys.exit(1)
                    with open(output, 'wb+') as f:
                        f.write(signature)
                    print('Signature written in {}'.format(output))
            else:
                self.parser.print_help()
        else:
            self.parser.print_help()
