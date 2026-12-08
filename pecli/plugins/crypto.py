#! /usr/bin/env python
import os

import yara

from pecli.lib.utils import convert_physical_addr
from pecli.paths import data_path
from pecli.plugins.base import Plugin


class PluginCrypto(Plugin):
    name = "crypto"
    description = "Identifies cryptographic values"

    def add_arguments(self, parser):
        self.parser = parser

    def run(self, args, pe, data):
        crypto_db = data_path("yara-crypto.yar")
        if not os.path.isfile(crypto_db):
            print("Problem accessing the yara database")
            return

        rules = yara.compile(filepath=crypto_db)
        matches = rules.match(data=data)
        if len(matches) > 0:
            for match in matches:
                paddr = match.strings[0].instances[0].offset
                section, vaddr = convert_physical_addr(pe, paddr)
                if section is not None and vaddr is not None:
                    print("Found : {} at {} ({} - {})".format(
                        match.rule,
                        hex(paddr),
                        section,
                        hex(vaddr)
                    ))
                else:
                    print("Found : {} at {} (Virtual Address and section not found)".format(match.rule, hex(paddr)))
        else:
            print("No cryptographic data found!")
