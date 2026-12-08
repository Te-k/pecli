#! /usr/bin/env python
from pecli.lib.richpe import get_richpe_hash, get_richpe_info
from pecli.plugins.base import Plugin


class PluginRichPE(Plugin):
    name = "richpe"
    description = "Decode Rich PE Header"

    def add_arguments(self, parser):
        self.parser = parser

    def run(self, args, pe, data):
        if pe.has_rich_header:
            info = get_richpe_info(pe)
            print("ProdId\tVersion\tCount\tProduct")
            for i in info:
                print("{}\t{}\t{}\t{}".format(
                    i['prodid'],
                    i['version'],
                    i['count'],
                    i['product'] or ""
                ))
            print("")
            print("RichPE Hash: {}".format(get_richpe_hash(pe)))
        else:
            print("No RichPE Header")
