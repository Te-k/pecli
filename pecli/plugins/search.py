#! /usr/bin/env python
import sys

from pecli.lib.utils import convert_physical_addr
from pecli.plugins.base import Plugin


class PluginSearch(Plugin):
    name = "search"
    description = "Search for a string in a PE file"

    def add_arguments(self, parser):
        parser.add_argument('STRING', help='a string')
        self.parser = parser

    def run(self, args, pe, data):
        pos = data.find(args.STRING.encode('utf-8'))
        if pos == -1:
            print("String not found...")
            sys.exit(1)

        print('Position in the file : 0x%x' % pos)

        # Search position in the PE sections
        section, vaddr = convert_physical_addr(pe, pos)
        if section is not None:
            print("In section %s at address 0x%x" % (section, vaddr))
