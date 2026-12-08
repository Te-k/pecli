#! /usr/bin/env python
from pecli.lib.display import display_sections
from pecli.lib.utils import pe_size
from pecli.plugins.base import Plugin


class PluginSize(Plugin):
    name = "checksize"
    description = "Check size of the PE file"

    def add_arguments(self, parser):
        parser.add_argument('--quiet', '-q', action='store_true', help='Quiet output')
        parser.add_argument('--extra', '-e',  help='Dump extra data in another file')
        parser.add_argument('--write', '-w',  help='Copy the file with the right size')
        self.parser = parser

    def run(self, args, pe, data):
        if not args.quiet:
            display_sections(pe, data)

        size = pe_size(pe)
        if len(data) > size:
            print("%i bytes of extra data (%i while it should be %i)" % (
                len(data) - size,
                len(data),
                size
            ))
            if args.write is not None:
                with open(args.write, 'wb') as fout:
                    fout.write(data[:size])
                print('Correct PE dumped in %s' % args.write)
            if args.extra is not None:
                with open(args.extra, 'wb') as fout:
                    fout.write(data[size:])
                print('Dumped extra data in %s' % args.extra)
        else:
            if len(data) == size:
                print('Correct size')
            else:
                print("File too short (%i while it should be %i)" % (len(data), size))

            if args.write is not None or args.extra is not None:
                print('No extradata, can\'t do anything for you, sorry!')
