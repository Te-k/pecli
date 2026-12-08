import argparse
import importlib
import pkgutil
import sys

import pecli.plugins
from pecli.lib.utils import load_pe
from pecli.plugins.base import Plugin


def init_plugins():
    # Import every module of the pecli.plugins package so plugins register
    for module in pkgutil.iter_modules(pecli.plugins.__path__):
        importlib.import_module("pecli.plugins." + module.name)

    PLUGINS = {}
    for plugin in Plugin.__subclasses__():
        PLUGINS[plugin.name] = plugin()
    return PLUGINS


def main():
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(help='Plugins')

    # Init plugins
    plugins = init_plugins()
    for p in sorted(plugins.keys()):
        sp = subparsers.add_parser(
            plugins[p].name,
            help=plugins[p].description
        )
        plugins[p].add_arguments(sp)
        if plugins[p].on_pe:
            sp.add_argument('PEFILE', help='a PE file')
        sp.set_defaults(plugin=p)

    args = parser.parse_args()
    if hasattr(args, 'plugin'):
        if plugins[args.plugin].on_pe:
            try:
                with open(args.PEFILE, 'rb') as f:
                    data = f.read()
            except FileNotFoundError:
                print("File not found")
                sys.exit(1)
            pe = load_pe(data)
            if pe is None:
                print("Invalid PE file")
                sys.exit(1)
            plugins[args.plugin].run(args, pe, data)
        else:
            # These plugins open the file themselves
            try:
                plugins[args.plugin].run(args)
            except FileNotFoundError as e:
                print("File not found: {}".format(e.filename))
                sys.exit(1)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
