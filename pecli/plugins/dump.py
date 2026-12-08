#! /usr/bin/env python
import sys

from pecli.lib.utils import resource_content, resource_node_name, section_data, section_name
from pecli.plugins.base import Plugin


class PluginDump(Plugin):
    name = "dump"
    description = "Dump resource or section of the file"

    def add_arguments(self, parser):
        parser.add_argument('--section', '-s', help='Dump the section with the given name')
        parser.add_argument('--resource', '-r', help='Dump the given resource (like 12/10/133)')
        parser.add_argument('--output', '-o', help='Name of the output file')
        parser.add_argument('--debug', '-d', action='store_true', help='Show debug info')
        # TODO: feature to dump everything
        self.parser = parser

    def resource(self, level, r, target, debug):
        """
        Recursive search of a resource
        target is the list of names / ids of the path, when the path is
        shorter than the resource tree, the first resource below is returned
        """
        name = resource_node_name(r)
        if level < len(target) and target[level] != name:
            if debug:
                print("  " * level + "Directory " + name + " not explored")
            return None
        if r.is_data:
            if debug:
                print("  " * level + "Found resource " + name)
            return resource_content(r)
        # directory
        if debug:
            print("  " * level + "Exploring directory " + name)
        for r2 in r.childs:
            res = self.resource(level + 1, r2, target, debug)
            if res is not None:
                return res
        return None

    def run(self, args, pe, data):
        if args.section:
            # Exact name first (.text vs .textbss), then partial name
            sections = [s for s in pe.sections if section_name(s) == args.section]
            if len(sections) == 0:
                sections = [s for s in pe.sections if args.section in section_name(s)]
            if len(sections) == 0:
                print("Section not found")
                return
            s = sections[0]
            if args.output is None:
                # Section names come from the file, keep them in the current directory
                output = section_name(s).lstrip(".").replace("/", "_").replace("\\", "_") or "section"
            else:
                output = args.output
            with open(output, 'wb+') as f:
                f.write(section_data(s, data))
            print("Section %s written in %s" % (section_name(s), output))
            sys.exit(0)
        elif args.resource:
            search = args.resource.split("/")
            found = False
            if pe.has_resources and pe.resources is not None:
                for r in pe.resources.childs:
                    res = self.resource(0, r, search, args.debug)
                    if res is not None:
                        found = True
                        if args.output is None:
                            output = args.resource.replace("/", "_")
                        else:
                            output = args.output
                        with open(output, 'wb+') as f:
                            f.write(res)
                        print("data found, size %i" % len(res))
                        print("Resource written in %s" % (output))
                        break
            if not found:
                print("This resource was not found")
        else:
            self.parser.print_help()
