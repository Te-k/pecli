import hashlib

import lief

from pecli.lib.utils import entropy, section_data, section_name


def display_ar(section: lief.PE.Section) -> str:
    """
    Show access rights of a section
    """
    c = lief.PE.Section.CHARACTERISTICS
    res = ""
    res += "R" if section.has_characteristic(c.MEM_READ) else "-"
    res += "W" if section.has_characteristic(c.MEM_WRITE) else "-"
    res += "X" if section.has_characteristic(c.MEM_EXECUTE) else "-"
    return res


def display_sections(pe: lief.PE.Binary, data: bytes) -> None:
    """Display information about the PE sections"""
    print("{:9} {:4} {:10} {:10} {:9} {:9} {:8} {}".format(
        "Name", "RWX", "VirtSize", "VirtAddr", "RawAddr", "RawSize", "Entropy", "md5"))
    for section in pe.sections:
        raw = section_data(section, data)
        print("{:9} {:4} {:10} {:10} {:9} {:9} {:6.2f} {}".format(
            section_name(section),
            display_ar(section),
            hex(section.virtual_size),
            hex(section.virtual_address),
            hex(section.pointerto_raw_data),
            hex(section.sizeof_raw_data),
            entropy(raw),
            hashlib.md5(raw).hexdigest()
        ))
    print("")
