import datetime
import math
from collections import Counter
from typing import Iterator, List, Optional, Tuple, Union

import lief


def load_pe(data: bytes) -> Optional[lief.PE.Binary]:
    """
    Parse PE data with lief, return None if it is not a valid PE file
    """
    lief.logging.disable()
    return lief.PE.parse(data)


def to_str(name: Union[str, bytes]) -> str:
    """lief returns names as str, or bytes when they can't be decoded"""
    if isinstance(name, bytes):
        return name.decode('utf-8', 'ignore')
    return name


def section_name(section: lief.PE.Section) -> str:
    return to_str(section.name)


def section_data(section: lief.PE.Section, data: bytes) -> bytes:
    """
    Return the raw data of a section as stored in the file
    (lief's section.content is truncated to the virtual size)
    """
    return data[section.pointerto_raw_data:section.pointerto_raw_data + section.sizeof_raw_data]


def entropy(data: bytes) -> float:
    """Shannon entropy of data, between 0 and 8"""
    if len(data) == 0:
        return 0.0
    length = len(data)
    return -sum(c / length * math.log2(c / length) for c in Counter(data).values())


def section_entropy(section: lief.PE.Section, data: bytes) -> float:
    """Entropy of the raw data of a section"""
    return entropy(section_data(section, data))


def get_imphash(pe: lief.PE.Binary) -> str:
    """Import hash, computed the same way as pefile / VirusTotal"""
    return lief.PE.get_imphash(pe, lief.PE.IMPHASH_MODE.PEFILE)


def is_dll(pe: lief.PE.Binary) -> bool:
    return pe.header.has_characteristic(lief.PE.Header.CHARACTERISTICS.DLL)


def is_signed(pe: lief.PE.Binary) -> bool:
    """Check if the PE has an Authenticode certificate table"""
    return data_directory_rva(pe, lief.PE.DataDirectory.TYPES.CERTIFICATE_TABLE) != 0


def data_directory_rva(pe: lief.PE.Binary, dir_type: lief.PE.DataDirectory.TYPES) -> int:
    """
    RVA of a data directory, 0 if absent
    (for the certificate table, it is a file offset)
    """
    directory = pe.data_directory(dir_type)
    if directory is None:
        return 0
    return directory.rva


def compile_time(pe: lief.PE.Binary) -> datetime.datetime:
    """Return compilation timestamp as a naive UTC datetime"""
    return datetime.datetime.fromtimestamp(
        pe.header.time_date_stamps, datetime.timezone.utc).replace(tzinfo=None)


def pe_size(pe: lief.PE.Binary) -> int:
    """
    Return the PE size obtained from the headers: end of the last section,
    or end of the headers for a PE without sections
    """
    return max([pe.optional_header.sizeof_headers] +
               [s.pointerto_raw_data + s.sizeof_raw_data for s in pe.sections])


def tls_callbacks(pe: lief.PE.Binary) -> List[int]:
    """Return the virtual addresses of TLS callbacks"""
    if pe.has_tls and pe.tls is not None:
        return [c for c in pe.tls.callbacks if c != 0]
    return []


def convert_physical_addr(pe: lief.PE.Binary, addr: int) -> Tuple[Optional[str], Optional[int]]:
    """
    Convert a physical address into its section name and virtual address
    """
    for s in pe.sections:
        if s.pointerto_raw_data <= addr < s.pointerto_raw_data + s.sizeof_raw_data:
            vaddr = pe.optional_header.imagebase + addr - s.pointerto_raw_data + s.virtual_address
            return (section_name(s), vaddr)
    return (None, None)


def search_section_va(pe: lief.PE.Binary, address: int) -> Optional[str]:
    """Return the name of the section containing the virtual address (None if not found)"""
    imagebase = pe.optional_header.imagebase
    for s in pe.sections:
        # The loader uses SizeOfRawData when VirtualSize is 0
        size = s.virtual_size or s.sizeof_raw_data
        if imagebase + s.virtual_address <= address < imagebase + s.virtual_address + size:
            return section_name(s)
    return None


def resource_node_name(node: lief.PE.ResourceNode) -> str:
    """Name of a resource node: its name if it has one, its id otherwise"""
    if node.has_name:
        return to_str(node.name)
    return str(node.id)


def resource_content(node: lief.PE.ResourceNode) -> bytes:
    """Content of a resource data node (empty for a directory)"""
    if isinstance(node, lief.PE.ResourceData):
        return bytes(node.content)
    return b""


def iter_resources(pe: lief.PE.Binary) -> Iterator[Tuple[List[str], lief.PE.ResourceNode]]:
    """
    Iterate over all the resources, yield (path, node) for each directory and data node
    path being the list of names/ids of the parents of the node
    """
    def walk(node, parents):
        for child in node.childs:
            yield parents, child
            if child.is_directory:
                yield from walk(child, parents + [resource_node_name(child)])

    if pe.has_resources and pe.resources is not None:
        yield from walk(pe.resources, [])


def debug_filename(pe: lief.PE.Binary) -> Optional[str]:
    """
    Extract PDB filename from a PE file
    """
    cv = pe.codeview_pdb
    if cv is not None and cv.filename:
        return to_str(cv.filename)
    return None


def debug_guid(pe: lief.PE.Binary) -> Optional[str]:
    """
    Extract Debug GUID from a PE file
    """
    cv = pe.codeview_pdb
    if cv is not None:
        return cv.guid
    return None
