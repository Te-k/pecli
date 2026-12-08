#! /usr/bin/env python
import datetime
import os

import lief
import yara

from pecli.lib.utils import (compile_time, convert_physical_addr, get_imphash, iter_resources, pe_size,
                             resource_content, resource_node_name, section_data, section_entropy,
                             section_name, tls_callbacks)
from pecli.paths import data_path
from pecli.plugins.base import Plugin


class PluginCheck(Plugin):
    name = "check"
    description = "Check for stuff in the file"
    # Known suspicious sections partially imported from
    # https://github.com/katjahahn/PortEx/blob/master/src/main/java/com/github/katjahahn/tools/anomalies/SectionTableScanning.scala
    # http://www.hexacorn.com/blog/2016/12/15/pe-section-names-re-visited/
    know_suspicious_sections = {
        ".arch":  "Alpha-architecture section",
        ".bindat": "Binary data, e.g., by downware installers",
        ".cormeta": "CLR Metadata section",
        ".complua": "LUA compiler",
        ".fasm": "Flat Assembler",
        ".flat" : "Flat Assembler",
        ".idlsym": "IDL Attributes (registered SEH)",
        ".impdata": "Alternative import section",
        ".orpc": "Code section inside rpcrt4.dll",
        ".script": "Section containing script",
        ".stab" : "GHC (Haskell)",
        ".stabstr" : "GHC (Haskell)",
        ".sxdata" : "Registered Exception Handlers section",
        "DGROUP" : "Legacy data group section",
        "BSS" : "Uninitialized Data section (Borland)",
        "CODE" : "Code section (Borland)",
        "DATA" : "Data section (Borland)",
        "INIT" : "INIT section of drivers",
        "PAGE" : "PAGE section of drivers",
        ".aspack" : "Aspack packer",
        ".adata" : "Aspack/Armadillo packer",
        "ASPack" : "Aspack packer",
        ".ASPack" : "Aspack packer",
        ".asspck" : "Aspack packer",
        ".boom": "The Boomerang List Builder",
        ".ccg" : "CCG Packer (Chinese)",
        "BitArts" : "Crunch 2.0 Packer",
        "DAStub" : "DAStub Dragon Armor protector",
        ".charmve" : "Added by the PIN tool",
        ".ecode": "Developed with  Easy Programming Language (EPL)",
        ".enigma1" : "Enigma Virtual Box protector",
        ".enigma2" : "Enigma Virtual Box protector",
        "!EPack" : "EPack packer",
        ".gentee": "Gentee installer",
        ".kkrunchy": "kkrunchy Packer",
        "lz32.dll": "Crinkler",
        ".mackt" : "ImpRec-created section, this file was patched/cracked",
        ".MaskPE" : "MaskPE Packer",
        "MEW" : "MEW packer",
        ".MPRESS1" : "MPRESS Packer",
        ".MPRESS2" : "MPRESS Packer",
        ".neolite" : "Neolite Packer",
        ".neolit" : "Neolite Packer",
        ".ndata" : "Nullsoft Installer",
        ".nsp0" : "NsPack packer",
        ".nsp1" : "NsPack packer",
        ".nsp2" : "NsPack packer",
        "nsp0" : "NsPack packer",
        ".packed" : "RLPack Packer",  # first section only
        "pebundle" : "PEBundle Packer",
        "PEBundle" : "PEBundle Packer",
        "PEC2TO" : "PECompact packer",
        "PEC2" : "PECompact packer",
        "pec1" : "PECompact packer",
        "pec2" : "PECompact packer",
        "PEC2MO" : "PECompact packer",
        "PECompact2" : "PECompact packer",
        "PELOCKnt" : "PELock Protector",
        ".perplex" : "Perplex PE-Protector",
        "PESHiELD" : "PEShield Packer",
        ".petite" : "Petite Packer",
        ".pinclie" : "Added by the PIN tool",
        "ProCrypt" : "ProCrypt Packer",
        ".RLPack" : "RLPack Packer",  # second section
        ".rmnet" : "Ramnit virus marker",
        "RCryptor" : "RPCrypt Packer",
        ".RPCrypt" : "RPCrypt Packer",
        ".seau": "SeauSFX Packer",
        ".sforce3" : "StarForce Protection",
        ".spack" : "Simple Pack (by bagie)",
        ".svkp" : "SVKP packer",
        ".Themida" : "Themida",
        "Themida" : "Themida",
        ".tsuarch" : "TSULoader",
        ".tsustub" : "TSULoader",
        "PEPACK!!" : "Pepack",
        ".Upack" : "Upack packer",
        ".ByDwing" : "Upack packer",
        "UPX0" : "UPX packer",
        "UPX1" : "UPX packer",
        "UPX2" : "UPX packer",
        "UPX!" : "UPX packer",
        ".UPX0" : "UPX packer",
        ".UPX1" : "UPX packer",
        ".UPX2" : "UPX packer",
        ".vmp0" : "VMProtect packer",
        ".vmp1" : "VMProtect packer",
        ".vmp2" : "VMProtect packer",
        "VProtect" : "Vprotect Packer",
        "WinLicen" : "WinLicense (Themida) Protector",
        ".WWPACK" : "WWPACK Packer",
        ".yP" : "Y0da Protector",
        ".y0da" : "Y0da Protector",
    }
    # Sections created by standard toolchains (MSVC, MinGW/GCC, clang)
    normal_sections = [
        ".text", ".rdata", ".data", ".rsrc", ".reloc",
        ".pdata", ".idata", ".edata", ".tls", ".bss", ".CRT",
        ".xdata", ".rodata", ".gfids", ".giats", ".00cfg", ".didat",
    ]
    imphashes = {
        "25c0914e1e7dc7c3bb957d88e787a155": "Enigma VirtualBox"
    }
    resource_names = {
        "PYTHONSCRIPT": "PY2EXE binary",
        "PYTHON27.DLL": "PY2EXE binary"
    }

    def check_abnormal_section_name(self, pe):
        res = [section_name(x) for x in pe.sections if section_name(x) not in self.normal_sections]
        if len(res) > 0:
            print("[+] Abnormal section names: %s" % " ".join(res))
            return True
        else:
            return False

    def check_known_suspicious_sections(self, pe):
        names = [section_name(x) for x in pe.sections]
        res = list(filter(lambda x: x in self.know_suspicious_sections.keys(), names))
        if len(res) > 0:
            print("[+] Known malicious sections")
            for r in res:
                print("\t-%s: %s" % (r, self.know_suspicious_sections[r]))
            return True
        else:
            return False

    def check_section_entropy(self, pe, data):
        res = []
        for s in pe.sections:
            e = section_entropy(s, data)
            if e < 1 or e > 7:
                res.append([section_name(s), e])

        if len(res) > 0:
            if len(res) == 1:
                print("[+] Suspicious section's entropy: %s - %.3f" % (res[0][0], res[0][1]))
            else:
                print("[+] Suspicious entropy in the following sections:")
                for r in res:
                    print("\t- %s - %3f" % (r[0], r[1]))
            return True
        else:
            return False

    def check_imphash(self, pe):
        """Check imphash in a list of known import hashes"""
        ih = get_imphash(pe)
        if ih in self.imphashes:
            print("[+] Known suspicious import hash: %s" % (self.imphashes[ih]))
            return True
        return False

    def check_pe_size(self, pe, data):
        """Check for extra data in the PE file by comparing PE info and data size"""
        length = pe_size(pe)
        # The Authenticode signature is stored after the sections, it is not extra data
        cert = pe.data_directory(lief.PE.DataDirectory.TYPES.CERTIFICATE_TABLE)
        if cert is not None and cert.rva >= length and cert.size > 0:
            length = max(length, cert.rva + cert.size)
        if length < len(data):
            print("[+] %i extra bytes in the file" % (len(data) - length))
            return True
        else:
            return False

    def check_pe_sections(self, pe, data):
        """Search for PE headers at the beginning of sections"""
        res = []
        for section in pe.sections:
            start = section_data(section, data)[:400]
            if b"!This program cannot be run in DOS mode" in start or\
                    b"This program must be run under Win32" in start:
                res.append(section_name(section))

        if len(res) > 0:
            print("[+] PE header in sections %s" % " ".join(res))
            return True
        return False

    def check_tls(self, pe):
        """Check if there is a TLS callback"""
        callbacks = tls_callbacks(pe)
        if len(callbacks) > 0:
            if len(callbacks) == 1:
                print("[+] TLS Callback: 0x%x" % callbacks[0])
            else:
                print("[+] TLS Callbacks:")
                for r in callbacks:
                    print("\t- 0x%x" % r)
            return True
        return False

    def check_peid(self, data):
        """Check on PEid signatures"""
        peid_db = data_path("PeID.yar")
        rules = yara.compile(filepath=peid_db)
        matches = rules.match(data=data)
        if len(matches) > 0:
            print("[+] PeID packer: %s" % ", ".join([a.rule for a in matches]))
            return True
        return False

    def check_timestamp(self, pe):
        if pe.is_reproducible_build:
            # The timestamp is a hash of the content, not a date
            return False
        date = compile_time(pe)
        if (date.year < 2005) or (date > datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)):
            print("[+] Suspicious timestamp : %s" % str(date))
            return True
        return False

    def check_pe_resource(self, pe) -> bool:
        """
        Check if any resource starts with a PE header or has a suspicious name
        """
        suspicious = False
        for parents, node in iter_resources(pe):
            name = resource_node_name(node)
            if node.is_data:
                if resource_content(node).startswith(b'\x4d\x5a\x90\x00\x03\x00'):
                    print('[+] PE header in resource {}'.format('/'.join(parents + [name])))
                    suspicious = True
            elif node.has_name and name in self.resource_names:
                print("[+] Suspicious resource name: {} -> {}".format(
                    name,
                    self.resource_names[name])
                )
                suspicious = True
        return suspicious

    def check_yara(self, pe, data: bytes) -> bool:
        yara_rules = data_path("other.yar")
        if not os.path.isfile(yara_rules):
            print("Problem accessing the yara database")
            return False

        rules = yara.compile(filepath=yara_rules)
        matches = rules.match(data=data)
        if len(matches) == 0:
            return False
        if len(matches) > 0:
            print("[+] Yara matches:")
            for match in matches:
                paddr = match.strings[0].instances[0].offset
                section, vaddr = convert_physical_addr(pe, paddr)
                if section is not None and vaddr is not None:
                    print("\t- {} at {} ({} - {})".format(
                        match.rule,
                        hex(paddr),
                        section,
                        hex(vaddr)
                    ))
                else:
                    print("\t- {} at {}".format(match.rule, hex(paddr)))
        return True

    def run(self, args, pe, data):
        print("Running checks on %s:" % args.PEFILE)
        suspicious = False
        suspicious |= self.check_abnormal_section_name(pe)
        suspicious |= self.check_section_entropy(pe, data)
        suspicious |= self.check_known_suspicious_sections(pe)
        suspicious |= self.check_pe_size(pe, data)
        suspicious |= self.check_tls(pe)
        suspicious |= self.check_pe_sections(pe, data)
        suspicious |= self.check_peid(data)
        suspicious |= self.check_imphash(pe)
        suspicious |= self.check_pe_resource(pe)
        suspicious |= self.check_timestamp(pe)
        suspicious |= self.check_yara(pe, data)
        if not suspicious:
            print("Nothing suspicious found")
