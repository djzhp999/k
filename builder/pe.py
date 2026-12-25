"""Minimal PE64 parser and in-place shell-section builder (M0)."""
from __future__ import annotations
import struct
from dataclasses import dataclass
from typing import List, Tuple

PE_FILE_MACHINE_AMD64 = 0x8664
PE_FILE_MACHINE_I386 = 0x14C
PE32PLUS_MAGIC = 0x20B
PE32_MAGIC = 0x10B


def align_up(x: int, a: int) -> int:
    if a <= 0:
        raise ValueError("bad alignment")
    return (x + a - 1) // a * a


@dataclass
class Section:
    name: str
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_offset: int
    characteristics: int


@dataclass
class PEInfo:
    data: bytes
    e_lfanew: int
    coff: int
    opt: int
    opt_size: int
    machine: int
    characteristics: int
    num_sections: int
    entry_rva: int
    image_base: int
    section_alignment: int
    file_alignment: int
    size_of_image: int
    size_of_headers: int
    checksum: int
    subsystem: int
    dll_characteristics: int
    data_dirs: List[Tuple[int, int]]
    sections: List[Section]
    x64: bool

    @property
    def section_table_offset(self) -> int:
        return self.opt + self.opt_size

    def original_oep(self) -> int:
        return self.entry_rva

    def datadir(self, index: int) -> Tuple[int, int]:
        if index < len(self.data_dirs):
            return self.data_dirs[index]
        return (0, 0)

    @property
    def data_dir_offset(self) -> int:
        return self.opt + (112 if self.x64 else 96)

    def relocs_stripped(self) -> bool:
        return bool(self.characteristics & 0x0001)


def parse_pe(data: bytes) -> PEInfo:
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not an MZ file")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("not a PE file")
    coff = e_lfanew + 4
    machine, nsec, timestamp, psym, nsym, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff
    )
    opt = coff + 20
    if opt + opt_size > len(data):
        raise ValueError("truncated optional header")
    magic = struct.unpack_from("<H", data, opt)[0]
    x64 = magic == PE32PLUS_MAGIC
    if not x64 and magic != PE32_MAGIC:
        raise ValueError("only PE32 (x86) or PE32+ (x64) images are supported")
    entry = struct.unpack_from("<I", data, opt + 16)[0]
    if x64:
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    else:
        image_base = struct.unpack_from("<I", data, opt + 28)[0]
    sec_align = struct.unpack_from("<I", data, opt + 32)[0]
    file_align = struct.unpack_from("<I", data, opt + 36)[0]
    size_image = struct.unpack_from("<I", data, opt + 56)[0]
    size_headers = struct.unpack_from("<I", data, opt + 60)[0]
    checksum = struct.unpack_from("<I", data, opt + 64)[0]
    subsystem = struct.unpack_from("<H", data, opt + 68)[0]
    dll_chars = struct.unpack_from("<H", data, opt + 70)[0]
    num_dirs_off = 108 if x64 else 92
    dirs_off = 112 if x64 else 96
    num_dirs = struct.unpack_from("<I", data, opt + num_dirs_off)[0]
    dirs: List[Tuple[int, int]] = []
    for i in range(16):
        if i < num_dirs:
            dirs.append(struct.unpack_from("<II", data, opt + dirs_off + i * 8))
        else:
            dirs.append((0, 0))
    sec_table = opt + opt_size
    if sec_table + nsec * 40 > len(data):
        raise ValueError("truncated section table")
    sections: List[Section] = []
    for i in range(nsec):
        o = sec_table + i * 40
        name = data[o : o + 8].rstrip(b"\x00").decode("ascii", "replace")
        vsize, vaddr, rsize, roff, prel, plinenum, nrel, nlin, chars = struct.unpack_from(
            "<IIIIIIHHI", data, o + 8
        )
        sections.append(Section(name, vsize, vaddr, rsize, roff, chars))
    return PEInfo(
        data=data, e_lfanew=e_lfanew, coff=coff, opt=opt, opt_size=opt_size,
        machine=machine, characteristics=characteristics, num_sections=nsec,
        entry_rva=entry, image_base=image_base, section_alignment=sec_align,
        file_alignment=file_align, size_of_image=size_image,
        size_of_headers=size_headers, checksum=checksum, subsystem=subsystem,
        dll_characteristics=dll_chars, data_dirs=dirs, sections=sections, x64=x64,
    )


def check_m0_supported(pe: PEInfo, allow_overlay: bool = False) -> None:
    d = pe.data
    if pe.x64:
        if pe.machine != PE_FILE_MACHINE_AMD64:
            raise ValueError(f"PE32+ image is not AMD64 (machine {pe.machine:#x})")
    else:
        if pe.machine != PE_FILE_MACHINE_I386:
            raise ValueError(f"PE32 image is not x86 (machine {pe.machine:#x})")
    if pe.characteristics & 0x2000:
        raise ValueError("E_DLL_UNSUPPORTED: M0 supports EXE only (DLL entry/reason dispatch not implemented)")
    if pe.size_of_headers > len(d) or pe.size_of_headers < pe.opt:
        raise ValueError("bad SizeOfHeaders")
    if pe.section_alignment < pe.file_alignment or pe.file_alignment == 0:
        raise ValueError("bad alignment values")
    # TLS is validated by the M1b packer; M0/M1a reject it there.
    cert = pe.datadir(4)
    if cert != (0, 0):
        raise ValueError("E_CERT_UNSUPPORTED: certificate table present (M0)")
    if pe.coff and struct.unpack_from("<I", d, pe.coff + 8)[0] != 0:
        raise ValueError("E_SYMTAB_UNSUPPORTED: COFF symbol table present")
    # Overlay check.
    end = pe.size_of_headers
    for s in pe.sections:
        if s.raw_size:
            end = max(end, s.raw_offset + s.raw_size)
    if len(d) > end and not allow_overlay:
        trailing = d[end:]
        if any(b != 0 for b in trailing):
            raise ValueError("E_OVERLAY_UNSUPPORTED: overlay data present (M0)")
    # Check basic overlap of original raw sections with headers.
    for s in pe.sections:
        if s.raw_size and s.raw_offset < pe.size_of_headers:
            raise ValueError("section raw data overlaps headers")
    # Existing data directories must stay in original image; the shell section is
    # placed strictly after original SizeOfImage.
    if pe.size_of_image == 0:
        raise ValueError("bad SizeOfImage")


def section_data_end(pe: PEInfo) -> int:
    end = pe.size_of_headers
    for s in pe.sections:
        if s.raw_size:
            end = max(end, s.raw_offset + s.raw_size)
    return end


def new_section_rva(pe: PEInfo) -> int:
    # Ensure strictly beyond original SizeOfImage and every section.
    end = pe.size_of_image
    for s in pe.sections:
        end = max(end, align_up(s.virtual_address + max(s.virtual_size, s.raw_size), pe.section_alignment))
    return align_up(end, pe.section_alignment)


def _rva_to_raw(pe: PEInfo, rva: int) -> int | None:
    for s in pe.sections:
        span = max(s.virtual_size, s.raw_size)
        if s.raw_size and s.virtual_address <= rva < s.virtual_address + span:
            return s.raw_offset + (rva - s.virtual_address)
    return None


def _shift_pointer_fields(new_file: bytearray, pe: PEInfo, delta: int) -> None:
    """Update file-offset fields that are not covered by the simple section shift."""
    if delta == 0:
        return
    # Section-header COFF file offsets.
    for i in range(pe.num_sections):
        off = pe.section_table_offset + i * 40
        for field in (24, 28):  # PointerToRelocations / PointerToLinenumbers
            ptr = struct.unpack_from("<I", new_file, off + field)[0]
            if ptr:
                struct.pack_into("<I", new_file, off + field, ptr + delta)
    # IMAGE_DEBUG_DIRECTORY.PointerToRawData entries.
    debug_rva, debug_size = pe.datadir(6)
    if debug_rva and debug_size:
        raw = _rva_to_raw(pe, debug_rva)
        if raw is not None and debug_size % 28 == 0:
            for i in range(debug_size // 28):
                entry = raw + delta + i * 28
                ptr = struct.unpack_from("<I", new_file, entry + 24)[0]
                if ptr:
                    struct.pack_into("<I", new_file, entry + 24, ptr + delta)


def build_packed_pe(pe: PEInfo, shell_data: bytes, entry_offset: int) -> bytes:
    """Append a .shl section containing shell_data and retarget the entry point.

    The rest of the PE layout (headers, original sections, imports, relocs,
    resources, exceptions) is preserved. Header growth is handled by shifting
    raw data. The caller must have called check_m0_supported().
    """
    if not shell_data:
        raise ValueError("empty shell data")
    d = bytearray(pe.data)
    nsec = pe.num_sections
    file_align = pe.file_alignment
    sec_align = pe.section_alignment
    old_headers = pe.size_of_headers
    sec_table = pe.section_table_offset
    old_header_end = sec_table + nsec * 40
    new_header_end = old_header_end + 40
    new_headers = align_up(max(old_headers, new_header_end), file_align)
    delta = new_headers - old_headers

    rva = new_section_rva(pe)
    vsize = len(shell_data)
    raw_size = align_up(vsize, file_align)
    new_size_image = align_up(rva + vsize, sec_align)
    if rva + vsize > 0xFFFFFFFF or new_size_image > 0x80000000:
        raise ValueError("packed image too large")

    # Build header region and shifted tail.
    header = bytearray(d[:old_headers])
    if delta:
        header.extend(b"\x00" * delta)
    tail = bytearray(d[old_headers:])

    # Rewrite original section raw pointers (if a section has raw data).
    for i in range(nsec):
        off = sec_table + i * 40
        ptr = struct.unpack_from("<I", header, off + 20)[0]
        if ptr != 0:
            struct.pack_into("<I", header, off + 20, ptr + delta)

    # New file = shifted header + shifted tail.
    new_file = header + tail
    _shift_pointer_fields(new_file, pe, delta)
    new_raw = align_up(len(new_file), file_align)
    if new_raw > len(new_file):
        new_file.extend(b"\x00" * (new_raw - len(new_file)))
    new_file.extend(shell_data)
    if len(new_file) < new_raw + raw_size:
        new_file.extend(b"\x00" * (new_raw + raw_size - len(new_file)))

    # Header field updates.
    struct.pack_into("<H", new_file, pe.coff + 2, nsec + 1)
    struct.pack_into("<I", new_file, pe.opt + 16, rva + entry_offset)
    struct.pack_into("<I", new_file, pe.opt + 56, new_size_image)
    struct.pack_into("<I", new_file, pe.opt + 60, new_headers)
    struct.pack_into("<I", new_file, pe.opt + 64, 0)  # checksum invalidated

    # New section header.
    ns = old_header_end
    name = b".shl\x00\x00\x00\x00"
    new_file[ns : ns + 8] = name
    struct.pack_into("<IIII", new_file, ns + 8, vsize, rva, raw_size, new_raw)
    struct.pack_into("<II", new_file, ns + 24, 0, 0)  # relocs, linenumbers
    struct.pack_into("<HH", new_file, ns + 32, 0, 0)
    struct.pack_into("<I", new_file, ns + 36, 0x60000060)  # CODE|INIT_DATA|RX
    return bytes(new_file)
