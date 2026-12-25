#!/usr/bin/env python3
"""Build the freestanding x64 Stub PE and extract its embedded memory image."""
from __future__ import annotations
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLCHAIN = Path(os.environ.get(
    "LLVM_MINGW_BIN",
    str(Path.home() / ".local/tools/llvm-mingw/llvm-mingw-20261215-ucrt-ubuntu-22.04-x86_64/bin"),
))
CC = TOOLCHAIN / "x86_64-w64-mingw32-clang"

CFLAGS = [
    os.environ.get("STUB_OPT", "-O2"), "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
    "-fno-exceptions", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
    "-fno-jump-tables", "-fno-zero-initialized-in-bss",
    "-fno-ident", "-ffunction-sections", "-fdata-sections",
    "-DAES256=1", "-DCBC=0", "-DCTR=0", "-DECB=1",
    "-I", str(ROOT / "vendor"),
    "-Wall", "-Wextra", "-Wno-unused-function", "-Wno-unused-const-variable",
    "-Wno-implicit-function-declaration", "-Wno-sign-compare",
]
EXTRA = os.environ.get("STUB_EXTRA_CFLAGS", "").split()
if EXTRA:
    CFLAGS += EXTRA
X86_OPT = os.environ.get("STUB_OPT_X86", "-Os")
X64_OPT = os.environ.get("STUB_OPT_X64", "-Os")
X64_CFLAGS = [X64_OPT] + [x for x in CFLAGS[1:] if x != os.environ.get("STUB_OPT", "-O2")]
X86_CFLAGS = [X86_OPT] + [x for x in CFLAGS[1:] if x != os.environ.get("STUB_OPT", "-O2")]
SOURCES = [
    ROOT / "src/stub/stub_entry.S",
    ROOT / "src/stub/stub.c",
    ROOT / "src/stub/sha256.c",
    ROOT / "src/stub/crypto.c",
    ROOT / "src/stub/aes_gcm.c",
    ROOT / "src/stub/peb_api.c",
    ROOT / "src/stub/loader.c",
    ROOT / "src/stub/compress.c",
    ROOT / "vendor/aes.c",
    ROOT / "vendor/tweetnacl.c",
]
STUB_IMAGE_SIZE = 0x10000
ENTRY_OFFSET = 0x1000
MARKER = b"\xE9\x53\x48\x4D\x4A"


def parse_pe_sections(data: bytes):
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise SystemExit("not a PE")
    coff = e_lfanew + 4
    nsec, = struct.unpack_from("<H", data, coff + 2)
    opt_size, = struct.unpack_from("<H", data, coff + 16)
    opt = coff + 20
    magic, = struct.unpack_from("<H", data, opt)
    if magic != 0x20B:
        raise SystemExit("stub must be PE32+")
    entry, = struct.unpack_from("<I", data, opt + 16)
    image_base, = struct.unpack_from("<Q", data, opt + 24)
    sec_align, = struct.unpack_from("<I", data, opt + 32)
    file_align, = struct.unpack_from("<I", data, opt + 36)
    size_of_image, = struct.unpack_from("<I", data, opt + 56)
    size_of_headers, = struct.unpack_from("<I", data, opt + 60)
    reloc_rva, reloc_size = struct.unpack_from("<II", data, opt + 112 + 5 * 8)
    sec_off = opt + opt_size
    sections = []
    for i in range(nsec):
        o = sec_off + i * 40
        name = data[o : o + 8].rstrip(b"\x00").decode("ascii", "replace")
        vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", data, o + 8)
        sections.append(dict(name=name, vsize=vsize, vaddr=vaddr, rsize=rsize, roff=roff))
    return dict(
        entry=entry, image_base=image_base, sec_align=sec_align,
        file_align=file_align, size_of_image=size_of_image,
        size_of_headers=size_of_headers, sections=sections,
        reloc_rva=reloc_rva, reloc_size=reloc_size, opt=opt, opt_size=opt_size,
    )


def build_x64() -> int:
    objdir = ROOT / "build/stub/obj"
    objdir.mkdir(parents=True, exist_ok=True)
    objs = []
    for src in SOURCES:
        obj = objdir / (src.stem + ".o")
        cmd = [str(CC), *X64_CFLAGS, "-c", str(src), "-o", str(obj)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            sys.stderr.write(r.stdout + r.stderr)
            raise SystemExit(f"compile failed: {src}")
        objs.append(obj)
    builtins = sorted(TOOLCHAIN.parent.glob("lib/clang/*/lib/windows/libclang_rt.builtins-x86_64.a"))
    if not builtins:
        raise SystemExit("libclang_rt.builtins-x86_64.a not found (needed for __chkstk_ms)")
    stub_exe = ROOT / "build/stub/stub.exe"
    link = [
        str(CC), "-nostdlib", "-Wl,--entry=stub_entry", "-Wl,--subsystem,console",
        "-Wl,--image-base=0x140000000", "-Wl,--no-insert-timestamp", "-Wl,--gc-sections",
        "-o", str(stub_exe), *[str(o) for o in objs], str(builtins[0]),
    ]
    r = subprocess.run(link, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit("link failed")
    data = stub_exe.read_bytes()
    pe = parse_pe_sections(data)
    if pe["entry"] != ENTRY_OFFSET:
        raise SystemExit(f"unexpected stub entry RVA {pe['entry']:#x}")
    if pe["size_of_image"] > STUB_IMAGE_SIZE:
        raise SystemExit(f"stub image too large: {pe['size_of_image']:#x} > {STUB_IMAGE_SIZE:#x}")
    if pe["reloc_size"] != 0 or pe["reloc_rva"] != 0:
        raise SystemExit(f"stub has relocations: rva={pe['reloc_rva']:#x} size={pe['reloc_size']:#x}")
    image = bytearray(STUB_IMAGE_SIZE)
    hs = min(pe["size_of_headers"], STUB_IMAGE_SIZE)
    image[:hs] = data[:hs]
    for sec in pe["sections"]:
        if sec["vaddr"] + sec["rsize"] > STUB_IMAGE_SIZE:
            raise SystemExit(f"section {sec['name']} outside stub image")
        image[sec["vaddr"] : sec["vaddr"] + sec["rsize"]] = data[
            sec["roff"] : sec["roff"] + sec["rsize"]
        ]
    # Verify the bootstrap computes metadata = stub_base + 0x10000 without
    # hard-coded assumptions about later layout changes.
    if bytes(image[ENTRY_OFFSET:ENTRY_OFFSET + 2]) != b"\x50\x51":
        raise SystemExit("unexpected stub entry prologue")
    if bytes(image[ENTRY_OFFSET + 2:ENTRY_OFFSET + 5]) != b"\x48\x8d\x0d":
        raise SystemExit("unexpected metadata LEA encoding")
    disp = struct.unpack_from("<i", image, ENTRY_OFFSET + 5)[0]
    if ENTRY_OFFSET + 9 + disp != 0x10000:
        raise SystemExit("metadata LEA does not target stub_base+0x10000")
    idx = bytes(image).find(MARKER)
    if idx < 0 or bytes(image).find(MARKER, idx + 1) >= 0:
        raise SystemExit("tail jump marker not found uniquely")
    tail_jump_rva = idx
    out_image = ROOT / "build/stub/stub_image.bin"
    out_image.write_bytes(image)
    layout = dict(
        entry_offset=ENTRY_OFFSET,
        metadata_offset=0x10000,
        stub_size=STUB_IMAGE_SIZE,
        metadata_delta=0xF000,
        tail_jump_rva=tail_jump_rva,
        stub_entry_code_off=pe["entry"],
        size_of_image=pe["size_of_image"],
        sections=pe["sections"],
        stub_exe_size=len(data),
    )
    (ROOT / "build/stub/stub_layout.json").write_text(json.dumps(layout, indent=2), encoding="utf-8")
    print(f"stub built: size_of_image={pe['size_of_image']:#x}, tail_jump_rva={tail_jump_rva:#x}")
    print(f"stub image: {out_image}")
    return 0



X86_CC = TOOLCHAIN / "i686-w64-mingw32-clang"
X86_IMAGE_BASE = 0x10000000
X86_META_MAGIC = 0x4D455441
X86_SOURCES = [
    ROOT / "src/stub/stub_entry_x86.S",
    ROOT / "src/stub/stub.c",
    ROOT / "src/stub/sha256.c",
    ROOT / "src/stub/crypto.c",
    ROOT / "src/stub/aes_gcm.c",
    ROOT / "src/stub/peb_api.c",
    ROOT / "src/stub/loader.c",
    ROOT / "src/stub/compress.c",
    ROOT / "vendor/aes.c",
    ROOT / "vendor/tweetnacl.c",
]


def parse_pe_sections_x86(data: bytes):
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise SystemExit("not a PE")
    coff = e_lfanew + 4
    nsec, = struct.unpack_from("<H", data, coff + 2)
    opt_size, = struct.unpack_from("<H", data, coff + 16)
    opt = coff + 20
    magic, = struct.unpack_from("<H", data, opt)
    if magic != 0x10B:
        raise SystemExit("x86 stub must be PE32")
    entry, = struct.unpack_from("<I", data, opt + 16)
    image_base, = struct.unpack_from("<I", data, opt + 28)
    sec_align, = struct.unpack_from("<I", data, opt + 32)
    file_align, = struct.unpack_from("<I", data, opt + 36)
    size_of_image, = struct.unpack_from("<I", data, opt + 56)
    size_of_headers, = struct.unpack_from("<I", data, opt + 60)
    reloc_rva, reloc_size = struct.unpack_from("<II", data, opt + 96 + 5 * 8)
    sec_off = opt + opt_size
    sections = []
    for i in range(nsec):
        o = sec_off + i * 40
        name = data[o:o + 8].rstrip(b"\x00").decode("ascii", "replace")
        vsize, vaddr, rsize, roff = struct.unpack_from("<IIII", data, o + 8)
        sections.append(dict(name=name, vsize=vsize, vaddr=vaddr, rsize=rsize, roff=roff))
    return dict(entry=entry, image_base=image_base, sec_align=sec_align,
                file_align=file_align, size_of_image=size_of_image,
                size_of_headers=size_of_headers, sections=sections,
                reloc_rva=reloc_rva, reloc_size=reloc_size, opt=opt, opt_size=opt_size)


def build_x86() -> int:
    objdir = ROOT / "build/stub/x86obj"
    objdir.mkdir(parents=True, exist_ok=True)
    objs = []
    for src in X86_SOURCES:
        obj = objdir / (src.stem + ".o")
        cmd = [str(X86_CC), *X86_CFLAGS, "-c", str(src), "-o", str(obj)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            sys.stderr.write(r.stdout + r.stderr)
            raise SystemExit(f"x86 compile failed: {src}")
        objs.append(obj)
    builtins = sorted(TOOLCHAIN.parent.glob("lib/clang/*/lib/windows/libclang_rt.builtins-i386.a"))
    if not builtins:
        raise SystemExit("libclang_rt.builtins-i386.a not found")
    stub_exe = ROOT / "build/stub/stub_x86.exe"
    link = [
        str(X86_CC), "-nostdlib", "-Wl,--entry=_stub_entry", "-Wl,--subsystem,console",
        "-Wl,--image-base=0x10000000", "-Wl,--dynamicbase", "-Wl,--no-insert-timestamp",
        "-Wl,--gc-sections", "-o", str(stub_exe), *[str(o) for o in objs], str(builtins[0]),
    ]
    r = subprocess.run(link, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit("x86 link failed")
    data = stub_exe.read_bytes()
    pe = parse_pe_sections_x86(data)
    if pe["entry"] != ENTRY_OFFSET:
        raise SystemExit(f"unexpected x86 stub entry RVA {pe['entry']:#x}")
    if pe["size_of_image"] > STUB_IMAGE_SIZE:
        raise SystemExit(f"x86 stub image too large: {pe['size_of_image']:#x}")
    image = bytearray(STUB_IMAGE_SIZE)
    hs = min(pe["size_of_headers"], STUB_IMAGE_SIZE)
    image[:hs] = data[:hs]
    for sec in pe["sections"]:
        if sec["vaddr"] + sec["rsize"] > STUB_IMAGE_SIZE:
            raise SystemExit(f"x86 section {sec['name']} outside stub image")
        image[sec["vaddr"]:sec["vaddr"] + sec["rsize"]] = data[
            sec["roff"]:sec["roff"] + sec["rsize"]]
    if bytes(image[ENTRY_OFFSET:ENTRY_OFFSET + 2]) != b"\x60\x9c":
        raise SystemExit("unexpected x86 stub entry prologue")
    magic = struct.pack("<I", X86_META_MAGIC)
    if image.count(magic) != 1:
        raise SystemExit("x86 metadata magic not unique")
    magic_rva = image.find(magic)
    idx = bytes(image).find(MARKER)
    if idx < 0 or bytes(image).find(MARKER, idx + 1) >= 0:
        raise SystemExit("x86 tail jump marker not found uniquely")
    tail_jump_rva = idx
    # Parse the PE32 relocation directory (HIGHLOW entries only).
    if not pe["reloc_rva"] or not pe["reloc_size"]:
        raise SystemExit("x86 stub has no relocations")
    rel_file_off = None
    for sec in pe["sections"]:
        if sec["vaddr"] <= pe["reloc_rva"] < sec["vaddr"] + max(sec["vsize"], sec["rsize"]):
            rel_file_off = sec["roff"] + (pe["reloc_rva"] - sec["vaddr"])
            break
    if rel_file_off is None:
        raise SystemExit("x86 reloc directory not mapped")
    rel = data[rel_file_off:rel_file_off + pe["reloc_size"]]
    rv = []
    pos = 0
    while pos + 8 <= len(rel):
        page, block = struct.unpack_from("<II", rel, pos)
        if block < 8 or pos + block > len(rel):
            raise SystemExit("bad x86 relocation block")
        for off in range(8, block, 2):
            ent, = struct.unpack_from("<H", rel, pos + off)
            typ, ofs = ent >> 12, ent & 0xFFF
            if typ == 0:
                continue
            if typ != 3:
                raise SystemExit(f"unsupported x86 stub relocation type {typ}")
            rv.append(page + ofs)
        pos += block
    if not rv:
        raise SystemExit("x86 stub relocation list is empty")
    for rva in rv:
        if rva + 4 > STUB_IMAGE_SIZE:
            raise SystemExit("x86 relocation outside stub image")
    out_image = ROOT / "build/stub/stub_image_x86.bin"
    out_image.write_bytes(image)
    relocs_path = ROOT / "build/stub/stub_x86_relocs.bin"
    relocs_path.write_bytes(struct.pack("<I", len(rv)) + b"".join(struct.pack("<I", x) for x in rv))
    layout = dict(
        entry_offset=ENTRY_OFFSET,
        metadata_offset=0x10000,
        stub_size=STUB_IMAGE_SIZE,
        metadata_delta=0xF000,
        tail_jump_rva=tail_jump_rva,
        stub_entry_code_off=pe["entry"],
        size_of_image=pe["size_of_image"],
        sections=pe["sections"],
        stub_exe_size=len(data),
        link_image_base=X86_IMAGE_BASE,
        meta_magic=X86_META_MAGIC,
        meta_ptr_rva=magic_rva,
        reloc_count=len(rv),
    )
    (ROOT / "build/stub/stub_layout_x86.json").write_text(json.dumps(layout, indent=2), encoding="utf-8")
    print(f"x86 stub built: size_of_image={pe['size_of_image']:#x}, tail_jump_rva={tail_jump_rva:#x}, relocs={len(rv)}")
    print(f"x86 stub image: {out_image}")
    return 0


def main() -> int:
    rc = build_x64()
    if rc:
        return rc
    return build_x86()


if __name__ == "__main__":
    sys.exit(main())
