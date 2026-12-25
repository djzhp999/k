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


def main() -> int:
    objdir = ROOT / "build/stub/obj"
    objdir.mkdir(parents=True, exist_ok=True)
    objs = []
    for src in SOURCES:
        obj = objdir / (src.stem + ".o")
        cmd = [str(CC), *CFLAGS, "-c", str(src), "-o", str(obj)]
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


if __name__ == "__main__":
    sys.exit(main())
