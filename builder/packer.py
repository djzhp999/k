#!/usr/bin/env python3
"""M0 packer CLI: add .shl (stub image + signed metadata), redirect entry."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from builder.lzss import compress as lzss_compress

from .pe import parse_pe, check_m0_supported, new_section_rva, build_packed_pe
from . import metadata as md

ROOT = Path(__file__).resolve().parents[1]


def load_stub(arch_x64: bool):
    if arch_x64:
        img_path = ROOT / "build/stub/stub_image.bin"
        layout_path = ROOT / "build/stub/stub_layout.json"
        relocs = []
    else:
        img_path = ROOT / "build/stub/stub_image_x86.bin"
        layout_path = ROOT / "build/stub/stub_layout_x86.json"
        rel_path = ROOT / "build/stub/stub_x86_relocs.bin"
        if not rel_path.exists():
            raise SystemExit("x86 stub relocations not built; run tools/build_stub.py first")
        rb = rel_path.read_bytes()
        if len(rb) < 4:
            raise SystemExit("bad x86 relocation file")
        count = struct.unpack_from("<I", rb, 0)[0]
        if len(rb) != 4 + count * 4:
            raise SystemExit("bad x86 relocation file size")
        relocs = list(struct.unpack_from("<%dI" % count, rb, 4)) if count else []
    if not img_path.exists() or not layout_path.exists():
        raise SystemExit("stub not built; run tools/build_stub.py first")
    layout = json.loads(layout_path.read_text())
    img = bytearray(img_path.read_bytes())
    return img, layout, relocs


def apply_stub_relocations(stub_img: bytearray, layout: dict, pe, rva: int, relocs: list[int]) -> None:
    if not relocs:
        return
    link_base = int(layout["link_image_base"])
    delta = (pe.image_base + rva - link_base) & 0xFFFFFFFF
    for rel in relocs:
        if rel + 4 > len(stub_img):
            raise ValueError("stub relocation outside image")
        val = struct.unpack_from("<I", stub_img, rel)[0]
        struct.pack_into("<I", stub_img, rel, (val + delta) & 0xFFFFFFFF)
    magic = struct.pack("<I", int(layout["meta_magic"]))
    if stub_img.count(magic) != 1:
        raise ValueError("x86 metadata magic not unique")
    meta_va = (pe.image_base + rva + 0x10000) & 0xFFFFFFFF
    off = stub_img.find(magic)
    struct.pack_into("<I", stub_img, off, meta_va)


def _primary_section(pe):
    target = None
    for s in pe.sections:
        span = max(s.virtual_size, s.raw_size)
        if s.virtual_address <= pe.entry_rva < s.virtual_address + span:
            target = s
            break
    if target is None:
        raise ValueError("E_M1: OEP not inside a section")
    return target


def _prepare_m1a(pe, keys):
    """Encrypt the section containing the OEP; restriction: no relocations, and
    the section must not contain loader-consumed data directories."""
    if pe.datadir(5) != (0, 0):
        raise ValueError("E_M1_RELOC_UNSUPPORTED: M1a requires no base relocation directory")
    target = _primary_section(pe)
    span = max(target.virtual_size, target.raw_size)
    for idx in (1, 3, 5, 9, 10, 11, 12, 13):
        rva, size = pe.datadir(idx)
        if rva or size:
            if target.virtual_address <= rva < target.virtual_address + span:
                raise ValueError(f"E_M1_SECTION_IN_USE: loader data directory {idx} is inside the encrypted section")
    n = min(target.virtual_size, target.raw_size) if target.virtual_size else target.raw_size
    if n == 0:
        raise ValueError("E_M1: empty primary section")
    if pe.entry_rva - target.virtual_address >= n:
        raise ValueError("E_M1: OEP lies outside section raw payload")
    plain = bytes(pe.data[target.raw_offset:target.raw_offset + n])
    if len(plain) != n:
        raise ValueError("E_M1: truncated section raw data")
    pek = os.urandom(32)
    salt = os.urandom(32)
    nonce = os.urandom(12)
    blob = AESGCM(pek).encrypt(nonce, plain, None)
    ciphertext, tag = blob[:-16], blob[-16:]
    assert len(ciphertext) == n
    data = bytearray(pe.data)
    data[target.raw_offset:target.raw_offset + n] = ciphertext
    pe.data = data
    payload = dict(rva=target.virtual_address, size=n, cipher=1, nonce=nonce, tag=tag)
    return pe, payload, pek, salt


def _prepare_m1b(pe, keys):
    """Full-section protection: loyalty to the field layout, no exceptions yet."""
    if pe.datadir(3) != (0, 0):
        raise ValueError("E_M1_EXCEPTION_UNSUPPORTED: exception directory is not supported in M1b")
    if pe.datadir(10) != (0, 0):
        raise ValueError("E_M1_LOADCFG_UNSUPPORTED: LoadConfig directory is not supported in M1b")
    if pe.datadir(14) != (0, 0):
        raise ValueError("E_M1_CLR_UNSUPPORTED: CLR directory is not supported in M1b")
    data = bytearray(pe.data)
    chunks = []
    for sec in pe.sections:
        n = min(sec.virtual_size, sec.raw_size) if sec.virtual_size else sec.raw_size
        if n:
            chunks.append(bytes(data[sec.raw_offset:sec.raw_offset + n]))
    plain = b"".join(chunks)
    if not plain:
        raise ValueError("E_M1b: empty payload")
    pek = os.urandom(32)
    salt = os.urandom(32)
    nonce = os.urandom(12)
    compressed = lzss_compress(plain)
    reserved = 1
    if compressed is not None:
        plain_for_enc = compressed
        reserved |= 2
    else:
        plain_for_enc = plain
    blob = AESGCM(pek).encrypt(nonce, plain_for_enc, None)
    ct, tag = blob[:-16], blob[-16:]
    # Zero original section raw data; the loader will map zeros and Stub will
    # restore the real contents from the encrypted payload blob.
    for sec in pe.sections:
        if sec.raw_size:
            data[sec.raw_offset:sec.raw_offset + sec.raw_size] = b"\x00" * sec.raw_size
    # Remove loader-facing tables; Stub restores the original header after payload restore.
    for idx in (1, 3, 5, 11, 12):
        struct.pack_into("<II", data, pe.data_dir_offset + idx * 8, 0, 0)
    pe.data = data
    payload = dict(rva=1, size=len(ct), cipher=1, nonce=nonce, tag=tag, reserved=reserved)
    return pe, payload, pek, salt, ct


def pack_file(in_path: Path, out_path: Path, keys_dir: Path | None = None, mode: str = "m0") -> dict:
    data = in_path.read_bytes()
    pe = parse_pe(data)
    check_m0_supported(pe)
    if not pe.x64:
        # The x86 Stub is relocated by the Builder to the input's preferred
        # ImageBase and is not Loader-relocatable. Force the preferred base.
        d = bytearray(pe.data)
        dll = struct.unpack_from("<H", d, pe.opt + 70)[0] & ~0x40
        struct.pack_into("<H", d, pe.opt + 70, dll)
        struct.pack_into("<II", d, pe.data_dir_offset + 5 * 8, 0, 0)
        pe.data = d
    if any(s.name == ".shl" for s in pe.sections):
        raise ValueError("input already contains .shl (refusing double pack)")
    stub_img, layout, relocs = load_stub(pe.x64)
    if len(stub_img) != int(layout["stub_size"]):
        raise ValueError("stub image size mismatch")
    rva = new_section_rva(pe)
    apply_stub_relocations(stub_img, layout, pe, rva, relocs)
    tail_rva = int(layout["tail_jump_rva"])
    # Builder-patched direct rel32 from the tail jump to the original OEP.
    disp = pe.entry_rva - (rva + tail_rva + 5)
    if not (-0x80000000 <= disp <= 0x7FFFFFFF):
        raise ValueError("OEP jump out of rel32 range")
    if stub_img[tail_rva] != 0xE9:
        raise ValueError("tail jump marker mismatch")
    struct.pack_into("<i", stub_img, tail_rva + 1, disp)
    stub_hash = hashlib.sha256(bytes(stub_img)).digest()
    keys = md.load_keys(keys_dir) if keys_dir else md.load_keys()
    payload_override = None
    pek_override = None
    salt_override = None
    blob = None
    meta = None
    if mode == "m1a":
        pe, payload_override, pek_override, salt_override = _prepare_m1a(pe, keys)
    elif mode == "m1b":
        pe, payload_override, pek_override, salt_override, blob = _prepare_m1b(pe, keys)
        # First pass determines metadata size; payload blob is placed right after
        # metadata in the shell section. The second pass signs the final fields.
        meta1 = md.build_metadata(pe, layout, stub_hash, rva, keys=keys,
                                  payload_override=payload_override,
                                  pek_override=pek_override, salt_override=salt_override)
        blob_offset = ((0x10000 + len(meta1) + 15) // 16) * 16
        payload_override = dict(payload_override)
        payload_override["rva"] = rva + blob_offset
        meta = md.build_metadata(pe, layout, stub_hash, rva, keys=keys,
                                 payload_override=payload_override,
                                 pek_override=pek_override, salt_override=salt_override)
        if len(meta) != len(meta1):
            raise ValueError("E_M1b: metadata size changed between passes")
    elif mode != "m0":
        raise ValueError(f"unsupported payload mode: {mode}")
    if meta is None:
        meta = md.build_metadata(pe, layout, stub_hash, rva, keys=keys,
                                 payload_override=payload_override,
                                 pek_override=pek_override,
                                 salt_override=salt_override)
    check = md.verify_metadata_for_test(meta, keys=keys)
    if check["stub_rva"] != rva or check["stub_hash"] != stub_hash:
        raise ValueError("metadata/stub consistency check failed")
    if blob is not None:
        blob_offset = ((0x10000 + len(meta) + 15) // 16) * 16
        shell_data = bytes(stub_img) + meta + b"\x00" * (blob_offset - (0x10000 + len(meta))) + blob
    else:
        shell_data = bytes(stub_img) + meta
    packed = build_packed_pe(pe, shell_data, int(layout["entry_offset"]))
    # Re-parse the output as a basic structural sanity check.
    out_pe = parse_pe(packed)
    new = out_pe.sections[-1]
    if out_pe.entry_rva != rva + int(layout["entry_offset"]):
        raise ValueError("entry patch failed")
    if new.name != ".shl" or not (new.characteristics & 0x60000000):
        raise ValueError("new section mismatch")
    out_path.write_bytes(packed)
    report = dict(
        input=str(in_path), output=str(out_path), original_entry=pe.entry_rva,
        new_section_rva=rva, new_entry=out_pe.entry_rva, new_section_raw=new.raw_offset,
        shell_size=len(shell_data), metadata_size=len(meta), size_of_image=out_pe.size_of_image,
        stub_hash=stub_hash.hex(), content_hash=check["content_hash"].hex(),
        signature=check["signature"].hex(), metadata_tlv_count=check["count"],
    )
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="M0 shell packer")
    ap.add_argument("input")
    ap.add_argument("output")
    ap.add_argument("--keys-dir", type=Path, default=None)
    ap.add_argument("--report", type=Path, default=None)
    ap.add_argument("--mode", choices=["m0", "m1a", "m1b"], default="m0",
                    help="m0=plaintext baseline; m1a=encrypt OEP section; m1b=full payload blob + IAT/reloc restore")
    args = ap.parse_args(argv)
    try:
        rep = pack_file(Path(args.input), Path(args.output), args.keys_dir, mode=args.mode)
    except Exception as e:
        print(f"pack failed: {e}", file=sys.stderr)
        return 2
    if args.report:
        args.report.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
