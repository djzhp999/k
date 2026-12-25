#!/usr/bin/env python3
"""M0 packer CLI: add .shl (stub image + signed metadata), redirect entry."""
from __future__ import annotations
import argparse
import dataclasses
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from builder.lzss import compress as lzss_compress

from .pe import (parse_pe, check_m0_supported, new_section_rva, build_packed_pe,
                 section_data_end)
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
    return off


def build_x86_outer_reloc_table(stub_img: bytearray, relocs: list[int], magic_off: int,
                                rva: int, table_offset: int = 0xF000) -> tuple[int, int]:
    """Build an outer IMAGE_BASE_RELOCATION table for the x86 Stub image."""
    positions = sorted(set(int(x) for x in relocs) | {int(magic_off)})
    blocks: dict[int, list[int]] = {}
    for pos in positions:
        if pos < 0 or pos + 4 > len(stub_img):
            raise ValueError("x86 stub relocation outside image")
        va = rva + pos
        page = va & ~0xFFF
        blocks.setdefault(page, []).append(va & 0xFFF)
    table = bytearray()
    for page in sorted(blocks):
        offs = sorted(set(blocks[page]))
        size = (8 + 2 * len(offs) + 3) & ~3
        table += struct.pack("<II", page, size)
        for off in offs:
            table += struct.pack("<H", 0x3000 | off)
        table += b"\x00" * (size - 8 - 2 * len(offs))
    if table_offset + len(table) > len(stub_img):
        raise ValueError("x86 outer reloc table does not fit in stub padding")
    stub_img[table_offset:table_offset + len(table)] = table
    return rva + table_offset, len(table)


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


def _rva_to_raw(pe, rva):
    for sec in pe.sections:
        span = max(sec.virtual_size, sec.raw_size)
        if sec.raw_size and sec.virtual_address <= rva < sec.virtual_address + span:
            return sec.raw_offset + (rva - sec.virtual_address)
    return None


def _parse_tls(pe):
    rva, size = pe.datadir(9)
    if not rva and not size:
        return None
    if not rva or size < (40 if pe.x64 else 24):
        raise ValueError("E_TLS_UNSUPPORTED: malformed TLS directory")
    off = _rva_to_raw(pe, rva)
    if off is None:
        raise ValueError("E_TLS_UNSUPPORTED: TLS directory not in a section")
    data = pe.data
    if pe.x64:
        start, end, index, callbacks, zero_fill, _chars = struct.unpack_from("<QQQQII", data, off)
        step = 8
    else:
        start, end, index, callbacks, zero_fill, _chars = struct.unpack_from("<IIIIII", data, off)
        step = 4
    if end < start or end - start != 0 or zero_fill != 0:
        raise ValueError("E_TLS_UNSUPPORTED: TLS raw data or zero-fill is not supported")
    callback_rvas = []
    if callbacks:
        if callbacks < pe.image_base:
            raise ValueError("E_TLS_UNSUPPORTED: bad TLS callback address")
        cb_rva = callbacks - pe.image_base
        cb_off = _rva_to_raw(pe, cb_rva)
        if cb_off is None:
            raise ValueError("E_TLS_UNSUPPORTED: TLS callback array not in a section")
        for i in range(1024):
            p = cb_off + i * step
            if p + step > len(data):
                raise ValueError("E_TLS_UNSUPPORTED: TLS callback array truncated")
            va = struct.unpack_from("<Q" if pe.x64 else "<I", data, p)[0]
            if va == 0:
                break
            if va < pe.image_base:
                raise ValueError("E_TLS_UNSUPPORTED: bad TLS callback RVA")
            r = va - pe.image_base
            if r == 0 or r > pe.size_of_image:
                raise ValueError("E_TLS_UNSUPPORTED: TLS callback outside image")
            callback_rvas.append(r)
        else:
            raise ValueError("E_TLS_UNSUPPORTED: too many TLS callbacks")
    meta = struct.pack("<IIII", rva, size, len(callback_rvas), 0)
    meta += b"".join(struct.pack("<I", r) for r in callback_rvas)
    return meta


def _parse_cfg(pe):
    """Return a CFG shell-copy plan when LoadConfig enables Guard CF."""
    lc_rva, lc_size = pe.datadir(10)
    if not lc_rva and not lc_size:
        return None
    if not lc_rva or lc_size < (0x98 if pe.x64 else 0x60):
        return None
    off = _rva_to_raw(pe, lc_rva)
    if off is None:
        return None
    d = pe.data
    if pe.x64:
        check_va, disp_va, table_va, count, flags, table_off = (
            struct.unpack_from("<Q", d, off + 112)[0],
            struct.unpack_from("<Q", d, off + 120)[0],
            struct.unpack_from("<Q", d, off + 128)[0],
            struct.unpack_from("<Q", d, off + 136)[0],
            struct.unpack_from("<I", d, off + 144)[0],
            128,
        )
    else:
        check_va, disp_va, table_va, count, flags, table_off = (
            struct.unpack_from("<I", d, off + 72)[0],
            struct.unpack_from("<I", d, off + 76)[0],
            struct.unpack_from("<I", d, off + 80)[0],
            struct.unpack_from("<I", d, off + 84)[0],
            struct.unpack_from("<I", d, off + 88)[0],
            80,
        )
    if not (flags & 0x100) or table_va == 0 or count == 0 or count > 0x100000:
        return None
    if table_va < pe.image_base:
        raise ValueError("E_CFG_UNSUPPORTED: Guard CF table address below image base")
    table_rva = table_va - pe.image_base
    table_raw = _rva_to_raw(pe, table_rva)
    if table_raw is None or table_raw + count * 4 > len(d):
        raise ValueError("E_CFG_UNSUPPORTED: Guard CF function table not in image")
    table = bytes(d[table_raw:table_raw + count * 4])
    def to_rva(va):
        if va < pe.image_base or va >= pe.image_base + pe.size_of_image:
            return 0
        return va - pe.image_base
    return dict(lc_rva=lc_rva, lc_size=lc_size, lc_copy=bytearray(d[off:off + lc_size]),
                table=table, table_off=table_off, check_rva=to_rva(check_va),
                dispatch_rva=to_rva(disp_va), flags=flags)


def _strip_certificate(pe):
    off, size = pe.datadir(4)
    if not off and not size:
        return pe
    if size == 0 or off + size > len(pe.data):
        raise ValueError("E_CERT_UNSUPPORTED: malformed certificate table")
    end = pe.size_of_headers
    for s in pe.sections:
        if s.raw_size:
            end = max(end, s.raw_offset + s.raw_size)
    if off < end or off + size != len(pe.data):
        raise ValueError("E_OVERLAY_UNSUPPORTED: certificate table is not the final file payload")
    pe.data = pe.data[:off]
    pe.data_dirs[4] = (0, 0)
    d = bytearray(pe.data)
    struct.pack_into("<II", d, pe.data_dir_offset + 4 * 8, 0, 0)
    pe.data = d
    return pe


def _prepare_m1b(pe, keys):
    """Full-section protection. Exception/LoadConfig support is M2; cert is stripped."""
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
    for idx in (1, 3, 5, 9, 10, 11, 12, 13, 14):
        struct.pack_into("<II", data, pe.data_dir_offset + idx * 8, 0, 0)
    pe.data = data
    payload = dict(rva=1, size=len(ct), cipher=1, nonce=nonce, tag=tag, reserved=reserved)
    return pe, payload, pek, salt, ct


def pack_file(in_path: Path, out_path: Path, keys_dir: Path | None = None, mode: str = "m0",
              policy_version: int = 2, policy_signer: str = "policy") -> dict:
    data = in_path.read_bytes()
    pe = parse_pe(data)
    if mode == "m1b":
        pe = _strip_certificate(pe)
    check_m0_supported(pe, allow_overlay=(mode == "m1b"))
    tls_meta = None
    overlay = b""
    overlay_meta = None
    if mode == "m1b":
        overlay_end = section_data_end(pe)
        if len(pe.data) > overlay_end:
            overlay = bytes(pe.data[overlay_end:])
            if len(overlay) != 0:
                overlay_meta = struct.pack("<Q32sII", len(overlay),
                                           hashlib.sha256(overlay).digest(), 1, 0)
    cfg = None
    if mode == "m1b":
        tls_meta = _parse_tls(pe)
        cfg = _parse_cfg(pe)
        if cfg is not None:
            # The shell LoadConfig copy uses absolute VAs; force the preferred base.
            dd = bytearray(pe.data)
            struct.pack_into("<H", dd, pe.opt + 70,
                             struct.unpack_from("<H", dd, pe.opt + 70)[0] & ~0x40)
            struct.pack_into("<II", dd, pe.data_dir_offset + 5 * 8, 0, 0)
            pe.data = dd
    elif pe.datadir(9) != (0, 0):
        raise ValueError("E_TLS_UNSUPPORTED: TLS is only supported in M1b")
    x86_aslr = (not pe.x64 and mode == "m1b" and cfg is None)
    if not pe.x64:
        d = bytearray(pe.data)
        if x86_aslr:
            dll = struct.unpack_from("<H", d, pe.opt + 70)[0] | 0x40
            struct.pack_into("<H", d, pe.opt + 70, dll)
        else:
            # The x86 Stub is Builder-relocated and not Loader-relocatable.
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
    magic_off = apply_stub_relocations(stub_img, layout, pe, rva, relocs)
    x86_reloc_rva = x86_reloc_size = 0
    if x86_aslr:
        x86_reloc_rva, x86_reloc_size = build_x86_outer_reloc_table(
            stub_img, relocs, magic_off, rva)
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
        loadcfg_meta = None
        if cfg is not None:
            loadcfg_meta = (struct.pack("<IIIIIIII", 1, cfg["lc_size"], cfg["lc_rva"],
                                        cfg["lc_size"], cfg["check_rva"],
                                        cfg["dispatch_rva"], 1, 0) + b"\x00" * 64)
        # First pass determines metadata size; payload blob, CFG table and
        # LoadConfig copy are placed after metadata in the shell section.
        meta1 = md.build_metadata(pe, layout, stub_hash, rva, keys=keys,
                                  payload_override=payload_override,
                                  pek_override=pek_override, salt_override=salt_override,
                                  tls_meta=tls_meta, loadcfg_meta=loadcfg_meta,
                                  policy_version=policy_version, policy_signer=policy_signer,
                                  overlay_meta=overlay_meta)
        blob_offset = ((0x10000 + len(meta1) + 15) // 16) * 16
        cfg_table_rva = cfg_lc_rva = 0
        if cfg is not None:
            cfg_table_offset = ((blob_offset + len(blob) + 15) // 16) * 16
            cfg_lc_offset = ((cfg_table_offset + len(cfg["table"]) + 15) // 16) * 16
            cfg_table_rva = rva + cfg_table_offset
            cfg_lc_rva = rva + cfg_lc_offset
            table_va = pe.image_base + cfg_table_rva
            fmt = "<Q" if pe.x64 else "<I"
            struct.pack_into(fmt, cfg["lc_copy"], cfg["table_off"], table_va)
            loadcfg_meta = (struct.pack("<IIIIIIII", cfg_lc_rva, cfg["lc_size"],
                                        cfg["lc_rva"], cfg["lc_size"],
                                        cfg["check_rva"], cfg["dispatch_rva"], 1, 0) +
                            hashlib.sha256(bytes(cfg["lc_copy"])).digest() +
                            hashlib.sha256(cfg["table"]).digest())
            dd = bytearray(pe.data)
            struct.pack_into("<II", dd, pe.data_dir_offset + 10 * 8,
                             cfg_lc_rva, cfg["lc_size"])
            pe.data = dd
        payload_override = dict(payload_override)
        payload_override["rva"] = rva + blob_offset
        meta = md.build_metadata(pe, layout, stub_hash, rva, keys=keys,
                                 payload_override=payload_override,
                                 pek_override=pek_override, salt_override=salt_override,
                                 tls_meta=tls_meta, loadcfg_meta=loadcfg_meta,
                                  policy_version=policy_version, policy_signer=policy_signer,
                                  overlay_meta=overlay_meta)
        if len(meta) != len(meta1):
            raise ValueError("E_M1b: metadata size changed between passes")
    elif mode != "m0":
        raise ValueError(f"unsupported payload mode: {mode}")
    if meta is None:
        meta = md.build_metadata(pe, layout, stub_hash, rva, keys=keys,
                                 payload_override=payload_override,
                                 pek_override=pek_override, salt_override=salt_override,
                                 tls_meta=tls_meta,
                                 policy_version=policy_version, policy_signer=policy_signer,
                                 overlay_meta=overlay_meta)
    check = md.verify_metadata_for_test(meta, keys=keys)
    if check["stub_rva"] != rva or check["stub_hash"] != stub_hash:
        raise ValueError("metadata/stub consistency check failed")
    if blob is not None:
        blob_offset = ((0x10000 + len(meta) + 15) // 16) * 16
        shell_data = bytes(stub_img) + meta + b"\x00" * (blob_offset - (0x10000 + len(meta))) + blob
        if cfg is not None:
            cfg_table_offset = ((blob_offset + len(blob) + 15) // 16) * 16
            cfg_lc_offset = ((cfg_table_offset + len(cfg["table"]) + 15) // 16) * 16
            shell_data += b"\x00" * (cfg_table_offset - len(shell_data))
            shell_data += cfg["table"]
            shell_data += b"\x00" * (cfg_lc_offset - len(shell_data))
            shell_data += bytes(cfg["lc_copy"])
    else:
        shell_data = bytes(stub_img) + meta
    pack_pe = pe
    if mode == "m1b":
        end = section_data_end(pe)
        if len(pe.data) > end:
            pack_pe = dataclasses.replace(pe, data=bytes(pe.data[:end]))
    if x86_aslr:
        d = bytearray(pack_pe.data)
        struct.pack_into("<II", d, pack_pe.data_dir_offset + 5 * 8,
                         x86_reloc_rva, x86_reloc_size)
        pack_pe = dataclasses.replace(pack_pe, data=bytes(d))
    packed = build_packed_pe(pack_pe, shell_data, int(layout["entry_offset"]))
    if overlay:
        packed += overlay
    # Re-parse the output as a basic structural sanity check.
    out_pe = parse_pe(packed)
    new = out_pe.sections[-1]
    if out_pe.entry_rva != rva + int(layout["entry_offset"]):
        raise ValueError("entry patch failed")
    if new.name != ".shl" or not (new.characteristics & 0x60000000):
        raise ValueError("new section mismatch")
    # OUTER_HEADER_HASH: hash the final PE headers (metadata placeholder was
    # already present while this header was built), patch the TLV and re-sign.
    header_hash = hashlib.sha256(packed[:out_pe.size_of_headers]).digest()
    meta_off = new.raw_offset + int(layout["metadata_offset"])
    meta_bytes = bytearray(meta)
    t_off = None
    n_tlv = struct.unpack_from("<I", meta_bytes, 12)[0]
    for i in range(n_tlv):
        t, _, off, sz, _crc = struct.unpack_from("<HHIII", meta_bytes, 32 + i * 16)
        if t == md.TLV_OUTER_HEADER_HASH:
            if sz != 32:
                raise ValueError("OUTER_HEADER_HASH size")
            t_off = off
            break
    if t_off is None:
        raise ValueError("OUTER_HEADER_HASH missing")
    meta_bytes[t_off:t_off + 32] = header_hash
    meta = md.resign_metadata(bytes(meta_bytes), keys)
    packed = bytearray(packed)
    packed[meta_off:meta_off + len(meta)] = meta
    packed = bytes(packed)
    check = md.verify_metadata_for_test(meta, keys=keys)
    if hashlib.sha256(packed[:out_pe.size_of_headers]).digest() != header_hash:
        raise ValueError("outer header changed during re-sign")
    out_path.write_bytes(packed)
    if pe.datadir(14) != (0, 0):
        src_cfg = Path(str(in_path) + ".config")
        out_cfg = Path(str(out_path) + ".config")
        if src_cfg.exists():
            out_cfg.write_bytes(src_cfg.read_bytes())
        else:
            out_cfg.write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<configuration>\n'
                '  <startup>\n'
                '    <supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.5" />\n'
                '  </startup>\n'
                '</configuration>\n', encoding="utf-8")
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
    ap.add_argument("--policy-version", type=int, default=2)
    ap.add_argument("--policy-signer", choices=["policy", "policy_next"], default="policy")
    args = ap.parse_args(argv)
    try:
        rep = pack_file(Path(args.input), Path(args.output), args.keys_dir, mode=args.mode,
                        policy_version=args.policy_version, policy_signer=args.policy_signer)
    except Exception as e:
        print(f"pack failed: {e}", file=sys.stderr)
        return 2
    if args.report:
        args.report.write_text(json.dumps(rep, indent=2), encoding="utf-8")
    print(json.dumps(rep, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
