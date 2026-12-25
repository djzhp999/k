"""Metadata (format 2) generation for the v1.1 M0 baseline.

Implements the v1.1 decision:
  * SIGNATURE and RT_MAC TLV crc32 == 0 and are excluded from CRC checks;
  * CONTENT_HASH skips only SIGNATURE/RT_MAC data, while their TLV table
    entries (with crc32=0) are covered;
  * RT_MAC covers the whole storage image except RT_MAC data;
  * policy signature and version fields are generated and verified.
"""
from __future__ import annotations
import hashlib
import hmac
import re
import struct
from pathlib import Path
from typing import List, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401  (future M1)
from cryptography.hazmat.primitives.keywrap import aes_key_wrap
from cryptography.exceptions import InvalidSignature

from .pe import PEInfo, align_up

ROOT = Path(__file__).resolve().parents[1]

MAGIC = 0x4C454853
POLICY_MAGIC = 0x494C4F50
POLICY_FORMAT_VERSION = 1
POLICY_VERSION = 2

TLV_STUB_ENTRY = 0x0001
TLV_PAYLOAD = 0x0002
TLV_OEP = 0x0003
TLV_SECTION_TABLE = 0x0004
TLV_IMAGE_SIZE = 0x0005
TLV_DATADIR_TABLE = 0x0006
TLV_IMPORT_META = 0x0007
TLV_TLS_META = 0x0008
TLV_LOAD_CONFIG_META = 0x0011
TLV_OVERLAY_META = 0x0014
TLV_EXCEPTION_META = 0x0009
TLV_RELOC_META = 0x000A
TLV_VM_ENTRY_TABLE = 0x000B
TLV_LAYOUT_DESC = 0x000C
TLV_KDF_PARAMS = 0x000D
TLV_POLICY_BLOB = 0x000E
TLV_AUTH_BLOB = 0x000F
TLV_STUB_HASH = 0x0015
TLV_RT_MAC = 0x0016
TLV_SIGNATURE = 0x0017
TLV_WRAPPED_PEK = 0x0018
TLV_STAGE_MARKER = 0x001A
TLV_OUTER_HEADER_HASH = 0x001B

NO_CRC_TYPES = {TLV_SIGNATURE, TLV_RT_MAC}


def kdf_info(label: str, version: int) -> bytes:
    return label.encode("ascii") + b"\x00" + struct.pack("<H", version)


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = b""
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out += t
        counter += 1
    return out[:length]


def _load_stub_define(name: str, default: int) -> int:
    header = ROOT / "src/stub/stub_keys.h"
    if header.exists():
        m = re.search(rf"^#define\s+{name}\s+(0x[0-9a-fA-F]+|\d+)", header.read_text(), re.M)
        if m:
            return int(m.group(1), 0)
    return default


# Stub constants are compiled into stub_keys.h by tools/gen_keys.py.  Read them
# back here so Builder and Stub cannot silently drift apart.
FORMAT_VERSION = _load_stub_define("SHELL_FORMAT_VERSION", 2)
STUB_VERSION = _load_stub_define("SHELL_STUB_VERSION", 0x0101)
MIN_POLICY_VERSION = _load_stub_define("SHELL_MIN_POLICY_VERSION", 1)
RK_SCHEME_ID = _load_stub_define("SHELL_RK_SCHEME_ID", 1)
POLICY_KEY_SWITCH_START = _load_stub_define("SHELL_POLICY_KEY_SWITCH_START", 2)
POLICY_KEY_SWITCH_END = _load_stub_define("SHELL_POLICY_KEY_SWITCH_END", 4)


def load_keys(keys_dir: Path | None = None):
    keys_dir = keys_dir or (ROOT / "keys")
    release_seed = (keys_dir / "release_priv.bin").read_bytes()
    policy_seed = (keys_dir / "policy_priv.bin").read_bytes()
    next_path = keys_dir / "policy_next_priv.bin"
    next_seed = next_path.read_bytes() if next_path.exists() else None
    rk = (keys_dir / "rk.bin").read_bytes()
    if len(release_seed) != 32 or len(policy_seed) != 32 or len(rk) != 32:
        raise ValueError("bad key file sizes")
    if next_seed is not None and len(next_seed) != 32:
        raise ValueError("bad next policy key size")
    return dict(
        release=Ed25519PrivateKey.from_private_bytes(release_seed),
        policy=Ed25519PrivateKey.from_private_bytes(policy_seed),
        policy_next=Ed25519PrivateKey.from_private_bytes(next_seed) if next_seed else None,
        rk=rk,
    )


POLICY_CHECKS_DEFAULT = 0xF
POLICY_RESPONSE_DEFAULT = 0x2


def make_policy_body(checks: int = POLICY_CHECKS_DEFAULT,
                     response: int = POLICY_RESPONSE_DEFAULT,
                     privacy: int = 0) -> bytes:
    # Checks (u32), response map (u32), privacy flags (u16).
    return (struct.pack("<HHI", 0x0001, 4, checks & 0xFFFFFFFF) +
            struct.pack("<HHI", 0x0002, 4, response & 0xFFFFFFFF) +
            struct.pack("<HHH", 0x0003, 2, privacy & 0xFFFF))


def make_policy_blob(policy_key: Ed25519PrivateKey, policy_version: int,
                     stub_version: int, body: bytes | None = None) -> bytes:
    if body is None:
        body = make_policy_body()
    header = struct.pack(
        "<IHHHHI", POLICY_MAGIC, POLICY_FORMAT_VERSION, policy_version,
        stub_version, 0, len(body)
    )
    message = b"shell-policy-v1" + header + body
    sig = policy_key.sign(message)
    return header + body + sig


def _pack_tlvs(items: List[Tuple[int, bytes]]) -> Tuple[bytes, int, dict]:
    """Assemble header+table+data+tail. Returns (metadata, metadata_size, info)."""
    items = sorted(items, key=lambda x: x[0])
    count = len(items)
    table_end = 32 + 16 * count
    data = bytearray()
    offsets: dict[int, Tuple[int, int]] = {}
    for t, payload in items:
        while (table_end + len(data)) % 4:
            data.append(0)
        off = table_end + len(data)
        data.extend(payload)
        offsets[t] = (off, len(payload))
    while (table_end + len(data)) % 4:
        data.append(0)
    metadata_size = 32 + 16 * count + len(data) + 32
    return data, metadata_size, offsets


def build_metadata(pe: PEInfo, layout: dict, stub_hash: bytes, stub_rva: int,
                   site_key_version: int = 1, policy_version: int = POLICY_VERSION,
                   keys=None, deterministic_salt: bytes | None = None,
                   payload_override: dict | None = None,
                   pek_override: bytes | None = None,
                   salt_override: bytes | None = None,
                   tls_meta: bytes | None = None,
                   loadcfg_meta: bytes | None = None,
                   policy_signer: str = "policy",
                   header_hash: bytes | None = None,
                   overlay_meta: bytes | None = None) -> bytes:
    keys = keys or load_keys()
    stub_entry_offset = int(layout["entry_offset"])
    metadata_offset = int(layout["metadata_offset"])
    stub_size = int(layout["stub_size"])

    # KDF params / payload wrapping.
    salt = salt_override if salt_override is not None else (
        deterministic_salt if deterministic_salt is not None else __import__("os").urandom(32))
    if len(salt) != 32:
        raise ValueError("salt must be 32 bytes")
    kdf = struct.pack("<IHH32s", 1, site_key_version, RK_SCHEME_ID, salt)
    info_pek = kdf_info("pek-wrap", site_key_version)
    kek = hkdf_sha256(keys["rk"], salt, info_pek, 32)
    pek = pek_override if pek_override is not None else __import__("os").urandom(32)
    if len(pek) != 32:
        raise ValueError("PEK must be 32 bytes")
    wrapped_pek = aes_key_wrap(kek, pek)

    stub_entry = struct.pack(
        "<IIIIII", stub_rva, stub_entry_offset, stub_size, metadata_offset, 0, 0
    )
    if payload_override is None:
        payload_fields = dict(rva=0, size=0, cipher=0, nonce=b"\x00" * 12, tag=b"\x00" * 16, reserved=0)
    else:
        payload_fields = dict(payload_override)
    payload_fields.setdefault("reserved", 0)
    if payload_fields["cipher"] not in (0, 1):
        raise ValueError("unsupported PAYLOAD cipher_id")
    if payload_fields["reserved"] & ~3:
        raise ValueError("unsupported PAYLOAD reserved flags")
    if len(payload_fields["nonce"]) != 12 or len(payload_fields["tag"]) != 16:
        raise ValueError("bad PAYLOAD nonce/tag")
    if payload_fields["cipher"] == 0 and (payload_fields["rva"] or payload_fields["size"]):
        raise ValueError("plaintext payload must have zero rva/size")
    if payload_fields["cipher"] == 1 and (not payload_fields["rva"] or not payload_fields["size"]):
        raise ValueError("encrypted payload requires rva/size")
    payload = struct.pack("<IIHH12s16s", payload_fields["rva"], payload_fields["size"],
                          payload_fields["cipher"], payload_fields["reserved"],
                          payload_fields["nonce"], payload_fields["tag"])
    oep = struct.pack("<IIQ", pe.entry_rva, 0, pe.image_base)

    sec_records = b"".join(
        struct.pack("<IIIII8s", s.virtual_address, s.virtual_size, s.raw_offset,
                    s.raw_size, s.characteristics, s.name.encode("ascii", "replace")[:8].ljust(8, b"\x00"))
        for s in pe.sections
    )
    section_table = struct.pack("<I", len(pe.sections)) + sec_records
    image_size = struct.pack(
        "<IIIII", pe.size_of_image, pe.size_of_headers, pe.section_alignment,
        pe.file_alignment, pe.checksum
    )
    datadir = b"".join(struct.pack("<II", a, b) for a, b in pe.data_dirs)
    imp_rva, imp_size = pe.datadir(1)
    iat_rva, iat_size = pe.datadir(12)
    bound_rva, bound_size = pe.datadir(11)
    delay_rva, delay_size = pe.datadir(13)
    imp_flags = (1 if bound_rva or bound_size else 0) | (2 if delay_rva or delay_size else 0)
    import_meta = struct.pack(
        "<IIIIIIIII", imp_rva, imp_size, iat_rva, iat_size, bound_rva, bound_size,
        delay_rva, delay_size, imp_flags
    )
    pdata_rva, pdata_size = pe.datadir(3)
    exception_meta = struct.pack("<IIII", pdata_rva, pdata_size, 0, 0)
    rel_rva, rel_size = pe.datadir(5)
    rel_flags = 1 if pe.relocs_stripped() else 0
    reloc_meta = struct.pack("<IIIIQ", rel_rva, rel_size, rel_flags, 0, pe.image_base)

    signer = keys.get(policy_signer)
    if signer is None:
        raise ValueError(f"policy signing key missing: {policy_signer}")
    policy_blob = make_policy_blob(signer, policy_version, STUB_VERSION)
    header_flags = 0x4  # policy only; no auth/VM/device in M0

    items: List[Tuple[int, bytes]] = [
        (TLV_STUB_ENTRY, stub_entry),
        (TLV_PAYLOAD, payload),
        (TLV_OEP, oep),
        (TLV_SECTION_TABLE, section_table),
        (TLV_IMAGE_SIZE, image_size),
        (TLV_DATADIR_TABLE, datadir),
        (TLV_IMPORT_META, import_meta),
        (TLV_EXCEPTION_META, exception_meta),
        (TLV_RELOC_META, reloc_meta),
        (TLV_KDF_PARAMS, kdf),
        (TLV_POLICY_BLOB, policy_blob),
        (TLV_STUB_HASH, bytes(stub_hash)),
        (TLV_RT_MAC, b"\x00" * 32),
        (TLV_SIGNATURE, b"\x00" * 64),
        (TLV_WRAPPED_PEK, wrapped_pek),
    ]
    if tls_meta is not None:
        items.append((TLV_TLS_META, bytes(tls_meta)))
    if loadcfg_meta is not None:
        items.append((TLV_LOAD_CONFIG_META, bytes(loadcfg_meta)))
    if header_hash is None:
        header_hash = b"\x00" * 32
    if len(header_hash) != 32:
        raise ValueError("header hash must be 32 bytes")
    items.append((TLV_OUTER_HEADER_HASH, bytes(header_hash)))
    if overlay_meta is not None:
        if len(overlay_meta) != 48:
            raise ValueError("overlay meta must be 48 bytes")
        items.append((TLV_OVERLAY_META, bytes(overlay_meta)))
    data, metadata_size, offsets = _pack_tlvs(items)
    count = len(items)
    header = struct.pack(
        "<IHHIIIIHHI", MAGIC, FORMAT_VERSION, policy_version, metadata_size, count,
        32, header_flags, STUB_VERSION, 0, 0
    )
    table = bytearray()
    for t, payload in sorted(items, key=lambda x: x[0]):
        off, size = offsets[t]
        crc = 0 if t in NO_CRC_TYPES else (__import__("zlib").crc32(payload) & 0xFFFFFFFF)
        table += struct.pack("<HHIII", t, 0x0001, off, size, crc)
    meta = bytearray(header + table + data + b"\x00" * 32)
    if len(meta) != metadata_size:
        raise AssertionError(f"metadata size mismatch {len(meta)} != {metadata_size}")

    sig_off, sig_len = offsets[TLV_SIGNATURE]
    rt_off, rt_len = offsets[TLV_RT_MAC]
    # CONTENT_HASH: all bytes before tail except SIGNATURE/RT_MAC data.
    ranges = sorted([(sig_off, sig_off + sig_len), (rt_off, rt_off + rt_len)])
    h = hashlib.sha256()
    pos = 0
    end = metadata_size - 32
    for a, b in ranges:
        if a > end:
            continue
        if pos < a:
            h.update(meta[pos:min(a, end)])
        pos = max(pos, b)
    if pos < end:
        h.update(meta[pos:end])
    content_hash = h.digest()
    meta[end:metadata_size] = content_hash

    sig = keys["release"].sign(b"shell-metadata-v2" + content_hash)
    meta[sig_off:sig_off + sig_len] = sig

    # RT_MAC over storage image skipping RT_MAC data only.
    info_rt = kdf_info("rt-integrity", site_key_version)
    rik = hkdf_sha256(keys["rk"], salt, info_rt, 32)
    mac = hmac.new(rik, b"", hashlib.sha256)
    mac.update(meta[:rt_off])
    mac.update(meta[rt_off + rt_len:])
    meta[rt_off:rt_off + rt_len] = mac.digest()
    return bytes(meta)


def resign_metadata(meta_bytes: bytes, keys) -> bytes:
    """Recompute CONTENT_HASH, SIGNATURE and RT_MAC after patching a field."""
    meta = bytearray(meta_bytes)
    magic, fmt, policy_ver, size, count, table_off, flags, stub_ver, res0, res1 = \
        struct.unpack_from("<IHHIIIIHHI", meta, 0)
    if magic != MAGIC or len(meta) != size or table_off != 32:
        raise ValueError("bad metadata for resign")
    found = {}
    for i in range(count):
        t, ef, off, sz, crc = struct.unpack_from("<HHIII", meta, 32 + i * 16)
        found[t] = (off, sz)
    for t in (TLV_SIGNATURE, TLV_RT_MAC, TLV_KDF_PARAMS):
        if t not in found:
            raise ValueError("missing TLV for resign")
    import zlib
    for i in range(count):
        t, ef, off, sz, crc = struct.unpack_from("<HHIII", meta, 32 + i * 16)
        if t in NO_CRC_TYPES:
            struct.pack_into("<I", meta, 32 + i * 16 + 12, 0)
        else:
            struct.pack_into("<I", meta, 32 + i * 16 + 12, zlib.crc32(meta[off:off + sz]) & 0xFFFFFFFF)
    sig_off, sig_len = found[TLV_SIGNATURE]
    rt_off, rt_len = found[TLV_RT_MAC]
    end = size - 32
    ranges = sorted([(sig_off, sig_off + sig_len), (rt_off, rt_off + rt_len)])
    h = hashlib.sha256()
    pos = 0
    for a, b in ranges:
        if a > end:
            continue
        if pos < a:
            h.update(meta[pos:min(a, end)])
        pos = max(pos, b)
    if pos < end:
        h.update(meta[pos:end])
    content_hash = h.digest()
    meta[end:size] = content_hash
    sig = keys["release"].sign(b"shell-metadata-v2" + content_hash)
    meta[sig_off:sig_off + sig_len] = sig
    kdf_off, _ = found[TLV_KDF_PARAMS]
    key_version = struct.unpack_from("<H", meta, kdf_off + 4)[0]
    salt = bytes(meta[kdf_off + 8:kdf_off + 40])
    rik = hkdf_sha256(keys["rk"], salt, kdf_info("rt-integrity", key_version), 32)
    mac = hmac.new(rik, b"", hashlib.sha256)
    mac.update(meta[:rt_off])
    mac.update(meta[rt_off + rt_len:])
    meta[rt_off:rt_off + rt_len] = mac.digest()
    return bytes(meta)


def verify_metadata_for_test(meta: bytes, keys=None) -> dict:
    """Pure-Python independent verifier used by tests (mirrors the Stub rules)."""
    keys = keys or load_keys()
    if len(meta) < 64 or meta[:4] != b"SHEL":
        raise ValueError("bad magic")
    (magic, fmt, policy_ver, size, count, table_off, flags,
     stub_ver, res0, res1) = struct.unpack_from("<IHHIIIIHHI", meta, 0)
    if len(meta) != size or fmt != FORMAT_VERSION or table_off != 32:
        raise ValueError("bad header")
    if res0 or res1:
        raise ValueError("reserved")
    if policy_ver < MIN_POLICY_VERSION or stub_ver != STUB_VERSION:
        raise ValueError("version floor")
    if flags & ~0xF or not (flags & 0x4):
        raise ValueError("flags")
    if 32 + count * 16 > size - 32:
        raise ValueError("table")
    entries = []
    table_end = 32 + count * 16
    seen = set()
    for i in range(count):
        t, ef, off, sz, crc = struct.unpack_from("<HHIII", meta, 32 + i * 16)
        if ef & ~0x3 or off & 3 or off < table_end or off + sz > size - 32:
            raise ValueError("tlv bounds/flags")
        if t in seen:
            raise ValueError("duplicate")
        seen.add(t)
        entries.append((t, ef, off, sz, crc))
    for i in range(count):
        t, ef, off, sz, crc = entries[i]
        for j in range(i + 1, count):
            t2, ef2, off2, sz2, crc2 = entries[j]
            if sz and sz2 and off < off2 + sz2 and off2 < off + sz:
                raise ValueError("overlap")
    for t, ef, off, sz, crc in entries:
        if t in NO_CRC_TYPES:
            if crc != 0:
                raise ValueError("crc nonzero for sig/rt")
        elif (__import__("zlib").crc32(meta[off:off + sz]) & 0xFFFFFFFF) != crc:
            raise ValueError(f"crc mismatch type {t:#x}")
    d = {t: (off, sz) for t, ef, off, sz, crc in entries}
    required = [TLV_STUB_ENTRY, TLV_PAYLOAD, TLV_OEP, TLV_SECTION_TABLE, TLV_IMAGE_SIZE,
                TLV_DATADIR_TABLE, TLV_IMPORT_META, TLV_EXCEPTION_META, TLV_RELOC_META,
                TLV_KDF_PARAMS, TLV_POLICY_BLOB, TLV_STUB_HASH, TLV_RT_MAC, TLV_SIGNATURE,
                TLV_WRAPPED_PEK]
    for r in required:
        if r not in d:
            raise ValueError(f"missing {r:#x}")
    # content hash
    end = size - 32
    sig_off, sig_len = d[TLV_SIGNATURE]
    rt_off, rt_len = d[TLV_RT_MAC]
    h = hashlib.sha256()
    pos = 0
    for a, b in sorted([(sig_off, sig_off + sig_len), (rt_off, rt_off + rt_len)]):
        if pos < a:
            h.update(meta[pos:min(a, end)])
        pos = max(pos, b)
    if pos < end:
        h.update(meta[pos:end])
    content_hash = h.digest()
    if meta[end:size] != content_hash:
        raise ValueError("content hash")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    pub = keys["release"].public_key()
    try:
        pub.verify(meta[sig_off:sig_off + sig_len], b"shell-metadata-v2" + content_hash)
    except InvalidSignature:
        raise ValueError("signature")
    # policy
    poff, psize = d[TLV_POLICY_BLOB]
    pb = meta[poff:poff + psize]
    magic2, pfmt, pver, min_stub, res, body = struct.unpack_from("<IHHHHI", pb, 0)
    if magic2 != POLICY_MAGIC or pfmt != POLICY_FORMAT_VERSION or res != 0:
        raise ValueError("policy header")
    if pver != policy_ver or min_stub > STUB_VERSION:
        raise ValueError("policy version")
    if psize != 16 + body + 64:
        raise ValueError("policy size")
    candidates = []
    if pver < POLICY_KEY_SWITCH_START:
        candidates = [keys.get("policy")]
    elif pver < POLICY_KEY_SWITCH_END:
        candidates = [keys.get("policy"), keys.get("policy_next")]
    else:
        candidates = [keys.get("policy_next")]
    ok = False
    for k in candidates:
        if k is None:
            continue
        try:
            k.public_key().verify(pb[16 + body:16 + body + 64],
                                  b"shell-policy-v1" + pb[:16 + body])
            ok = True
            break
        except InvalidSignature:
            pass
    if not ok:
        raise ValueError("policy signature")
    # stub hash
    so = d[TLV_STUB_HASH]
    se_off, se_sz = d[TLV_STUB_ENTRY]
    se = struct.unpack_from("<IIIIII", meta, se_off)
    stub_rva, stub_entry_off, stub_size, meta_off, corr_off, corr_sz = se
    if corr_off or corr_sz or stub_entry_off != 0x1000 or stub_size != 0x10000 or meta_off != 0x10000:
        raise ValueError("stub entry")
    # RT MAC
    kdf_off, kdf_sz = d[TLV_KDF_PARAMS]
    aid, keyver, scheme, salt = struct.unpack_from("<IHH32s", meta, kdf_off)
    if aid != 1 or scheme != RK_SCHEME_ID:
        raise ValueError("kdf")
    rik = hkdf_sha256(keys["rk"], salt, kdf_info("rt-integrity", keyver), 32)
    mac = hmac.new(rik, b"", hashlib.sha256)
    mac.update(meta[:rt_off])
    mac.update(meta[rt_off + rt_len:])
    if not hmac.compare_digest(mac.digest(), meta[rt_off:rt_off + rt_len]):
        raise ValueError("rt mac")
    return dict(size=size, count=count, stub_rva=stub_rva, stub_hash=meta[so[0]:so[0] + so[1]],
                content_hash=content_hash, signature=meta[sig_off:sig_off + sig_len])
