"""M0 tests: metadata format 2, self-verification, and Wine end-to-end."""
from __future__ import annotations
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from builder.pe import parse_pe, check_m0_supported  # noqa: E402
from builder import metadata as md  # noqa: E402
from builder import packer  # noqa: E402

STUB_IMAGE_SIZE = 0x10000
META_OFF_FROM_SECTION = 0x10000
TAIL_MARKER = b"\xE9\x53\x48\x4D\x4A"


def run(cmd, env=None, timeout=180):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, env=env, timeout=timeout)


def ensure_build():
    if not (ROOT / "keys/release_priv.bin").exists():
        run([sys.executable, str(ROOT / "tools/gen_keys.py")])
    run([sys.executable, str(ROOT / "tools/build_stub.py")])
    samples = [ROOT / "build/samples" / n for n in
               ("sample_exit42.exe", "sample_winmm.exe", "sample_reloc.exe", "sample_pad.exe",
                "sample_exit42_x86.exe", "sample_winmm_x86.exe", "sample_pad_x86.exe",
                "sample_eh.exe", "sample_tls.exe", "sample_tls_x86.exe",
                "sample_res.exe", "sample_res_x86.exe", "sample_cfg.exe")]
    if not all(p.exists() for p in samples):
        run([sys.executable, str(ROOT / "tools/build_sample.py")])


def find_wine() -> str | None:
    for name in ("WINE64", "WINE"):
        v = os.environ.get(name)
        if v and Path(v).exists():
            return v
    candidates = [
        Path.home() / ".local/tools/wine9/wine-9.0-amd64/bin/wine64",
        Path.home() / ".local/tools/wine9/wine-9.0-amd64/bin/wine",
        Path("/data/dsh/home/.local/tools/wine9/wine-9.0-amd64/bin/wine64"),
    ]
    for c in candidates:
        if c.exists():
            return str(c)
    return shutil.which("wine64") or shutil.which("wine")


def wine_env(prefix: Path) -> dict:
    env = dict(os.environ)
    env.setdefault("WINEDEBUG", "-all")
    env.setdefault("WINEDLLOVERRIDES", "winedbg.exe=d")
    env.setdefault("WINEARCH", "win64")
    env["WINEPREFIX"] = str(prefix)
    return env


def extract_meta(packed: bytes):
    pe = parse_pe(packed)
    shell = [s for s in pe.sections if s.name == ".shl"][-1]
    meta_off = shell.raw_offset + META_OFF_FROM_SECTION
    if packed[meta_off : meta_off + 4] != b"SHEL":
        raise AssertionError("metadata magic missing")
    size = struct.unpack_from("<I", packed, meta_off + 8)[0]
    return packed[meta_off : meta_off + size], meta_off, shell, pe


def rehash_metadata(meta: bytearray) -> None:
    """Re-sign metadata after a test mutation (policy and/or metadata payload)."""
    import hashlib, hmac
    keys = md.load_keys()
    tlvs = tlv_map(bytes(meta))
    sig_off, _ = tlvs[md.TLV_SIGNATURE]
    rt_off, rt_len = tlvs[md.TLV_RT_MAC]
    end = len(meta) - 32
    h = hashlib.sha256()
    pos = 0
    for a, b in sorted([(sig_off, sig_off + 64), (rt_off, rt_off + rt_len)]):
        if pos < a:
            h.update(meta[pos:min(a, end)])
        pos = max(pos, b)
    if pos < end:
        h.update(meta[pos:end])
    content_hash = h.digest()
    meta[end:] = content_hash
    meta[sig_off:sig_off + 64] = keys["release"].sign(b"shell-metadata-v2" + content_hash)
    kdf_off, _ = tlvs[md.TLV_KDF_PARAMS]
    aid, ver, scheme, salt = struct.unpack_from("<IHH32s", meta, kdf_off)
    rik = md.hkdf_sha256(keys["rk"], salt, md.kdf_info("rt-integrity", ver), 32)
    hm = hmac.new(rik, b"", hashlib.sha256)
    hm.update(meta[:rt_off])
    hm.update(meta[rt_off + rt_len:])
    meta[rt_off:rt_off + rt_len] = hm.digest()




def refresh_outer_header_hash(b: bytearray) -> None:
    """Re-sign after a legitimate test mutation of the PE header."""
    import hashlib
    pe = parse_pe(bytes(b))
    sh = [x for x in pe.sections if x.name == ".shl"][-1]
    mo = sh.raw_offset + 0x10000
    size = struct.unpack_from("<I", b, mo + 8)[0]
    m = bytearray(b[mo:mo + size])
    count = struct.unpack_from("<I", m, 12)[0]
    toff = None
    for i in range(count):
        t, _, off, sz, _ = struct.unpack_from("<HHIII", m, 32 + i * 16)
        if t == md.TLV_OUTER_HEADER_HASH:
            toff = off
            break
    if toff is None:
        raise AssertionError("OUTER_HEADER_HASH missing")
    m[toff:toff + 32] = hashlib.sha256(bytes(b[:pe.size_of_headers])).digest()
    m = md.resign_metadata(bytes(m), md.load_keys())
    b[mo:mo + len(m)] = m

def tlv_map(meta: bytes) -> dict[int, tuple[int, int]]:
    count = struct.unpack_from("<I", meta, 12)[0]
    out = {}
    for i in range(count):
        t, flags, off, size, crc = struct.unpack_from("<HHIII", meta, 32 + i * 16)
        out[t] = (off, size)
    return out


class M0Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ensure_build()
        cls.tmp = tempfile.TemporaryDirectory(prefix="shell-m0-")
        cls.tmpdir = Path(cls.tmp.name)
        cls.orig_path = ROOT / "build/samples/sample_exit42.exe"
        cls.packed_path = cls.tmpdir / "sample_exit42_packed.exe"
        cls.report = packer.pack_file(cls.orig_path, cls.packed_path)
        cls.packed = cls.packed_path.read_bytes()
        cls.meta, cls.meta_off, cls.shell, cls.pe = extract_meta(cls.packed)
        cls.wine = find_wine()
        cls.prefix = Path(os.environ.get("WINEPREFIX", str(Path.home() / ".wine9")))

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _wine_run(self, exe: Path) -> subprocess.CompletedProcess:
        if not self.wine:
            self.skipTest("Wine not available")
        return subprocess.run(
            [self.wine, str(exe)], capture_output=True, text=True,
            env=wine_env(self.prefix), timeout=90,
        )

    def test_pe_layout_and_entry(self):
        orig = parse_pe(self.orig_path.read_bytes())
        p = parse_pe(self.packed)
        self.assertEqual(len(p.sections), len(orig.sections) + 1)
        self.assertEqual(p.sections[-1].name, ".shl")
        self.assertEqual(p.entry_rva, p.sections[-1].virtual_address + 0x1000)
        self.assertEqual(p.sections[-1].characteristics, 0x60000060)
        # Original data directories are preserved (M0 plaintext baseline).
        self.assertEqual(p.data_dirs, orig.data_dirs)
        # OEP TLV must equal the original entry.
        tlvs = tlv_map(self.meta)
        off, _ = tlvs[md.TLV_OEP]
        oep, _, image_base = struct.unpack_from("<IIQ", self.meta, off)
        self.assertEqual(oep, orig.entry_rva)
        self.assertEqual(image_base, orig.image_base)

    def test_metadata_structure_and_dual_signature(self):
        keys = md.load_keys()
        info = md.verify_metadata_for_test(self.meta, keys)
        self.assertEqual(info["stub_rva"], self.pe.sections[-1].virtual_address)
        self.assertEqual(info["stub_hash"], __import__("hashlib").sha256(
            self.packed[self.shell.raw_offset:self.shell.raw_offset + STUB_IMAGE_SIZE]
        ).digest())
        tlvs = tlv_map(self.meta)
        self.assertEqual(set(tlvs), {
            md.TLV_STUB_ENTRY, md.TLV_PAYLOAD, md.TLV_OEP, md.TLV_SECTION_TABLE,
            md.TLV_IMAGE_SIZE, md.TLV_DATADIR_TABLE, md.TLV_IMPORT_META,
            md.TLV_EXCEPTION_META, md.TLV_RELOC_META, md.TLV_KDF_PARAMS,
            md.TLV_POLICY_BLOB, md.TLV_STUB_HASH, md.TLV_RT_MAC,
            md.TLV_SIGNATURE, md.TLV_WRAPPED_PEK, md.TLV_OUTER_HEADER_HASH,
        })
        # crc32 of SIGNATURE / RT_MAC must be zero
        count = struct.unpack_from("<I", self.meta, 12)[0]
        for i in range(count):
            t, fl, off, size, crc = struct.unpack_from("<HHIII", self.meta, 32 + i * 16)
            if t in (md.TLV_SIGNATURE, md.TLV_RT_MAC):
                self.assertEqual(crc, 0)
            else:
                self.assertEqual(crc, zlib.crc32(self.meta[off:off + size]) & 0xFFFFFFFF)

    def test_tamper_crc_rejected_by_python_verifier(self):
        keys = md.load_keys()
        m = bytearray(self.meta)
        tlvs = tlv_map(m)
        off, _ = tlvs[md.TLV_OEP]
        m[off] ^= 1
        with self.assertRaises(ValueError):
            md.verify_metadata_for_test(bytes(m), keys)

    def test_tamper_signature_rejected_by_python_verifier(self):
        keys = md.load_keys()
        m = bytearray(self.meta)
        tlvs = tlv_map(m)
        off, _ = tlvs[md.TLV_SIGNATURE]
        m[off] ^= 1
        with self.assertRaises(ValueError):
            md.verify_metadata_for_test(bytes(m), keys)

    def test_original_and_packed_exit_code(self):
        if not self.wine:
            self.skipTest("Wine not available")
        r1 = self._wine_run(self.orig_path)
        self.assertEqual(r1.returncode, 42, r1.stderr[-500:])
        r2 = self._wine_run(self.packed_path)
        self.assertEqual(r2.returncode, 42, r2.stderr[-500:])
        self.assertEqual(r1.returncode, r2.returncode)

    def _run_tampered(self, mutate) -> int:
        b = bytearray(self.packed)
        mutate(b)
        p = self.tmpdir / f"tampered_{os.getpid()}_{len(list(self.tmpdir.iterdir()))}.exe"
        p.write_bytes(b)
        r = self._wine_run(p)
        return r.returncode

    def test_tamper_crc_rejected_by_stub(self):
        tlvs = tlv_map(self.meta)
        off, _ = tlvs[md.TLV_OEP]
        self.assertNotEqual(self._run_tampered(lambda b: b.__setitem__(
            self.meta_off + off, b[self.meta_off + off] ^ 1)), 42)

    def test_tamper_signature_rejected_by_stub(self):
        tlvs = tlv_map(self.meta)
        off, _ = tlvs[md.TLV_SIGNATURE]
        self.assertNotEqual(self._run_tampered(lambda b: b.__setitem__(
            self.meta_off + off, b[self.meta_off + off] ^ 1)), 42)

    def test_tamper_rtmac_and_content_hash_rejected(self):
        tlvs = tlv_map(self.meta)
        for tlv in (md.TLV_RT_MAC,):
            off, _ = tlvs[tlv]
            self.assertNotEqual(self._run_tampered(lambda b, o=off: b.__setitem__(
                self.meta_off + o, b[self.meta_off + o] ^ 1)), 42)
        size = len(self.meta)
        self.assertNotEqual(self._run_tampered(lambda b: b.__setitem__(
            self.meta_off + size - 1, b[self.meta_off + size - 1] ^ 1)), 42)

    def test_tamper_stub_hash_and_stub_code_rejected(self):
        tlvs = tlv_map(self.meta)
        off, _ = tlvs[md.TLV_STUB_HASH]
        self.assertNotEqual(self._run_tampered(lambda b: b.__setitem__(
            self.meta_off + off, b[self.meta_off + off] ^ 1)), 42)
        # Flip a byte inside the embedded stub image (zero padding region).
        self.assertNotEqual(self._run_tampered(lambda b: b.__setitem__(
            self.shell.raw_offset + 0x9000, 0xAA)), 42)

    def test_header_growth_shifts_raw_sections(self):
        """Force SizeOfHeaders to grow; original raw pointers must shift."""
        b = bytearray(self.orig_path.read_bytes())
        pe0 = parse_pe(bytes(b))
        h_end = pe0.section_table_offset + pe0.num_sections * 40
        struct.pack_into("<H", b, pe0.coff + 2, pe0.num_sections + 1)
        b[h_end:h_end + 40] = b"\x00" * 40
        if h_end + 40 > 0x200:
            self.skipTest("sample layout has no room for this tight-header fixture")
        struct.pack_into("<I", b, pe0.opt + 60, 0x200)
        b2 = bytearray(b[:0x200]) + bytearray(b[0x400:])
        for i in range(pe0.num_sections):
            o = pe0.section_table_offset + i * 40
            ptr = struct.unpack_from("<I", b2, o + 20)[0]
            if ptr:
                struct.pack_into("<I", b2, o + 20, ptr - 0x200)
        fixture = self.tmpdir / "tight_headers.exe"
        fixture.write_bytes(b2)
        out = self.tmpdir / "tight_headers_packed.exe"
        rep = packer.pack_file(fixture, out)
        a = parse_pe(b2)
        z = parse_pe(out.read_bytes())
        self.assertGreater(z.size_of_headers, a.size_of_headers)
        delta = z.size_of_headers - a.size_of_headers
        for old, new in zip(a.sections, z.sections):
            if old.raw_offset:
                self.assertEqual(new.raw_offset, old.raw_offset + delta)
        self.assertGreater(delta, 0)

    def test_metadata_size_beyond_section_rejected(self):
        def mutate(b):
            struct.pack_into("<I", b, self.meta_off + 8, 0x200000)
        self.assertNotEqual(self._run_tampered(mutate), 42)

    def test_tlv_structural_negatives_rejected(self):
        tlvs = tlv_map(self.meta)
        def patch_entry(b, tlv_type, field_off, value):
            # locate TLV table entry index for tlv_type
            count = struct.unpack_from("<I", self.meta, 12)[0]
            for i in range(count):
                o = self.meta_off + 32 + i * 16
                if struct.unpack_from("<H", b, o)[0] == tlv_type:
                    struct.pack_into("<I", b, o + field_off, value)
                    return
            raise AssertionError("tlv not found")
        cases = [
            lambda b: patch_entry(b, md.TLV_EXCEPTION_META, 0, md.TLV_STUB_ENTRY),  # duplicate
            lambda b: patch_entry(b, md.TLV_OEP, 4, tlvs[md.TLV_STUB_ENTRY][0] + 4),  # overlap
            lambda b: patch_entry(b, md.TLV_OEP, 0, 0x001B),  # unknown required
            lambda b: patch_entry(b, md.TLV_OEP, 2, 0x0007),  # reserved entry_flags
            lambda b: patch_entry(b, md.TLV_OEP, 2, 0x0003),  # encrypted flag (M0 no)
            lambda b: patch_entry(b, md.TLV_SIGNATURE, 12, 1),  # sig crc must be 0
        ]
        for mutate in cases:
            self.assertNotEqual(self._run_tampered(mutate), 42)

    def test_builder_rejects_unsupported_pe_features(self):
        base = bytearray(self.orig_path.read_bytes())
        pe = parse_pe(bytes(base))
        cases = []
        # TLS directory
        b = bytearray(base); struct.pack_into("<II", b, pe.opt + 112 + 9 * 8, 0x1000, 0x40); cases.append(("tls", b, "TLS"))
        # Certificate table
        b = bytearray(base); struct.pack_into("<II", b, pe.opt + 112 + 4 * 8, 0x400, 0x10); cases.append(("cert", b, "CERT"))
        # Overlay
        b = bytearray(base) + b"overlay"; cases.append(("overlay", b, "OVERLAY"))
        # COFF symbol table pointer
        b = bytearray(base); struct.pack_into("<I", b, pe.coff + 8, 0x1234); cases.append(("symtab", b, "SYMTAB"))
        for name, data, needle in cases:
            with tempfile.TemporaryDirectory() as d:
                p = Path(d) / f"{name}.exe"; p.write_bytes(data)
                with self.assertRaisesRegex(Exception, needle):
                    packer.pack_file(p, Path(d) / "out.exe")

    def _run_with_metadata(self, meta: bytearray) -> int:
        b = bytearray(self.packed)
        b[self.meta_off:self.meta_off + len(meta)] = meta
        p = self.tmpdir / f"meta_{os.getpid()}_{len(list(self.tmpdir.iterdir()))}.exe"
        p.write_bytes(b)
        return self._wine_run(p).returncode

    def test_policy_signature_rejected(self):
        m = bytearray(self.meta)
        tlvs = tlv_map(bytes(m))
        poff, psize = tlvs[md.TLV_POLICY_BLOB]
        m[poff + psize - 1] ^= 1
        rehash_metadata(m)
        self.assertNotEqual(self._run_with_metadata(m), 42)

    def test_policy_min_stub_version_rejected(self):
        keys = md.load_keys()
        m = bytearray(self.meta)
        tlvs = tlv_map(bytes(m))
        poff, _ = tlvs[md.TLV_POLICY_BLOB]
        struct.pack_into("<H", m, poff + 8, 0xFFFF)
        body = struct.unpack_from("<I", m, poff + 12)[0]
        message = b"shell-policy-v1" + bytes(m[poff:poff + 16 + body])
        sig = keys["policy"].sign(message)
        m[poff + 16 + body:poff + 16 + body + 64] = sig
        rehash_metadata(m)
        self.assertNotEqual(self._run_with_metadata(m), 42)

    def test_policy_version_mismatch_rejected(self):
        keys = md.load_keys()
        m = bytearray(self.meta)
        tlvs = tlv_map(bytes(m))
        poff, _ = tlvs[md.TLV_POLICY_BLOB]
        # Header says 3, policy blob still says 2; policy signature valid for 2.
        struct.pack_into("<H", m, 6, 3)
        rehash_metadata(m)
        self.assertNotEqual(self._run_with_metadata(m), 42)

    def test_m1a_payload_encrypted_and_runs(self):
        out = self.tmpdir / "sample_m1a.exe"
        rep = packer.pack_file(self.orig_path, out, mode="m1a")
        b = out.read_bytes()
        pe = parse_pe(b)
        orig = parse_pe(self.orig_path.read_bytes())
        # The OEP section's first bytes must be ciphertext now.
        self.assertNotEqual(b[pe.sections[0].raw_offset:pe.sections[0].raw_offset + 16],
                            orig.data[orig.sections[0].raw_offset:orig.sections[0].raw_offset + 16])
        meta, off, shell, _ = extract_meta(b)
        tlvs = tlv_map(meta)
        poff, _ = tlvs[md.TLV_PAYLOAD]
        rva, size, cipher = struct.unpack_from("<IIH", meta, poff)
        self.assertEqual(cipher, 1)
        self.assertGreater(size, 0)
        self.assertEqual(rva, pe.sections[0].virtual_address)
        r = self._wine_run(out)
        self.assertEqual(r.returncode, 42, r.stderr[-500:])

    def test_m1a_ciphertext_tamper_rejected(self):
        out = self.tmpdir / "sample_m1a_tamper.exe"
        packer.pack_file(self.orig_path, out, mode="m1a")
        b = bytearray(out.read_bytes())
        pe = parse_pe(bytes(b))
        # Flip a byte inside the encrypted primary section raw data.
        b[pe.sections[0].raw_offset] ^= 1
        p = self.tmpdir / "sample_m1a_bad.exe"
        p.write_bytes(b)
        self.assertNotEqual(self._wine_run(p).returncode, 42)

    def test_m1b_full_payload_restores_iat_and_runs(self):
        out = self.tmpdir / "sample_m1b.exe"
        packer.pack_file(self.orig_path, out, mode="m1b")
        b = out.read_bytes()
        meta, off, shell, pe = extract_meta(b)
        tlvs = tlv_map(meta)
        poff, _ = tlvs[md.TLV_PAYLOAD]
        rva, size, cipher, reserved = struct.unpack_from("<IIHH", meta, poff)
        self.assertEqual(cipher, 1)
        self.assertEqual(reserved, 1)
        self.assertGreater(size, 0)
        self.assertGreaterEqual(rva, shell.virtual_address)
        orig = parse_pe(self.orig_path.read_bytes())
        os_sec = orig.sections[0]
        # The packed file must not retain the original section plaintext.
        self.assertEqual(b[os_sec.raw_offset:os_sec.raw_offset + 16], b"\x00" * 16)
        r = self._wine_run(out)
        self.assertEqual(r.returncode, 42, r.stderr[-500:])

    def test_m1b_payload_blob_tamper_rejected(self):
        out = self.tmpdir / "sample_m1b_blob_tamper.exe"
        packer.pack_file(self.orig_path, out, mode="m1b")
        b = bytearray(out.read_bytes())
        meta, _, shell, _ = extract_meta(bytes(b))
        tlvs = tlv_map(meta)
        poff, _ = tlvs[md.TLV_PAYLOAD]
        rva, size, cipher, reserved = struct.unpack_from("<IIHH", meta, poff)
        self.assertEqual((cipher, reserved), (1, 1))
        blob_off = shell.raw_offset + (rva - shell.virtual_address)
        b[blob_off + 10] ^= 1
        p = self.tmpdir / "sample_m1b_blob_bad.exe"
        p.write_bytes(b)
        self.assertNotEqual(self._wine_run(p).returncode, 42)

    def test_m1b_loads_nondefault_import_dll(self):
        sample = ROOT / "build/samples/sample_winmm.exe"
        out = self.tmpdir / "sample_winmm_m1b.exe"
        packer.pack_file(sample, out, mode="m1b")
        r = self._wine_run(out)
        self.assertEqual(r.returncode, 42, r.stderr[-500:])

    def test_m1b_applies_original_relocations_when_rebased(self):
        sample = ROOT / "build/samples/sample_reloc.exe"
        out = self.tmpdir / "sample_reloc_m1b.exe"
        packer.pack_file(sample, out, mode="m1b")
        b = bytearray(out.read_bytes())
        pe = parse_pe(bytes(b))
        struct.pack_into("<Q", b, pe.opt + 24, 0x150000000)
        refresh_outer_header_hash(b)
        p = self.tmpdir / "sample_reloc_m1b_rebased.exe"
        p.write_bytes(b)
        r = self._wine_run(p)
        self.assertEqual(r.returncode, 42, r.stderr[-500:])

    def test_m1b_compressed_payload_and_runs(self):
        sample = ROOT / "build/samples/sample_pad.exe"
        out = self.tmpdir / "sample_pad_m1b.exe"
        packer.pack_file(sample, out, mode="m1b")
        meta, _, _, pe = extract_meta(out.read_bytes())
        tlvs = tlv_map(meta)
        poff, _ = tlvs[md.TLV_PAYLOAD]
        rva, size, cipher, reserved = struct.unpack_from("<IIHH", meta, poff)
        self.assertEqual((cipher, reserved & 3), (1, 3))
        self.assertLess(size, 1000)
        r = self._wine_run(out)
        self.assertEqual(r.returncode, 42, r.stderr[-500:])

    def test_builder_rejects_bad_inputs(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x"
            p.write_bytes(b"MZ" + b"0" * 100)
            with self.assertRaises(Exception):
                packer.pack_file(p, Path(d) / "y")

    def test_builder_rejects_dll(self):
        b = bytearray(self.orig_path.read_bytes())
        pe = parse_pe(self.orig_path.read_bytes())
        struct.pack_into("<H", b, pe.coff + 18, pe.characteristics | 0x2000)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "dll.exe"
            p.write_bytes(b)
            with self.assertRaisesRegex(Exception, "E_DLL_UNSUPPORTED"):
                packer.pack_file(p, Path(d) / "out.exe")

    def test_policy_version_floor(self):
        keys = md.load_keys()
        layout = __import__("json").loads((ROOT / "build/stub/stub_layout.json").read_text())
        stub_img = bytearray((ROOT / "build/stub/stub_image.bin").read_bytes())
        pe = parse_pe(self.orig_path.read_bytes())
        stub_hash = __import__("hashlib").sha256(bytes(stub_img)).digest()
        meta = md.build_metadata(pe, layout, stub_hash, self.pe.sections[-1].virtual_address,
                                 policy_version=0, keys=keys)
        with self.assertRaises(ValueError):
            md.verify_metadata_for_test(meta, keys)


if __name__ == "__main__":
    unittest.main()
