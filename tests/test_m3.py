"""M3 tests: policy key rotation window and controlled failure basics."""
from __future__ import annotations
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from builder import packer  # noqa: E402


def run(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=240, **kwargs)


def find_wine64():
    for name in ("WINE64", "WINE"):
        v = os.environ.get(name)
        if v and Path(v).exists():
            return v
    c = Path.home() / ".local/tools/wine9/wine-9.0-amd64/bin/wine64"
    return str(c) if c.exists() else None


class M3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        r = run([sys.executable, str(ROOT / "tools/gen_keys.py")])
        if r.returncode:
            raise RuntimeError(r.stdout + r.stderr)
        for script in ("build_stub.py", "build_sample.py", "build_cpp.py"):
            r = run([sys.executable, str(ROOT / "tools" / script)])
            if r.returncode:
                raise RuntimeError(script + "\n" + r.stdout + r.stderr)
        cls.wine = find_wine64()
        cls.tmp = tempfile.TemporaryDirectory(prefix="shell-m3-")
        cls.tmpdir = Path(cls.tmp.name)
        cls.sample = ROOT / "build/samples/sample_exit42.exe"

    def _pack(self, name, version, signer):
        out = self.tmpdir / name
        packer.pack_file(self.sample, out, mode="m1b",
                         policy_version=version, policy_signer=signer)
        return out

    def _run64(self, exe):
        if not self.wine:
            self.skipTest("Wine64 not available")
        return subprocess.run([self.wine, str(exe)], env=dict(
            os.environ, WINEDEBUG="-all", WINEDLLOVERRIDES="winedbg.exe=d",
            WINEARCH="win64", WINEPREFIX=str(Path.home() / ".wine9")),
            capture_output=True, text=True, timeout=120)

    def test_policy_body_checks_tlv(self):
        import struct
        out = self._pack("body.exe", 1, "policy")
        data = out.read_bytes()
        pe = __import__("builder.pe", fromlist=["parse_pe"]).parse_pe(data)
        sh = pe.sections[-1]
        meta_off = sh.raw_offset + 0x10000
        meta_size = struct.unpack_from("<I", data, meta_off + 8)[0]
        count = struct.unpack_from("<I", data, meta_off + 12)[0]
        poff = None
        for i in range(count):
            t, _, off, _sz, _crc = struct.unpack_from("<HHIII", data, meta_off + 32 + i * 16)
            if t == 0x000E:
                poff = meta_off + off
                break
        self.assertIsNotNone(poff)
        body_size = struct.unpack_from("<I", data, poff + 12)[0]
        self.assertEqual(body_size, 22)
        ty, ln, checks = struct.unpack_from("<HHI", data, poff + 16)
        self.assertEqual((ty, ln, checks), (1, 4, 15))
        ty2, ln2, resp = struct.unpack_from("<HHI", data, poff + 24)
        self.assertEqual((ty2, ln2, resp), (2, 4, 2))
        ty3, ln3, priv = struct.unpack_from("<HHH", data, poff + 32)
        self.assertEqual((ty3, ln3, priv), (3, 2, 0))

    def test_policy_current_key_before_window(self):
        out = self._pack("v1cur.exe", 1, "policy")
        self.assertEqual(self._run64(out).returncode, 42)

    def test_policy_middle_window_accepts_current_and_next(self):
        for name, signer in (("v2cur.exe", "policy"), ("v2next.exe", "policy_next")):
            out = self._pack(name, 2, signer)
            self.assertEqual(self._run64(out).returncode, 42)

    def test_policy_after_window_requires_next(self):
        out = self._pack("v4next.exe", 4, "policy_next")
        self.assertEqual(self._run64(out).returncode, 42)

    def test_policy_version_floor_rejected_by_builder(self):
        with self.assertRaises(Exception):
            self._pack("v0.exe", 0, "policy")

    def test_policy_builder_rejects_out_of_window_signatures(self):
        with self.assertRaises(Exception):
            self._pack("v4cur.exe", 4, "policy")
        with self.assertRaises(Exception):
            self._pack("v1next.exe", 1, "policy_next")

    def test_outer_header_tamper_rejected(self):
        import struct
        out = self._pack("hdr.exe", 1, "policy")
        b = bytearray(out.read_bytes())
        pe = __import__("builder.pe", fromlist=["parse_pe"]).parse_pe(bytes(b))
        # Checksum is not used by Windows Loader; it is covered only by the
        # metadata OUTER_HEADER_HASH, so modifying it reaches S1 and must fail.
        struct.pack_into("<I", b, pe.opt + 64,
                         struct.unpack_from("<I", b, pe.opt + 64)[0] ^ 0x12345678)
        p = self.tmpdir / "hdr_tamper.exe"
        p.write_bytes(b)
        self.assertNotEqual(self._run64(p).returncode, 42)

    def test_cpp_policy_window_and_stub_rejection(self):
        if not self.wine:
            self.skipTest("Wine64 not available")
        env = dict(os.environ, WINEDEBUG="-all", WINEDLLOVERRIDES="winedbg.exe=d",
                   WINEARCH="win64", WINEPREFIX=str(Path.home() / ".wine9"))
        good = self.tmpdir / "cpp_v4next.exe"
        r = run([self.wine, str(ROOT / "dist/shellpack.exe"), str(self.sample),
                 str(good), "--m1b", "--policy-version", "4", "--policy-next"], env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self._run64(good).returncode, 42)
        bad = self.tmpdir / "cpp_v4cur.exe"
        r = run([self.wine, str(ROOT / "dist/shellpack.exe"), str(self.sample),
                 str(bad), "--m1b", "--policy-version", "4"], env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotEqual(self._run64(bad).returncode, 42)

    def test_stub_controlled_failure_exit_nonzero(self):
        # Mutate an unauthenticated OEP field: Stub must fail via NtTerminateProcess
        # (or fall back to ud2), never 42 and never a zero exit.
        out = self._pack("tamper.exe", 1, "policy")
        b = bytearray(out.read_bytes())
        pe = __import__("builder.pe", fromlist=["parse_pe"]).parse_pe(bytes(b))
        sh = pe.sections[-1]
        meta_off = sh.raw_offset + 0x10000
        # OEP TLV offset is found by scanning the metadata table.
        import struct
        meta_size = struct.unpack_from("<I", b, meta_off + 8)[0]
        count = struct.unpack_from("<I", b, meta_off + 12)[0]
        oep_off = None
        for i in range(count):
            t, _, off, _sz, _crc = struct.unpack_from("<HHIII", b, meta_off + 32 + i * 16)
            if t == 3:
                oep_off = meta_off + off
                break
        self.assertIsNotNone(oep_off)
        b[oep_off] ^= 1
        p = self.tmpdir / "tamper_bad.exe"
        p.write_bytes(b)
        r = self._run64(p)
        self.assertNotEqual(r.returncode, 42)
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
