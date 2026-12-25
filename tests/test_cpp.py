"""C++ (Win32) builder core tests: C++ CLI output is verified by the Python verifier and Wine."""
from __future__ import annotations
import os
import shutil
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from builder.pe import parse_pe  # noqa: E402
from builder import metadata as md  # noqa: E402


def run(cmd, **kwargs):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=180, **kwargs)


def find_wine() -> str | None:
    for name in ("WINE64", "WINE"):
        v = os.environ.get(name)
        if v and Path(v).exists():
            return v
    for c in (
        Path.home() / ".local/tools/wine9/wine-9.0-amd64/bin/wine64",
        Path("/data/dsh/home/.local/tools/wine9/wine-9.0-amd64/bin/wine64"),
    ):
        if c.exists():
            return str(c)
    return shutil.which("wine64") or shutil.which("wine")


def wine_env():
    env = dict(os.environ)
    env.setdefault("WINEDEBUG", "-all")
    env.setdefault("WINEDLLOVERRIDES", "winedbg.exe=d")
    env.setdefault("WINEARCH", "win64")
    env.setdefault("WINEPREFIX", str(Path.home() / ".wine9"))
    return env


class CppBuilderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (ROOT / "keys/release_priv.bin").exists():
            r = run([sys.executable, str(ROOT / "tools/gen_keys.py")])
            if r.returncode:
                raise RuntimeError(r.stdout + r.stderr)
        r = run([sys.executable, str(ROOT / "tools/build_stub.py")])
        if r.returncode:
            raise RuntimeError(r.stdout + r.stderr)
        samples = [ROOT / "build/samples" / n for n in
                   ("sample_exit42.exe", "sample_winmm.exe", "sample_reloc.exe", "sample_pad.exe",
                    "sample_exit42_x86.exe")]
        if not all(p.exists() for p in samples):
            r = run([sys.executable, str(ROOT / "tools/build_sample.py")])
            if r.returncode:
                raise RuntimeError(r.stdout + r.stderr)
        r = run([sys.executable, str(ROOT / "tools/build_cpp.py")])
        if r.returncode:
            raise RuntimeError(r.stdout + r.stderr)
        cls.wine = find_wine()
        cls.dist = ROOT / "dist"
        cls.sample = ROOT / "build/samples/sample_exit42.exe"
        cls.packed = ROOT / "build/cpp/test_packed.exe"
        cls.report = None

    def _wine(self, args: list[str], cwd: Path = ROOT, timeout: int = 120):
        if not self.wine:
            self.skipTest("Wine not available")
        return subprocess.run([self.wine, *args], cwd=cwd, capture_output=True,
                              text=True, env=wine_env(), timeout=timeout)

    def test_kw_selftest(self):
        from cryptography.hazmat.primitives.keywrap import aes_key_wrap
        r = self._wine(["dist/shellpack.exe", "--kw-selftest"])
        self.assertEqual(r.returncode, 0, r.stderr[-400:])
        lines = [ln.strip() for ln in r.stdout.splitlines() if len(ln.strip()) == 80]
        self.assertTrue(lines, r.stdout)
        expected = aes_key_wrap(bytes(range(32)), bytes(range(32, 64))).hex()
        self.assertEqual(lines[-1], expected)

    def test_cpp_header_growth(self):
        b = bytearray(self.sample.read_bytes())
        pe0 = parse_pe(bytes(b))
        h_end = pe0.section_table_offset + pe0.num_sections * 40
        if h_end + 40 > 0x200:
            self.skipTest("sample layout has no room for this tight-header fixture")
        struct.pack_into("<H", b, pe0.coff + 2, pe0.num_sections + 1)
        b[h_end:h_end + 40] = b"\x00" * 40
        struct.pack_into("<I", b, pe0.opt + 60, 0x200)
        b2 = bytearray(b[:0x200]) + bytearray(b[0x400:])
        for i in range(pe0.num_sections):
            o = pe0.section_table_offset + i * 40
            ptr = struct.unpack_from("<I", b2, o + 20)[0]
            if ptr:
                struct.pack_into("<I", b2, o + 20, ptr - 0x200)
        fixture = ROOT / "build/cpp/test_tight.exe"
        out = ROOT / "build/cpp/test_tight_packed.exe"
        fixture.write_bytes(b2)
        r = self._wine(["dist/shellpack.exe", "build/cpp/test_tight.exe",
                        "build/cpp/test_tight_packed.exe", "--data", "dist/data"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        a = parse_pe(b2)
        z = parse_pe(out.read_bytes())
        self.assertGreater(z.size_of_headers, a.size_of_headers)
        delta = z.size_of_headers - a.size_of_headers
        for old, new in zip(a.sections, z.sections):
            if old.raw_offset:
                self.assertEqual(new.raw_offset, old.raw_offset + delta)

    def test_gcm_selftest(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        r = self._wine(["dist/shellpack.exe", "--gcm-selftest"])
        self.assertEqual(r.returncode, 0, r.stderr[-400:])
        lines = [ln.strip() for ln in r.stdout.splitlines() if len(ln.strip()) == 232]
        self.assertTrue(lines, r.stdout)
        expected = AESGCM(bytes(range(32))).encrypt(bytes(range(12)), bytes(range(100)), None).hex()
        self.assertEqual(lines[-1], expected)

    def test_kw_unwrap_selftest(self):
        r = self._wine(["dist/shellpack.exe", "--kw-unwrap-selftest"])
        self.assertEqual(r.returncode, 0, r.stderr[-400:])
        self.assertIn("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f", r.stdout)

    def test_cpp_m1a_packs_and_runs(self):
        r = self._wine(["dist/shellpack.exe", "build/samples/sample_exit42.exe",
                        "build/cpp/test_m1a.exe", "--m1a"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = (ROOT / "build/cpp/test_m1a.exe").read_bytes()
        pe = parse_pe(data)
        shell = pe.sections[-1]
        meta = data[shell.raw_offset + 0x10000:]
        size = struct.unpack_from("<I", meta, 8)[0]
        meta = meta[:size]
        md.verify_metadata_for_test(meta, md.load_keys())
        r2 = self._wine(["build/cpp/test_m1a.exe"])
        self.assertEqual(r2.returncode, 42, r2.stderr[-400:])

    def test_cpp_m1b_full_payload_and_runs(self):
        r = self._wine(["dist/shellpack.exe", "build/samples/sample_exit42.exe",
                        "build/cpp/test_m1b.exe", "--m1b"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = (ROOT / "build/cpp/test_m1b.exe").read_bytes()
        pe = parse_pe(data)
        shell = pe.sections[-1]
        meta = data[shell.raw_offset + 0x10000:]
        size = struct.unpack_from("<I", meta, 8)[0]
        meta = meta[:size]
        md.verify_metadata_for_test(meta, md.load_keys())
        r2 = self._wine(["build/cpp/test_m1b.exe"])
        self.assertEqual(r2.returncode, 42, r2.stderr[-400:])

    def test_cpp_m1b_loads_nondefault_import_dll(self):
        r = self._wine(["dist/shellpack.exe", "build/samples/sample_winmm.exe",
                        "build/cpp/test_m1b_winmm.exe", "--m1b"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r2 = self._wine(["build/cpp/test_m1b_winmm.exe"])
        self.assertEqual(r2.returncode, 42, r2.stderr[-400:])

    def test_cpp_m1b_compressed_payload_and_runs(self):
        r = self._wine(["dist/shellpack.exe", "build/samples/sample_pad.exe",
                        "build/cpp/test_m1b_pad.exe", "--m1b"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = (ROOT / "build/cpp/test_m1b_pad.exe").read_bytes()
        pe = parse_pe(data)
        shell = pe.sections[-1]
        meta = data[shell.raw_offset + 0x10000:]
        size = struct.unpack_from("<I", meta, 8)[0]
        meta = meta[:size]
        md.verify_metadata_for_test(meta, md.load_keys())
        r2 = self._wine(["build/cpp/test_m1b_pad.exe"])
        self.assertEqual(r2.returncode, 42, r2.stderr[-400:])

    def test_cpp_cli_packs_and_runs(self):
        r = self._wine([
            "dist/shellpack.exe", "build/samples/sample_exit42.exe",
            "build/cpp/test_packed.exe",
        ])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        data = self.packed.read_bytes()
        pe = parse_pe(data)
        shell = pe.sections[-1]
        self.assertEqual(shell.name, ".shl")
        meta = data[shell.raw_offset + 0x10000:]
        size = struct.unpack_from("<I", meta, 8)[0]
        meta = meta[:size]
        md.verify_metadata_for_test(meta, md.load_keys())
        r2 = self._wine(["build/cpp/test_packed.exe"])
        self.assertEqual(r2.returncode, 42, r2.stderr[-400:])


if __name__ == "__main__":
    unittest.main()
