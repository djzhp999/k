"""M2a tests: exception dir, TLS callbacks, certificate stripping, LoadConfig allowance."""
from __future__ import annotations
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from builder.pe import parse_pe  # noqa: E402
from builder import metadata as md  # noqa: E402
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


def find_wine32():
    v = os.environ.get("WINE32")
    if v and Path(v).exists():
        return v
    c = Path.home() / ".local/tools/wine9/wine-9.0-amd64/bin/wine32-local"
    return str(c) if c.exists() else None


def wine32_env():
    env = dict(os.environ)
    lib = Path(os.environ.get("WINE32_LIBS", str(Path.home() / ".local/lib32/lib/i386-linux-gnu")))
    if lib.exists():
        old = env.get("LD_LIBRARY_PATH")
        env["LD_LIBRARY_PATH"] = str(lib) + ((":" + old) if old else "")
    env.setdefault("WINEDLLPATH", str(Path.home() / ".local/tools/wine9/wine-9.0-amd64/lib/wine"))
    env.setdefault("WINEPREFIX", str(Path.home() / ".wine9-32"))
    env["WINEARCH"] = "win32"
    env.setdefault("WINEDEBUG", "-all")
    env.setdefault("WINEDLLOVERRIDES", "winedbg.exe=d")
    return env


class M2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for script in ("gen_keys.py", "build_stub.py", "build_sample.py", "build_cpp.py"):
            if script == "gen_keys.py" and (ROOT / "keys/release_priv.bin").exists():
                continue
            r = run([sys.executable, str(ROOT / "tools" / script)])
            if r.returncode:
                raise RuntimeError(script + "\n" + r.stdout + r.stderr)
        cls.wine64 = find_wine64()
        cls.wine32 = find_wine32()
        cls.env32 = wine32_env()
        cls.tmp = tempfile.TemporaryDirectory(prefix="shell-m2-")
        cls.tmpdir = Path(cls.tmp.name)
        cls.s_exit = ROOT / "build/samples/sample_exit42.exe"
        cls.s_exit32 = ROOT / "build/samples/sample_exit42_x86.exe"
        cls.s_eh = ROOT / "build/samples/sample_eh.exe"
        cls.s_tls = ROOT / "build/samples/sample_tls.exe"
        cls.s_tls32 = ROOT / "build/samples/sample_tls_x86.exe"
        cls.s_res = ROOT / "build/samples/sample_res.exe"
        cls.s_res32 = ROOT / "build/samples/sample_res_x86.exe"
        cls.s_cfg = ROOT / "build/samples/sample_cfg.exe"
        cls.s_cfg32 = ROOT / "build/samples/sample_cfg_x86.exe"
        cls.s_delay64 = ROOT / "build/samples/sample_delay_x64.exe"
        cls.s_delay32 = ROOT / "build/samples/sample_delay_x86.exe"
        cls.s_rebase32 = ROOT / "build/samples/sample_x86_rebase.exe"

    def _run64(self, exe):
        if not self.wine64:
            self.skipTest("Wine64 not available")
        return subprocess.run([self.wine64, str(exe)], env=dict(
            os.environ, WINEDEBUG="-all", WINEDLLOVERRIDES="winedbg.exe=d",
            WINEARCH="win64", WINEPREFIX=str(Path.home() / ".wine9")),
            capture_output=True, text=True, timeout=120)

    def _run32(self, exe):
        if not self.wine32:
            self.skipTest("32-bit Wine wrapper not available")
        return subprocess.run([self.wine32, str(exe)], env=self.env32,
                              capture_output=True, text=True, timeout=120)

    def test_exception_directory_m1b(self):
        out = self.tmpdir / "eh.exe"
        packer.pack_file(self.s_eh, out, mode="m1b")
        self.assertEqual(self._run64(out).returncode, 42)

    def test_tls_callbacks_x64(self):
        out = self.tmpdir / "tls64.exe"
        packer.pack_file(self.s_tls, out, mode="m1b")
        self.assertEqual(self._run64(out).returncode, 43)

    def test_tls_callbacks_x86(self):
        out = self.tmpdir / "tls32.exe"
        packer.pack_file(self.s_tls32, out, mode="m1b")
        self.assertEqual(self._run32(out).returncode, 43)

    def test_certificate_table_is_stripped(self):
        orig = self.s_exit.read_bytes()
        pe = parse_pe(orig)
        cert = bytes((i * 7) & 0xFF for i in range(256))
        b = bytearray(orig) + cert
        struct.pack_into("<II", b, pe.data_dir_offset + 4 * 8, len(orig), len(cert))
        signed = self.tmpdir / "signed.exe"
        signed.write_bytes(b)
        out = self.tmpdir / "signed_m1b.exe"
        packer.pack_file(signed, out, mode="m1b")
        out_pe = parse_pe(out.read_bytes())
        self.assertEqual(out_pe.datadir(4), (0, 0))
        self.assertEqual(self._run64(out).returncode, 42)

    def test_x86_aslr_rebase(self):
        out = self.tmpdir / "rebase32.exe"
        packer.pack_file(self.s_rebase32, out, mode="m1b")
        pe = parse_pe(out.read_bytes())
        self.assertTrue(pe.dll_characteristics & 0x40)
        self.assertNotEqual(pe.datadir(5), (0, 0))
        self.assertEqual(self._run32(out).returncode, 42)

    def test_cpp_x86_aslr_rebase(self):
        if not self.wine64:
            self.skipTest("Wine64 not available")
        env = dict(os.environ, WINEDEBUG="-all", WINEDLLOVERRIDES="winedbg.exe=d",
                   WINEARCH="win64", WINEPREFIX=str(Path.home() / ".wine9"))
        out = self.tmpdir / "rebase32_cpp.exe"
        r = run([self.wine64, str(ROOT / "dist/shellpack.exe"), str(self.s_rebase32),
                 str(out), "--m1b"], env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self._run32(out).returncode, 42)

    def test_delay_imports_x64(self):
        out = self.tmpdir / "delay64.exe"
        packer.pack_file(self.s_delay64, out, mode="m1b")
        self.assertEqual(parse_pe(out.read_bytes()).datadir(13), (0, 0))
        self.assertEqual(self._run64(out).returncode, 42)

    def test_delay_imports_x86(self):
        out = self.tmpdir / "delay32.exe"
        packer.pack_file(self.s_delay32, out, mode="m1b")
        self.assertEqual(parse_pe(out.read_bytes()).datadir(13), (0, 0))
        self.assertEqual(self._run32(out).returncode, 42)

    def test_resources_x64(self):
        out = self.tmpdir / "res64.exe"
        packer.pack_file(self.s_res, out, mode="m1b")
        self.assertEqual(self._run64(out).returncode, 42)

    def test_resources_x86(self):
        out = self.tmpdir / "res32.exe"
        packer.pack_file(self.s_res32, out, mode="m1b")
        self.assertEqual(self._run32(out).returncode, 42)

    def test_cfg_load_config_copy_tamper_rejected(self):
        import struct
        out = self.tmpdir / "cfg_tamper.exe"
        packer.pack_file(self.s_cfg, out, mode="m1b")
        b = bytearray(out.read_bytes())
        pe = parse_pe(bytes(b))
        sh = pe.sections[-1]
        meta_off = sh.raw_offset + 0x10000
        meta_size = struct.unpack_from("<I", b, meta_off + 8)[0]
        count = struct.unpack_from("<I", b, meta_off + 12)[0]
        lm = None
        for i in range(count):
            t, _, off, sz, _ = struct.unpack_from("<HHIII", b, meta_off + 32 + i * 16)
            if t == 0x0011:
                lm = b[meta_off + off:meta_off + off + sz]
                break
        self.assertIsNotNone(lm)
        shell_rva, shell_size = struct.unpack_from("<II", lm, 0)
        file_off = sh.raw_offset + (shell_rva - sh.virtual_address)
        b[file_off] ^= 0x01
        p = self.tmpdir / "cfg_tamper_bad.exe"
        p.write_bytes(b)
        self.assertNotEqual(self._run64(p).returncode, 42)

    def test_cfg_shell_load_config_x86(self):
        out = self.tmpdir / "cfg32.exe"
        packer.pack_file(self.s_cfg32, out, mode="m1b")
        src_pe = parse_pe(self.s_cfg32.read_bytes())
        out_pe = parse_pe(out.read_bytes())
        self.assertNotEqual(out_pe.datadir(10), src_pe.datadir(10))
        self.assertEqual(self._run32(out).returncode, 42)

    def test_cfg_shell_load_config_runs(self):
        out = self.tmpdir / "cfg.exe"
        packer.pack_file(self.s_cfg, out, mode="m1b")
        src_pe = parse_pe(self.s_cfg.read_bytes())
        out_pe = parse_pe(out.read_bytes())
        self.assertNotEqual(out_pe.datadir(10), src_pe.datadir(10))
        data = out.read_bytes()
        shell = out_pe.sections[-1]
        meta = data[shell.raw_offset + 0x10000:]
        size = struct.unpack_from("<I", meta, 8)[0]
        meta = meta[:size]
        count = struct.unpack_from("<I", meta, 12)[0]
        types = {struct.unpack_from("<H", meta, 32 + i * 16)[0] for i in range(count)}
        self.assertIn(0x0011, types)
        self.assertEqual(self._run64(out).returncode, 42)

    def test_overlay_is_preserved_after_shell(self):
        orig = self.s_exit.read_bytes()
        overlay = b"OVERLAY-DATA-" * 100
        src = self.tmpdir / "overlay.exe"
        src.write_bytes(orig + overlay)
        out = self.tmpdir / "overlay_m1b.exe"
        packer.pack_file(src, out, mode="m1b")
        self.assertTrue(out.read_bytes().endswith(overlay))
        self.assertEqual(self._run64(out).returncode, 42)

    def test_overlay_tamper_rejected_x64(self):
        orig = self.s_exit.read_bytes()
        overlay = b"OVERLAY-DATA-" * 100
        src = self.tmpdir / "overlay_tamper_src.exe"
        src.write_bytes(orig + overlay)
        out = self.tmpdir / "overlay_tamper.exe"
        packer.pack_file(src, out, mode="m1b")
        b = bytearray(out.read_bytes())
        b[-1] ^= 1
        bad = self.tmpdir / "overlay_tamper_bad.exe"
        bad.write_bytes(b)
        self.assertNotEqual(self._run64(bad).returncode, 42)

    def test_cpp_overlay_integrity(self):
        if not self.wine64:
            self.skipTest("Wine64 not available")
        env = dict(os.environ, WINEDEBUG="-all", WINEDLLOVERRIDES="winedbg.exe=d",
                   WINEARCH="win64", WINEPREFIX=str(Path.home() / ".wine9"))
        overlay = b"CPP-OVERLAY-" * 100
        src = self.tmpdir / "cpp_overlay_src.exe"
        src.write_bytes(self.s_exit.read_bytes() + overlay)
        out = self.tmpdir / "cpp_overlay.exe"
        r = run([self.wine64, str(ROOT / "dist/shellpack.exe"), str(src), str(out), "--m1b"], env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self._run64(out).returncode, 42)
        b = bytearray(out.read_bytes()); b[-1] ^= 1
        bad = self.tmpdir / "cpp_overlay_bad.exe"; bad.write_bytes(b)
        self.assertNotEqual(self._run64(bad).returncode, 42)

    def test_overlay_integrity_x86(self):
        overlay = b"OVERLAY-X86-DATA-" * 100
        src = self.tmpdir / "overlay32_src.exe"
        src.write_bytes(self.s_exit32.read_bytes() + overlay)
        out = self.tmpdir / "overlay32.exe"
        packer.pack_file(src, out, mode="m1b")
        self.assertEqual(self._run32(out).returncode, 42)
        b = bytearray(out.read_bytes())
        b[-1] ^= 1
        bad = self.tmpdir / "overlay32_bad.exe"
        bad.write_bytes(b)
        self.assertNotEqual(self._run32(bad).returncode, 42)

    def test_loadconfig_directory_is_allowed(self):
        # A synthetic directory value is enough: the builder must zero it for
        # the Loader and restore the original header after payload restore.
        orig = self.s_exit.read_bytes()
        pe = parse_pe(orig)
        b = bytearray(orig)
        struct.pack_into("<II", b, pe.data_dir_offset + 10 * 8, 0x2000, 0x40)
        src = self.tmpdir / "loadcfg.exe"
        src.write_bytes(b)
        out = self.tmpdir / "loadcfg_m1b.exe"
        packer.pack_file(src, out, mode="m1b")
        self.assertEqual(self._run64(out).returncode, 42)

    def test_cpp_tls_and_exception(self):
        if not self.wine64:
            self.skipTest("Wine64 not available")
        env = dict(os.environ, WINEDEBUG="-all", WINEDLLOVERRIDES="winedbg.exe=d",
                   WINEARCH="win64", WINEPREFIX=str(Path.home() / ".wine9"))
        for src, want in ((self.s_eh, 42), (self.s_tls, 43), (self.s_cfg, 42)):
            out = self.tmpdir / ("cpp_" + src.stem + ".exe")
            r = run([self.wine64, str(ROOT / "dist/shellpack.exe"), str(src), str(out), "--m1b"], env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            rr = self._run64(out)
            self.assertEqual(rr.returncode, want, rr.stderr[-400:])


if __name__ == "__main__":
    unittest.main()
