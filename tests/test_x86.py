"""x86 (PE32) end-to-end tests. Requires a 32-bit Wine runtime."""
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


def find_wine64() -> str | None:
    for name in ("WINE64", "WINE"):
        v = os.environ.get(name)
        if v and Path(v).exists():
            return v
    for c in (Path.home() / ".local/tools/wine9/wine-9.0-amd64/bin/wine64",):
        if c.exists():
            return str(c)
    return None


def find_wine32() -> str | None:
    v = os.environ.get("WINE32")
    if v and Path(v).exists():
        return v
    c = Path.home() / ".local/tools/wine9/wine-9.0-amd64/bin/wine32-local"
    return str(c) if c.exists() else None


def wine32_env() -> dict:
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


class X86Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (ROOT / "keys/release_priv.bin").exists():
            r = run([sys.executable, str(ROOT / "tools/gen_keys.py")])
            if r.returncode:
                raise RuntimeError(r.stdout + r.stderr)
        r = run([sys.executable, str(ROOT / "tools/build_stub.py")])
        if r.returncode:
            raise RuntimeError(r.stdout + r.stderr)
        x86 = ROOT / "build/samples/sample_exit42_x86.exe"
        if not x86.exists():
            r = run([sys.executable, str(ROOT / "tools/build_sample.py")])
            if r.returncode:
                raise RuntimeError(r.stdout + r.stderr)
        r = run([sys.executable, str(ROOT / "tools/build_cpp.py")])
        if r.returncode:
            raise RuntimeError(r.stdout + r.stderr)
        cls.wine32 = find_wine32()
        cls.wine64 = find_wine64()
        cls.env32 = wine32_env()
        cls.tmp = tempfile.TemporaryDirectory(prefix="shell-x86-")
        cls.tmpdir = Path(cls.tmp.name)
        cls.sample = ROOT / "build/samples/sample_exit42_x86.exe"
        cls.sample_winmm = ROOT / "build/samples/sample_winmm_x86.exe"
        cls.sample_pad = ROOT / "build/samples/sample_pad_x86.exe"

    def _run32(self, exe: Path) -> subprocess.CompletedProcess:
        if not self.wine32:
            self.skipTest("32-bit Wine wrapper not available")
        return subprocess.run([self.wine32, str(exe)], env=self.env32,
                              capture_output=True, text=True, timeout=120)

    def test_x86_m0_runs(self):
        out = self.tmpdir / "m0.exe"
        packer.pack_file(self.sample, out, mode="m0")
        self.assertEqual(self._run32(out).returncode, 42)

    def test_x86_m1b_runs(self):
        out = self.tmpdir / "m1b.exe"
        packer.pack_file(self.sample, out, mode="m1b")
        meta, _, _, _ = _extract(out.read_bytes())
        rva, size, cipher, reserved = struct.unpack_from("<IIHH", meta, _payload_off(meta))
        self.assertEqual(cipher, 1)
        self.assertEqual(reserved & 1, 1)
        self.assertEqual(self._run32(out).returncode, 42)

    def test_x86_m1b_loads_nondefault_dll(self):
        out = self.tmpdir / "winmm.exe"
        packer.pack_file(self.sample_winmm, out, mode="m1b")
        self.assertEqual(self._run32(out).returncode, 42)

    def test_x86_m1b_compressed(self):
        out = self.tmpdir / "pad.exe"
        packer.pack_file(self.sample_pad, out, mode="m1b")
        meta, _, _, _ = _extract(out.read_bytes())
        rva, size, cipher, reserved = struct.unpack_from("<IIHH", meta, _payload_off(meta))
        self.assertEqual((cipher, reserved & 3), (1, 3))
        self.assertEqual(self._run32(out).returncode, 42)

    def test_cpp_x86_m1b(self):
        if not self.wine64:
            self.skipTest("Wine64 not available")
        out = ROOT / "build/cpp/test_x86_m1b.exe"
        r = run([self.wine64, str(ROOT / "dist/shellpack.exe"), str(self.sample),
                 str(out), "--m1b"], env=dict(os.environ, WINEDLLOVERRIDES="winedbg.exe=d",
                                             WINEDEBUG="-all", WINEARCH="win64",
                                             WINEPREFIX=str(Path.home() / ".wine9")))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self._run32(out).returncode, 42)


def _extract(b: bytes):
    pe = parse_pe(b)
    shell = [s for s in pe.sections if s.name == ".shl"][-1]
    meta_off = shell.raw_offset + 0x10000
    size = struct.unpack_from("<I", b, meta_off + 8)[0]
    return b[meta_off:meta_off + size], meta_off, shell, pe


def _payload_off(meta: bytes) -> int:
    count = struct.unpack_from("<I", meta, 12)[0]
    for i in range(count):
        t, _, off, sz, _ = struct.unpack_from("<HHIII", meta, 32 + i * 16)
        if t == md.TLV_PAYLOAD:
            return off
    raise AssertionError("PAYLOAD TLV missing")


if __name__ == "__main__":
    unittest.main()
