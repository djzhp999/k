"""Optional .NET/CLR tests.  Skipped when Wine Mono is not installed."""
from __future__ import annotations
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from builder import packer  # noqa: E402


def find_wine64():
    for name in ("WINE64", "WINE"):
        v = os.environ.get(name)
        if v and Path(v).exists():
            return v
    c = Path.home() / ".local/tools/wine9/wine-9.0-amd64/bin/wine64"
    return str(c) if c.exists() else None


def find_wine32():
    c = Path.home() / ".local/tools/wine9/wine-9.0-amd64/bin/wine32-local"
    return str(c) if c.exists() else None


def has_mono(prefix: Path) -> bool:
    return (prefix / "drive_c/windows/mono/mono-2.0/lib/mono/4.5/csc.exe").exists()


class ClrTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.wine64 = find_wine64()
        cls.wine32 = find_wine32()
        cls.prefix64 = Path.home() / ".wine9"
        cls.prefix32 = Path.home() / ".wine9-32"
        cls.tmp = tempfile.TemporaryDirectory(prefix="shell-clr-")
        cls.tmpdir = Path(cls.tmp.name)
        cls.x64 = ROOT / "samples/sample_clr_x64.exe"
        cls.x86 = ROOT / "samples/sample_clr_x86.exe"

    def _run64(self, exe):
        env = dict(os.environ, WINEDEBUG="-all", WINEDLLOVERRIDES="winedbg.exe=d",
                   WINEARCH="win64", WINEPREFIX=str(self.prefix64))
        return subprocess.run([self.wine64, str(exe)], env=env, capture_output=True,
                              text=True, timeout=120)

    def _run32(self, exe):
        env = dict(os.environ, WINEDEBUG="-all", WINEDLLOVERRIDES="winedbg.exe=d",
                   WINEARCH="win32", WINEPREFIX=str(self.prefix32),
                   LD_LIBRARY_PATH=str(Path.home() / ".local/lib32/lib/i386-linux-gnu"),
                   WINEDLLPATH=str(Path.home() / ".local/tools/wine9/wine-9.0-amd64/lib/wine"))
        return subprocess.run([self.wine32, str(exe)], env=env, capture_output=True,
                              text=True, timeout=120)

    def test_clr_x64_with_generated_config(self):
        if not (self.wine64 and has_mono(self.prefix64)):
            self.skipTest("Wine64/Wine Mono not available")
        out = self.tmpdir / "clr64_out.exe"
        packer.pack_file(self.x64, out, mode="m1b")
        cfg = Path(str(out) + ".config")
        self.assertTrue(cfg.exists())
        self.assertIn("supportedRuntime", cfg.read_text(encoding="utf-8"))
        r = self._run64(out)
        self.assertEqual(r.returncode, 42, r.stdout + r.stderr)
        self.assertIn("hello-from-dotnet", r.stdout)

    def test_clr_x64_autocreates_missing_config(self):
        if not (self.wine64 and has_mono(self.prefix64)):
            self.skipTest("Wine64/Wine Mono not available")
        out = self.tmpdir / "clr64_autocfg.exe"
        packer.pack_file(self.x64, out, mode="m1b")
        cfg = Path(str(out) + ".config")
        if cfg.exists():
            cfg.unlink()
        r = self._run64(out)
        self.assertEqual(r.returncode, 42, r.stdout + r.stderr)
        self.assertTrue(cfg.exists())
        self.assertIn("supportedRuntime", cfg.read_text(encoding="utf-8"))

    def test_clr_x86_with_generated_config(self):
        if not (self.wine32 and has_mono(self.prefix32)):
            self.skipTest("Wine32/Wine Mono not available")
        out = self.tmpdir / "clr32_out.exe"
        packer.pack_file(self.x86, out, mode="m1b")
        self.assertTrue(Path(str(out) + ".config").exists())
        r = self._run32(out)
        self.assertEqual(r.returncode, 42, r.stdout + r.stderr)
        self.assertIn("hello-from-dotnet", r.stdout)

    def test_clr_cpp_builder(self):
        if not (self.wine64 and has_mono(self.prefix64)):
            self.skipTest("Wine64/Wine Mono not available")
        out = self.tmpdir / "clr64_cpp_out.exe"
        env = dict(os.environ, WINEDEBUG="-all", WINEDLLOVERRIDES="winedbg.exe=d",
                   WINEARCH="win64", WINEPREFIX=str(self.prefix64))
        r = subprocess.run([self.wine64, str(ROOT / "dist/shellpack.exe"), str(self.x64),
                            str(out), "--m1b"], env=env, capture_output=True, text=True,
                           timeout=240)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        rr = self._run64(out)
        self.assertEqual(rr.returncode, 42, rr.stdout + rr.stderr)
        self.assertIn("hello-from-dotnet", rr.stdout)


if __name__ == "__main__":
    unittest.main()
