#!/usr/bin/env python3
"""Build minimal x64 and x86 samples used by tests."""
from __future__ import annotations
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TOOLCHAIN = ROOT.parent / ".local/tools/llvm-mingw/llvm-mingw-20261215-ucrt-ubuntu-22.04-x86_64/bin"
TOOLCHAIN = Path(os.environ.get("LLVM_MINGW_BIN", str(DEFAULT_TOOLCHAIN)))
CC64 = TOOLCHAIN / "x86_64-w64-mingw32-clang"
CC32 = TOOLCHAIN / "i686-w64-mingw32-clang"


def compile_one(outdir: Path, cc: Path, outname: str, srcname: str, libs: list[str]) -> None:
    cmd = [
        str(cc), "-O2", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-nostdlib", "-s", "-Wl,--entry=mainCRTStartup", "-Wl,--subsystem,console",
        "-Wl,--no-insert-timestamp", "-o", str(outdir / outname),
        str(ROOT / "samples" / srcname), *libs,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit(1)
    print(f"sample: {outdir / outname}")


def main() -> int:
    outdir = ROOT / "build/samples"
    outdir.mkdir(parents=True, exist_ok=True)
    targets = [
        ("sample_exit42.exe", "sample_exit42.c", ["-lkernel32"]),
        ("sample_winmm.exe", "sample_winmm.c", ["-lwinmm", "-lkernel32"]),
        ("sample_reloc.exe", "sample_reloc.c", ["-lkernel32"]),
        ("sample_pad.exe", "sample_pad.c", ["-lkernel32"]),
    ]
    for outname, srcname, libs in targets:
        compile_one(outdir, CC64, outname, srcname, libs)
    x86_targets = [
        ("sample_exit42_x86.exe", "sample_exit42.c", ["-lkernel32"]),
        ("sample_winmm_x86.exe", "sample_winmm.c", ["-lwinmm", "-lkernel32"]),
        ("sample_reloc_x86.exe", "sample_reloc.c", ["-lkernel32"]),
        ("sample_pad_x86.exe", "sample_pad.c", ["-lkernel32"]),
    ]
    for outname, srcname, libs in x86_targets:
        compile_one(outdir, CC32, outname, srcname, libs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
