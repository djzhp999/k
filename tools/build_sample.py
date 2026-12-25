#!/usr/bin/env python3
"""Build the minimal x64 samples used by tests."""
from __future__ import annotations
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_TOOLCHAIN = ROOT.parent / ".local/tools/llvm-mingw/llvm-mingw-20261215-ucrt-ubuntu-22.04-x86_64/bin"
TOOLCHAIN = Path(os.environ.get("LLVM_MINGW_BIN", str(DEFAULT_TOOLCHAIN)))
CC = TOOLCHAIN / "x86_64-w64-mingw32-clang"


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
        cmd = [
            str(CC), "-O2", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
            "-nostdlib", "-s", "-Wl,--entry=mainCRTStartup", "-Wl,--subsystem,console",
            "-Wl,--no-insert-timestamp", "-o", str(outdir / outname),
            str(ROOT / "samples" / srcname), *libs,
        ]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            sys.stderr.write(r.stdout + r.stderr)
            return 1
        print(f"sample: {outdir / outname}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
