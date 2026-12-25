#!/usr/bin/env python3
"""Build minimal x64 and x86 samples used by tests."""
from __future__ import annotations
import os
import subprocess
import sys
from pathlib import Path
import struct

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
DEFAULT_TOOLCHAIN = ROOT.parent / ".local/tools/llvm-mingw/llvm-mingw-20261215-ucrt-ubuntu-22.04-x86_64/bin"
TOOLCHAIN = Path(os.environ.get("LLVM_MINGW_BIN", str(DEFAULT_TOOLCHAIN)))
CC64 = TOOLCHAIN / "x86_64-w64-mingw32-clang"
CC32 = TOOLCHAIN / "i686-w64-mingw32-clang"


def compile_one(outdir: Path, cc: Path, outname: str, srcname: str, libs: list[str],
                no_unwind: bool = True) -> None:
    unwind = ["-fno-unwind-tables", "-fno-asynchronous-unwind-tables"] if no_unwind else []
    cmd = [
        str(cc), "-O2", *unwind,
        "-nostdlib", "-s", "-Wl,--entry=mainCRTStartup", "-Wl,--subsystem,console",
        "-Wl,--no-insert-timestamp", "-o", str(outdir / outname),
        str(ROOT / "samples" / srcname), *libs,
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit(1)
    print(f"sample: {outdir / outname}")


def build_tls_sample(outdir: Path, cc: Path, outname: str) -> None:
    from builder.pe import parse_pe
    map_path = outdir / (outname + ".map")
    src = ROOT / "samples/sample_tls.c"
    cmd = [
        str(cc), "-O2", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-nostdlib", "-s", "-Wl,--entry=mainCRTStartup", "-Wl,--subsystem,console",
        "-Wl,--no-insert-timestamp", "-Wl,-Map=" + str(map_path),
        "-o", str(outdir / outname), str(src), "-lkernel32",
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit(1)
    tls_cb = None
    for line in map_path.read_text(errors="replace").splitlines():
        parts = line.split()
        if len(parts) >= 4 and "tls_cb" in parts[-1]:
            try:
                tls_cb = int(parts[0], 16)
            except ValueError:
                pass
    if tls_cb is None:
        raise SystemExit("tls_cb symbol not found in map")
    data = bytearray((outdir / outname).read_bytes())
    pe = parse_pe(bytes(data))
    rdata = next(s for s in pe.sections if s.name == ".rdata")
    dir_size = 40 if pe.x64 else 24
    step = 8 if pe.x64 else 4
    rdir_rva = (rdata.virtual_address + rdata.virtual_size + 15) // 16 * 16
    cb_rva = (rdir_rva + dir_size + 15) // 16 * 16
    new_vsize = cb_rva + step * 2 - rdata.virtual_address
    if new_vsize > rdata.raw_size:
        raise SystemExit("not enough .rdata slack for TLS fixture")
    for i, sec in enumerate(pe.sections):
        if sec.name == ".rdata":
            struct.pack_into("<I", data, pe.section_table_offset + i * 40 + 8, new_vsize)
    doff = rdata.raw_offset + (rdir_rva - rdata.virtual_address)
    coff = rdata.raw_offset + (cb_rva - rdata.virtual_address)
    if pe.x64:
        struct.pack_into("<QQQQII", data, doff, 0, 0, 0, pe.image_base + cb_rva, 0, 0)
        struct.pack_into("<QQ", data, coff, pe.image_base + tls_cb, 0)
    else:
        struct.pack_into("<IIIIII", data, doff, 0, 0, 0, pe.image_base + cb_rva, 0, 0)
        struct.pack_into("<II", data, coff, pe.image_base + tls_cb, 0)
    struct.pack_into("<II", data, pe.data_dir_offset + 9 * 8, rdir_rva, dir_size)
    (outdir / outname).write_bytes(data)
    print(f"sample TLS: {outdir / outname}")


def build_resource_sample(outdir: Path, cc: Path, windres: Path, outname: str) -> None:
    res_obj = outdir / (outname + ".res.o")
    r = subprocess.run([str(windres), "-I", str(ROOT / "samples"), "-i", str(ROOT / "samples/sample_res.rc"),
                        "-o", str(res_obj), "-O", "coff"], capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit(1)
    cmd = [
        str(cc), "-O2", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-nostdlib", "-s", "-Wl,--entry=mainCRTStartup", "-Wl,--subsystem,console",
        "-Wl,--no-insert-timestamp", "-o", str(outdir / outname),
        str(ROOT / "samples/sample_res.c"), str(res_obj), "-lkernel32",
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit(1)
    print(f"sample RES: {outdir / outname}")


def build_cfg_sample(outdir: Path, cc: Path, strip: Path, outname: str) -> None:
    raw = outdir / (outname + ".raw.exe")
    cmd = [
        str(cc), "-O2", "-mguard=cf", "-Wl,--subsystem,console",
        "-Wl,--no-insert-timestamp", "-o", str(raw),
        str(ROOT / "samples/sample_cfg.c"), "-lkernel32",
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit(1)
    r = subprocess.run([str(strip), "--strip-all", "-o", str(outdir / outname), str(raw)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit(1)
    raw.unlink(missing_ok=True)
    print(f"sample CFG: {outdir / outname}")


def build_x86_rebase_sample(outdir: Path, cc: Path, strip: Path, outname: str) -> None:
    raw = outdir / (outname + ".raw.exe")
    cmd = [str(cc), "-O2", "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
           "-nostdlib", "-Wl,--entry=mainCRTStartup", "-Wl,--subsystem,console",
           "-Wl,--no-insert-timestamp", "-Wl,--image-base,0x7FFE0000",
           "-o", str(raw), str(ROOT / "samples/sample_x86_rebase.c"), "-lkernel32"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit(1)
    r = subprocess.run([str(strip), "--strip-all", "-o", str(outdir / outname), str(raw)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit(1)
    raw.unlink(missing_ok=True)
    print(f"sample REBASE: {outdir / outname}")


def build_delay_sample(outdir: Path, cc: Path, lld: Path, libdir: Path,
                       outname: str, x86: bool) -> None:
    obj = outdir / (outname + ".delay.o")
    r = subprocess.run([str(cc), "-O2", "-fno-unwind-tables",
                        "-fno-asynchronous-unwind-tables", "-c",
                        str(ROOT / "samples/sample_winmm.c"), "-o", str(obj)],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit(1)
    args = [str(lld), "/nologo", "/entry:mainCRTStartup", "/subsystem:console",
            "/delayload:winmm.dll", "/out:" + str(outdir / outname), str(obj),
            str(libdir / "libwinmm.a"), str(libdir / "libkernel32.a"),
            str(libdir / "libmingwex.a"), str(libdir / "libdelayimp.a")]
    if x86:
        args.insert(2, "/safeseh:no")
    r = subprocess.run(args, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit(1)
    print(f"sample DELAY: {outdir / outname}")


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
    compile_one(outdir, CC64, "sample_eh.exe", "sample_eh.c", ["-lkernel32"], no_unwind=False)
    x86_targets = [
        ("sample_exit42_x86.exe", "sample_exit42.c", ["-lkernel32"]),
        ("sample_winmm_x86.exe", "sample_winmm.c", ["-lwinmm", "-lkernel32"]),
        ("sample_reloc_x86.exe", "sample_reloc.c", ["-lkernel32"]),
        ("sample_pad_x86.exe", "sample_pad.c", ["-lkernel32"]),
    ]
    for outname, srcname, libs in x86_targets:
        compile_one(outdir, CC32, outname, srcname, libs)
    build_tls_sample(outdir, CC64, "sample_tls.exe")
    build_tls_sample(outdir, CC32, "sample_tls_x86.exe")
    build_resource_sample(outdir, CC64, TOOLCHAIN / "x86_64-w64-mingw32-windres", "sample_res.exe")
    build_resource_sample(outdir, CC32, TOOLCHAIN / "i686-w64-mingw32-windres", "sample_res_x86.exe")
    build_cfg_sample(outdir, CC64, TOOLCHAIN / "x86_64-w64-mingw32-strip", "sample_cfg.exe")
    build_cfg_sample(outdir, CC32, TOOLCHAIN / "i686-w64-mingw32-strip", "sample_cfg_x86.exe")
    build_delay_sample(outdir, CC64, TOOLCHAIN / "lld-link",
                       TOOLCHAIN.parent / "x86_64-w64-mingw32/lib",
                       "sample_delay_x64.exe", False)
    build_delay_sample(outdir, CC32, TOOLCHAIN / "lld-link",
                       TOOLCHAIN.parent / "i686-w64-mingw32/lib",
                       "sample_delay_x86.exe", True)
    build_x86_rebase_sample(outdir, CC32, TOOLCHAIN / "i686-w64-mingw32-strip",
                            "sample_x86_rebase.exe")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
