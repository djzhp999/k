#!/usr/bin/env python3
"""Build the C++ M0 packer CLI and Win32 GUI."""
from __future__ import annotations
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLCHAIN = Path(os.environ.get(
    "LLVM_MINGW_BIN",
    str(Path.home() / ".local/tools/llvm-mingw/llvm-mingw-20261215-ucrt-ubuntu-22.04-x86_64/bin"),
))
CC = TOOLCHAIN / "x86_64-w64-mingw32-clang"
CXX = TOOLCHAIN / "x86_64-w64-mingw32-clang++"
OUT = ROOT / "build/cpp"
OBJ = OUT / "obj"

COMMON = [
    "-O2", "-DUNICODE", "-D_UNICODE",
    "-DAES256=1", "-DCBC=0", "-DCTR=0", "-DECB=1",
    "-I", str(ROOT / "src/stub"), "-I", str(ROOT / "vendor"),
    "-I", str(ROOT / "src/builder_cpp"),
    "-finput-charset=UTF-8",
]
CFLAGS = COMMON + ["-ffunction-sections", "-fdata-sections", "-Wno-unused-function",
                   "-Wno-unused-const-variable", "-Wno-implicit-function-declaration",
                   "-Wno-sign-compare", "-Wno-unused-parameter", "-Wno-unterminated-string-initialization"]
CXXFLAGS = COMMON + ["-std=c++17", "-Wall", "-Wextra", "-Wno-unused-parameter"]


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit("command failed: " + " ".join(str(x) for x in cmd[:4]))
    if r.stderr.strip():
        sys.stderr.write(r.stderr)


def main() -> int:
    # Keep the embedded stub image and generated stub_keys.h consistent with keys/.
    if not (ROOT / "keys/release_priv.bin").exists():
        r = subprocess.run([sys.executable, str(ROOT / "tools/gen_keys.py")], capture_output=True, text=True)
        if r.returncode != 0:
            sys.stderr.write(r.stdout + r.stderr)
            raise SystemExit("gen_keys failed")
    r = subprocess.run([sys.executable, str(ROOT / "tools/build_stub.py")], capture_output=True, text=True)
    if r.returncode != 0:
        sys.stderr.write(r.stdout + r.stderr)
        raise SystemExit("build_stub failed")
    OUT.mkdir(parents=True, exist_ok=True)
    OBJ.mkdir(parents=True, exist_ok=True)
    c_sources = [
        ROOT / "src/stub/crypto.c", ROOT / "src/stub/sha256.c",
        ROOT / "src/stub/aes_gcm.c", ROOT / "vendor/aes.c", ROOT / "vendor/tweetnacl.c",
    ]
    objs = []
    for src in c_sources:
        obj = OBJ / (src.stem + ".o")
        run([str(CC), *CFLAGS, "-c", str(src), "-o", str(obj)])
        objs.append(obj)
    cpp_sources = [ROOT / "src/builder_cpp/packer.cpp"]
    for src in cpp_sources:
        obj = OBJ / (src.stem + ".o")
        run([str(CXX), *CXXFLAGS, "-c", str(src), "-o", str(obj)])
        objs.append(obj)
    cli_obj = OBJ / "cli_main.o"
    run([str(CXX), *CXXFLAGS, "-c", str(ROOT / "src/builder_cpp/cli_main.cpp"), "-o", str(cli_obj)])
    cli = OUT / "shellpack.exe"
    run([str(CXX), "-municode", "-static", "-Wl,--gc-sections", "-o", str(cli),
         str(cli_obj), *[str(o) for o in objs], "-lbcrypt"])
    gui_src = ROOT / "src/builder_cpp/gui_main.cpp"
    gui = OUT / "shellpack-gui.exe"
    if gui_src.exists():
        gui_obj = OBJ / "gui_main.o"
        run([str(CXX), *CXXFLAGS, "-c", str(gui_src), "-o", str(gui_obj)])
        run([str(CXX), "-mwindows", "-static", "-Wl,--gc-sections", "-o", str(gui),
             str(gui_obj), *[str(o) for o in objs], "-lbcrypt",
             "-lcomdlg32", "-luser32", "-lgdi32", "-lshell32"])
    # Prepare a self-contained development distribution.
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    data = dist / "data"
    data.mkdir(exist_ok=True)
    shutil.copy2(cli, dist / "shellpack.exe")
    if gui.exists():
        shutil.copy2(gui, dist / "shellpack-gui.exe")
    for name in ("release_priv.bin", "release_pub.bin", "policy_priv.bin",
                 "policy_pub.bin", "policy_next_priv.bin", "policy_next_pub.bin", "rk.bin"):
        shutil.copy2(ROOT / "keys" / name, data / name)
    shutil.copy2(ROOT / "build/stub/stub_image.bin", data / "stub_image.bin")
    shutil.copy2(ROOT / "build/stub/stub_image_x86.bin", data / "stub_image_x86.bin")
    shutil.copy2(ROOT / "build/stub/stub_x86_relocs.bin", data / "stub_x86_relocs.bin")
    # Also keep a data directory beside the build-tree executables, so running
    # build/cpp/shellpack-gui.exe or shellpack.exe directly works too.
    build_data = OUT / "data"
    build_data.mkdir(exist_ok=True)
    for item in data.iterdir():
        if item.is_file():
            shutil.copy2(item, build_data / item.name)
    print(f"built: {cli}")
    if gui.exists():
        print(f"built: {gui}")
    print(f"dist:  {dist}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
