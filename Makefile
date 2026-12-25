# M0 development build (Linux host + llvm-mingw + Wine for tests)
PYTHON ?= python3
LLVM_MINGW_BIN ?= $(HOME)/.local/tools/llvm-mingw/llvm-mingw-20261215-ucrt-ubuntu-22.04-x86_64/bin
export LLVM_MINGW_BIN
export WINE64 ?= $(HOME)/.local/tools/wine9/wine-9.0-amd64/bin/wine64

.PHONY: keys stub sample pack test clean
keys:
	$(PYTHON) tools/gen_keys.py
stub: keys
	$(PYTHON) tools/build_stub.py
sample:
	$(PYTHON) tools/build_sample.py
pack: stub sample
	$(PYTHON) -m builder.packer build/samples/sample_exit42.exe build/packed/sample_exit42_packed.exe --report build/packed/sample_exit42_report.json
test:
	$(PYTHON) -m unittest discover -s tests -v
clean:
	rm -rf build/stub build/packed build/samples
