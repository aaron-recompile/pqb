# The Metal grinder for Apple-silicon Macs: needs only the Xcode command-line tools
# (xcode-select --install). The *.metal sources are embedded in the binary and compiled for the
# GPU when it starts, so nothing else ships with it.
#
#   make                 builds $(BUILD)/grind (default: ./build/grind)
#   make clean
#
# pqb builds it by itself (pqb/src/pqb/metal.py) into ~/.cache/pqb/grinder/; this is the same
# recipe by hand.

BUILD ?= build
CXX ?= clang++
METAL_SRC = field.metal inv.metal sha.metal kernels.metal

$(BUILD)/grind: grind.mm $(METAL_SRC) Makefile
	@mkdir -p $(BUILD)
	{ printf 'static const char QG_METAL_SRC[] = R"QGMETAL('; cat $(METAL_SRC); printf ')QGMETAL";\n'; } > $(BUILD)/metal_src.h
	$(CXX) -O2 -std=c++17 -fobjc-arc -arch arm64 -mmacosx-version-min=12.0 -I$(BUILD) \
		-framework Foundation -framework Metal -o $@ grind.mm

clean:
	rm -rf $(BUILD)

.PHONY: clean
