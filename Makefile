# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Issen Software Group

# Deployment target of the kext. 14.0 = macOS Sonoma, the real target (ASUS Z450LA + OpenCore);
# a newer SDK (e.g. the macOS 26 one) still builds it, because the target only sets the minimum OS.
# Override for another OS:  make KEXT_MIN_OS=15.0 kext
KEXT_MIN_OS ?= 14.0

SDK_PATH := $(shell xcrun --sdk macosx --show-sdk-path)
CXX := clang++
CC := clang

KEXT_CXXFLAGS := -arch x86_64 -mmacosx-version-min=$(KEXT_MIN_OS) -mkernel -fno-builtin -fno-common \
                 -fno-exceptions -fno-rtti -nostdinc -std=c++14 -O2 \
                 -DKERNEL -DKERNEL_PRIVATE -DDRIVER_PRIVATE -DAPPLE -DNeXT \
                 -Wno-deprecated-declarations \
                 -isysroot "$(SDK_PATH)" \
                 -I"$(SDK_PATH)/System/Library/Frameworks/Kernel.framework/Headers" \
                 -Isrc -MMD -MP

KEXT_CFLAGS   := -arch x86_64 -mmacosx-version-min=$(KEXT_MIN_OS) -mkernel -fno-builtin -fno-common \
                 -nostdinc -O2 \
                 -DKERNEL -DKERNEL_PRIVATE -DDRIVER_PRIVATE -DAPPLE -DNeXT \
                 -isysroot "$(SDK_PATH)" \
                 -I"$(SDK_PATH)/System/Library/Frameworks/Kernel.framework/Headers"

KEXT_LDFLAGS  := -arch x86_64 -mmacosx-version-min=$(KEXT_MIN_OS) -Wl,-kext -nostdlib \
                 -lkmodc++ -lkmod -lcc_kext -isysroot "$(SDK_PATH)"

KEXT_BUNDLE   := build/RTL8723BEWiFi.kext
KEXT_BIN      := $(KEXT_BUNDLE)/Contents/MacOS/RTL8723BEWiFi
CLI_BIN       := tools/rtl8723be_cli

KEXT_OBJS     := build/RTL8723BE.o \
                 build/RTL8723BEUserClient.o \
                 build/RTL8723BE_crypto.o \
                 build/RTL8723BE_rsn.o \
                 build/RTL8723BE_firmware.o \
                 build/RTL8723BE_firmware36.o \
                 build/RTL8723BE_tables.o \
                 build/RTL8723BE_kmod.o

-include $(KEXT_OBJS:.o=.d)

.DEFAULT_GOAL := all
.PHONY: all kext cli test test-hardware diagnose clean

all: kext cli

build/%.o: src/%.cpp
	@mkdir -p build
	$(CXX) $(KEXT_CXXFLAGS) -c $< -o $@

build/RTL8723BE_kmod.o: src/RTL8723BE_kmod.c
	@mkdir -p build
	$(CC) $(KEXT_CFLAGS) -c $< -o $@

kext: $(KEXT_OBJS) src/Info.plist
	@mkdir -p $(KEXT_BUNDLE)/Contents/MacOS
	$(CXX) $(KEXT_LDFLAGS) $(KEXT_OBJS) -o $(KEXT_BIN)
	cp src/Info.plist $(KEXT_BUNDLE)/Contents/Info.plist
	codesign --force --deep --sign - $(KEXT_BUNDLE)

cli: tools/rtl8723be_cli.cpp src/RTL8723BE_ipc.h
	$(CXX) -arch x86_64 -mmacosx-version-min=$(KEXT_MIN_OS) -std=c++17 -O2 -framework IOKit -framework CoreFoundation \
		tools/rtl8723be_cli.cpp -o $(CLI_BIN)

test: test-hardware test-crypto test-rsn test-glue test-boot-config
	$(MAKE) -C tests test

diagnose: kext
	kmutil print-diagnostics --bundle-path $(KEXT_BUNDLE)

clean:
	rm -rf build/*.o $(KEXT_BUNDLE) $(CLI_BIN)

# Production descriptor ABI checks, independent of the legacy simulated driver.
test-hardware:
	@mkdir -p build
	$(CXX) -std=c++14 -Wall -Wextra -Werror -fsanitize=address,undefined -Isrc tests/test_hardware_contract.cpp src/RTL8723BE_tables.cpp -o build/test_hardware_contract
	./build/test_hardware_contract

.PHONY: test-crypto
test-crypto:
	@mkdir -p build
	$(CXX) -std=c++14 -Wall -Wextra -Werror -fsanitize=address,undefined -Isrc tests/test_crypto_bounds.cpp src/RTL8723BE_crypto.cpp -o build/test_crypto_bounds
	./build/test_crypto_bounds
	$(CXX) -std=c++14 -Wall -Wextra -Werror -fsanitize=address,undefined -Isrc tests/test_tkip.cpp src/RTL8723BE_crypto.cpp -o build/test_tkip
	./build/test_tkip

# Pure RSN/WPA/open-network security logic (src/RTL8723BE_rsn.*). Host-only, no IOKit.
# Run from the repository root: the golden test cross-checks src/RTL8723BE.cpp.
#
# It also runs the real kext function RTL8723BE::parseBeaconOrProbe on host: its body is
# extracted verbatim from src/RTL8723BE.cpp and compiled against a stub class in the test,
# so the scan glue is tested without IOKit.
build/parse_beacon_extract.inc: src/RTL8723BE.cpp
	@mkdir -p build
	@awk '/^bool RTL8723BE::parseBeaconOrProbe\(/{p=1} p{print} p&&/^}/{exit}' src/RTL8723BE.cpp > $@
	@test -s $@ || { echo "error: parseBeaconOrProbe not found in src/RTL8723BE.cpp"; rm -f $@; exit 1; }

.PHONY: test-rsn
test-rsn: build/parse_beacon_extract.inc
	@mkdir -p build
	$(CXX) -std=c++14 -Wall -Wextra -Werror -fsanitize=address,undefined -Isrc -Ibuild tests/test_rsn.cpp src/RTL8723BE_rsn.cpp -o build/test_rsn
	./build/test_rsn

.PHONY: test-boot-config
test-boot-config:
	python3 tests/test_boot_config.py

# The real kext glue (RX policy, open-link data path, association, TX) run on host: the function
# bodies are extracted verbatim from src/RTL8723BE.cpp and compiled against stubs.
GLUE_FUNCS := linkAuthorized completeLink buildRsnIE deliverEthernet handleOpenDataFrame \
              handleAssocResponse handleAuthResponse processRxFrame outputPacket \
              parseBeaconOrProbe recordApRsnIe uptimeSeconds deliverDecrypted handleTkipGroupFrame \
              handleEAPOLFrame sendKeyReply handleGroupKeyMessage deauthTeardown

build/glue_extract.inc: src/RTL8723BE.cpp Makefile
	@mkdir -p build
	@: > $@
	@for fn in $(GLUE_FUNCS); do \
	  awk -v fn="RTL8723BE::$$fn(" 'index($$0, fn) && /^[A-Za-z]/ {p=1} p{print} p&&/^}/{exit}' src/RTL8723BE.cpp > build/glue_$$fn.tmp; \
	  test -s build/glue_$$fn.tmp || { echo "error: $$fn not found in src/RTL8723BE.cpp"; rm -f $@; exit 1; }; \
	  cat build/glue_$$fn.tmp >> $@; echo >> $@; rm -f build/glue_$$fn.tmp; \
	done

.PHONY: test-glue
test-glue: build/glue_extract.inc
	@mkdir -p build
	$(CXX) -std=c++14 -Wall -Wextra -Werror -fsanitize=address,undefined -Isrc -Ibuild tests/test_kext_glue.cpp src/RTL8723BE_rsn.cpp src/RTL8723BE_crypto.cpp -o build/test_kext_glue
	./build/test_kext_glue
