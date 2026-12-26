# cloudflared-mini-c build.
#
#   make                 native static binary (./cloudflared-mini)
#   make test            ASan/UBSan unit + offline fake-edge regression suite
#   make amd64 arm64     static musl cross builds (zig cc, auto-downloaded)
#   make dist            both cross builds into dist/
#
# Dependencies (OpenSSL, nghttp2, c-ares, libyaml, ngtcp2) are downloaded as
# release tarballs and built statically under .deps/<target>/. Cross builds
# need no system cross toolchain: `make amd64` fetches zig and compiles with
# `zig cc -target x86_64-linux-musl`. The OpenWrt MIPS flow still works via
# CROSS_COMPILE=<prefix> OPENSSL_TARGET=linux-mips32.

CC ?= gcc
AR ?= ar
RANLIB ?= ranlib
STRIP ?= strip
CFLAGS ?= -O2 -g
STATIC ?= 1
CROSS_COMPILE ?=
TARGET ?= native

# Cross targets (zig cc wrappers). ZIG may point at an existing zig binary.
ZIG ?=
ZIG_VERSION := 0.14.1
ZIG_DIR := $(CURDIR)/.deps/zig
ZIG_BIN := $(if $(ZIG),$(ZIG),$(ZIG_DIR)/zig)
ZIG_ARCH := $(shell uname -m)

ifneq ($(CROSS_COMPILE),)
TARGET := $(notdir $(patsubst %-,%,$(CROSS_COMPILE)))
CC := $(CROSS_COMPILE)gcc
AR := $(CROSS_COMPILE)ar
RANLIB := $(CROSS_COMPILE)ranlib
STRIP := $(CROSS_COMPILE)strip
OPENSSL_TARGET ?= linux-generic32
CONFIGURE_HOST :=
else ifneq ($(filter amd64 arm64,$(TARGET)),)
ifeq ($(TARGET),amd64)
ZIG_TARGET := x86_64-linux-musl
OPENSSL_TARGET := linux-x86_64
else
ZIG_TARGET := aarch64-linux-musl
OPENSSL_TARGET := linux-aarch64
endif
TOOLCHAIN_DIR := $(CURDIR)/.deps/toolchain/$(TARGET)
CC := $(TOOLCHAIN_DIR)/cc
AR := $(TOOLCHAIN_DIR)/ar
RANLIB := $(TOOLCHAIN_DIR)/ranlib
STRIP := $(TOOLCHAIN_DIR)/strip
CONFIGURE_HOST := $(if $(filter amd64,$(TARGET)),x86_64-linux-musl,aarch64-linux-musl)
else
OPENSSL_TARGET ?= $(if $(filter x86_64,$(shell uname -m)),linux-x86_64,linux-aarch64)
CONFIGURE_HOST :=
endif

NGHTTP2_VERSION := 1.64.0
CARES_VERSION := 1.34.9
OPENSSL_VERSION := 3.5.10
YAML_VERSION := 0.2.5
NGTCP2_VERSION := 1.27.0

DEPS_PREFIX := $(CURDIR)/.deps/$(TARGET)
DEPS_SRC := $(CURDIR)/.deps/src
NGHTTP2_PREFIX := $(DEPS_PREFIX)/nghttp2
NGHTTP2_LIB := $(NGHTTP2_PREFIX)/lib/libnghttp2.a
CARES_PREFIX := $(DEPS_PREFIX)/c-ares
CARES_LIB := $(CARES_PREFIX)/lib/libcares.a
OPENSSL_PREFIX := $(DEPS_PREFIX)/openssl
OPENSSL_LIBSSL := $(OPENSSL_PREFIX)/lib/libssl.a
OPENSSL_LIBCRYPTO := $(OPENSSL_PREFIX)/lib/libcrypto.a
OPENSSL_STAMP := $(OPENSSL_PREFIX)/.built
YAML_PREFIX := $(DEPS_PREFIX)/libyaml
YAML_LIB := $(YAML_PREFIX)/lib/libyaml.a
NGTCP2_PREFIX := $(DEPS_PREFIX)/ngtcp2
NGTCP2_LIB := $(NGTCP2_PREFIX)/lib/libngtcp2.a
NGTCP2_CRYPTO_LIB := $(NGTCP2_PREFIX)/lib/libngtcp2_crypto_ossl.a

SRC = \
	src/main.c \
	src/util.c \
	src/net.c \
	src/log.c \
	src/fair.c \
	src/capnp_minimal.c \
	src/control_stream.c \
	src/config.c \
	src/route.c \
	src/origin.c \
	src/vless.c \
	src/edge_h2.c \
	third_party/cjson/cJSON.c
TEST_SUPPORT_SRC := $(filter-out \
	src/main.c \
	src/edge_h2.c, \
	$(SRC))
BUILD_DIR := $(CURDIR)/.build/$(TARGET)
OBJ := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(filter src/%.c,$(SRC))) \
	$(BUILD_DIR)/cJSON.o
BIN := cloudflared-mini

CPPFLAGS += \
	-D_POSIX_C_SOURCE=200809L \
	-D_DEFAULT_SOURCE \
	-Iinclude \
	-Ithird_party/cjson \
	-I$(NGHTTP2_PREFIX)/include \
	-I$(CARES_PREFIX)/include \
	-I$(YAML_PREFIX)/include \
	-I$(NGTCP2_PREFIX)/include
CFLAGS += -std=c11 -Wall -Wextra -Wno-unused-parameter
ifeq ($(STATIC),1)
CPPFLAGS += -I$(OPENSSL_PREFIX)/include
LDFLAGS += -static
LDLIBS := \
	$(NGHTTP2_LIB) \
	$(CARES_LIB) \
	$(YAML_LIB) \
	$(OPENSSL_LIBSSL) \
	$(OPENSSL_LIBCRYPTO) \
	-ldl \
	-lpthread
DEPLIBS := \
	$(NGHTTP2_LIB) \
	$(CARES_LIB) \
	$(YAML_LIB) \
	$(OPENSSL_LIBSSL) \
	$(OPENSSL_LIBCRYPTO)
else
LDLIBS := \
	$(NGHTTP2_LIB) \
	$(CARES_LIB) \
	$(YAML_LIB) \
	-lssl \
	-lcrypto \
	-lz \
	-ldl \
	-lpthread
DEPLIBS := \
	$(NGHTTP2_LIB) \
	$(CARES_LIB) \
	$(YAML_LIB)
endif

# QUIC sources join the build once src/edge_quic.c exists (phase 4).
QUIC_SRC := $(wildcard src/edge_quic.c src/quic_rpc.c src/transport.c)
ifneq ($(QUIC_SRC),)
SRC += $(QUIC_SRC)
OBJ := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(filter src/%.c,$(SRC))) $(BUILD_DIR)/cJSON.o
LDLIBS := $(NGTCP2_LIB) $(NGTCP2_CRYPTO_LIB) $(LDLIBS)
DEPLIBS += $(NGTCP2_LIB) $(NGTCP2_CRYPTO_LIB)
endif

.PHONY: all clean distclean deps amd64 arm64 dist test asan

all: $(BIN)

deps: $(DEPLIBS)

amd64:
	$(MAKE) TARGET=amd64 BIN=cloudflared-mini-linux-amd64

arm64:
	$(MAKE) TARGET=arm64 BIN=cloudflared-mini-linux-arm64

dist:
	mkdir -p dist
	$(MAKE) TARGET=amd64 BIN=dist/cloudflared-mini-linux-amd64
	$(MAKE) TARGET=arm64 BIN=dist/cloudflared-mini-linux-arm64
	$(CURDIR)/.deps/toolchain/amd64/strip dist/cloudflared-mini-linux-amd64
	$(CURDIR)/.deps/toolchain/arm64/strip dist/cloudflared-mini-linux-arm64
	file dist/*

# --- zig toolchain (cross builds only) -------------------------------------

$(ZIG_DIR)/zig:
	mkdir -p $(ZIG_DIR)
	curl --fail -L -o $(ZIG_DIR)/zig.tar.xz \
	  https://ziglang.org/download/$(ZIG_VERSION)/zig-$(ZIG_ARCH)-linux-$(ZIG_VERSION).tar.xz
	tar -C $(ZIG_DIR) --strip-components=1 -xf $(ZIG_DIR)/zig.tar.xz
	rm -f $(ZIG_DIR)/zig.tar.xz

ifneq ($(CONFIGURE_HOST),)
$(TOOLCHAIN_DIR)/cc: $(ZIG_BIN)
	mkdir -p $(TOOLCHAIN_DIR)
	printf '#!/bin/sh\nexec "%s" cc -target $(ZIG_TARGET) "$$@"\n' '$(ZIG_BIN)' > $@
	printf '#!/bin/sh\nexec "%s" ar "$$@"\n' '$(ZIG_BIN)' > $(TOOLCHAIN_DIR)/ar
	printf '#!/bin/sh\nexec "%s" ranlib "$$@"\n' '$(ZIG_BIN)' > $(TOOLCHAIN_DIR)/ranlib
	printf '#!/bin/sh\nfor f in "$$@"; do "%s" objcopy --strip-all "$$f" "$$f.tmp" && mv -f "$$f.tmp" "$$f" || { rm -f "$$f.tmp"; exit 1; }; done\n' '$(ZIG_BIN)' > $(TOOLCHAIN_DIR)/strip
	chmod +x $(TOOLCHAIN_DIR)/cc $(TOOLCHAIN_DIR)/ar $(TOOLCHAIN_DIR)/ranlib $(TOOLCHAIN_DIR)/strip

$(CC): $(TOOLCHAIN_DIR)/cc
$(AR): $(TOOLCHAIN_DIR)/cc
$(RANLIB): $(TOOLCHAIN_DIR)/cc
endif

# --- dependencies -----------------------------------------------------------

ifneq ($(CONFIGURE_HOST),)
$(OPENSSL_STAMP) $(NGHTTP2_LIB) $(CARES_LIB) $(YAML_LIB) $(NGTCP2_LIB) $(NGTCP2_CRYPTO_LIB): $(CC) $(AR) $(RANLIB)
endif

$(OPENSSL_STAMP):
	mkdir -p $(DEPS_SRC)
	test -f $(DEPS_SRC)/openssl-$(OPENSSL_VERSION).tar.gz || \
	  curl --fail -L -o $(DEPS_SRC)/openssl-$(OPENSSL_VERSION).tar.gz \
	    https://github.com/openssl/openssl/releases/download/openssl-$(OPENSSL_VERSION)/openssl-$(OPENSSL_VERSION).tar.gz
	rm -rf $(DEPS_SRC)/openssl-$(OPENSSL_VERSION)
	tar -C $(DEPS_SRC) -xf $(DEPS_SRC)/openssl-$(OPENSSL_VERSION).tar.gz
	cd $(DEPS_SRC)/openssl-$(OPENSSL_VERSION) && \
	  ./Configure $(OPENSSL_TARGET) no-shared no-tests no-docs no-legacy no-engine \
	    --cross-compile-prefix=$(CROSS_COMPILE) \
	    CC="$(CC)" AR="$(AR)" RANLIB="$(RANLIB)" \
	    --prefix=$(OPENSSL_PREFIX) --openssldir=$(OPENSSL_PREFIX)/ssl --libdir=lib && \
	  $(MAKE) -j$$(nproc) build_sw && \
	  $(MAKE) install_sw
	touch $(OPENSSL_STAMP)

$(OPENSSL_LIBSSL) $(OPENSSL_LIBCRYPTO): $(OPENSSL_STAMP)

$(NGHTTP2_LIB):
	mkdir -p $(DEPS_SRC)
	test -f $(DEPS_SRC)/nghttp2-$(NGHTTP2_VERSION).tar.gz || \
	  curl --fail -L -o $(DEPS_SRC)/nghttp2-$(NGHTTP2_VERSION).tar.gz \
	    https://github.com/nghttp2/nghttp2/releases/download/v$(NGHTTP2_VERSION)/nghttp2-$(NGHTTP2_VERSION).tar.gz
	rm -rf $(DEPS_SRC)/nghttp2-$(NGHTTP2_VERSION)
	tar -C $(DEPS_SRC) -xf $(DEPS_SRC)/nghttp2-$(NGHTTP2_VERSION).tar.gz
	cd $(DEPS_SRC)/nghttp2-$(NGHTTP2_VERSION) && \
	  ./configure --prefix=$(NGHTTP2_PREFIX) --enable-lib-only \
	    --disable-shared --enable-static --with-pic \
	    $(if $(CONFIGURE_HOST),--host=$(CONFIGURE_HOST)) \
	    CC="$(CC)" AR="$(AR)" RANLIB="$(RANLIB)" && \
	  $(MAKE) -j$$(nproc) install

$(CARES_LIB):
	mkdir -p $(DEPS_SRC)
	test -f $(DEPS_SRC)/c-ares-$(CARES_VERSION).tar.gz || \
	  curl --fail -L -o $(DEPS_SRC)/c-ares-$(CARES_VERSION).tar.gz \
	    https://github.com/c-ares/c-ares/releases/download/v$(CARES_VERSION)/c-ares-$(CARES_VERSION).tar.gz
	rm -rf $(DEPS_SRC)/c-ares-$(CARES_VERSION)
	tar -C $(DEPS_SRC) -xf $(DEPS_SRC)/c-ares-$(CARES_VERSION).tar.gz
	cd $(DEPS_SRC)/c-ares-$(CARES_VERSION) && \
	  ./configure --prefix=$(CARES_PREFIX) \
	    --disable-shared --enable-static --with-pic \
	    $(if $(CONFIGURE_HOST),--host=$(CONFIGURE_HOST)) \
	    CC="$(CC)" AR="$(AR)" RANLIB="$(RANLIB)" && \
	  $(MAKE) -j$$(nproc) install

$(YAML_LIB):
	mkdir -p $(DEPS_SRC)
	test -f $(DEPS_SRC)/yaml-$(YAML_VERSION).tar.gz || \
	  curl --fail -L -o $(DEPS_SRC)/yaml-$(YAML_VERSION).tar.gz \
	    https://github.com/yaml/libyaml/releases/download/$(YAML_VERSION)/yaml-$(YAML_VERSION).tar.gz
	rm -rf $(DEPS_SRC)/yaml-$(YAML_VERSION)
	tar -C $(DEPS_SRC) -xf $(DEPS_SRC)/yaml-$(YAML_VERSION).tar.gz
	cd $(DEPS_SRC)/yaml-$(YAML_VERSION) && \
	  ./configure --prefix=$(YAML_PREFIX) \
	    --disable-shared --enable-static --with-pic \
	    $(if $(CONFIGURE_HOST),--host=$(CONFIGURE_HOST)) \
	    CC="$(CC)" AR="$(AR)" RANLIB="$(RANLIB)" && \
	  $(MAKE) -j$$(nproc) install

.PHONY: FORCE
FORCE:

$(NGTCP2_LIB) $(NGTCP2_CRYPTO_LIB): $(OPENSSL_STAMP) FORCE
	@if test -f $(NGTCP2_LIB) && test -f $(NGTCP2_CRYPTO_LIB); then exit 0; fi; \
	mkdir -p $(DEPS_SRC); \
	test -f $(DEPS_SRC)/ngtcp2-$(NGTCP2_VERSION).tar.gz || \
	  curl --fail -L -o $(DEPS_SRC)/ngtcp2-$(NGTCP2_VERSION).tar.gz \
	    https://github.com/ngtcp2/ngtcp2/releases/download/v$(NGTCP2_VERSION)/ngtcp2-$(NGTCP2_VERSION).tar.gz; \
	rm -rf $(DEPS_SRC)/ngtcp2-$(NGTCP2_VERSION); \
	tar -C $(DEPS_SRC) -xf $(DEPS_SRC)/ngtcp2-$(NGTCP2_VERSION).tar.gz; \
	cd $(DEPS_SRC)/ngtcp2-$(NGTCP2_VERSION) && \
	  ./configure --prefix=$(NGTCP2_PREFIX) --enable-lib-only \
	    --disable-shared --enable-static --with-pic \
	    --with-openssl=$(OPENSSL_PREFIX) \
	    $(if $(CONFIGURE_HOST),--host=$(CONFIGURE_HOST)) \
	    CC="$(CC)" AR="$(AR)" RANLIB="$(RANLIB)" \
	    PKG_CONFIG_PATH=$(OPENSSL_PREFIX)/lib/pkgconfig && \
	  $(MAKE) -j$$(nproc) install

# --- client -----------------------------------------------------------------

$(BIN): $(DEPLIBS) $(OBJ)
	$(CC) $(LDFLAGS) -o $@ $(OBJ) $(LDLIBS)

$(OBJ): $(DEPLIBS)

$(BUILD_DIR)/%.o: src/%.c
	mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c -o $@ $<

$(BUILD_DIR)/cJSON.o: third_party/cjson/cJSON.c third_party/cjson/cJSON.h
	mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -Wno-unused-but-set-variable -MMD -MP -c -o $@ $<

-include $(OBJ:.o=.d)

# --- tests ------------------------------------------------------------------
# Sanitizer builds link the same static OpenSSL as the release binary (the
# host may lack OpenSSL development headers). nghttp2/c-ares/libyaml are
# plain C and instrument fine from their static archives.

ASAN_FLAGS := -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -g -O1 \
	-fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wno-unused-parameter
ASAN_INCLUDES := -Iinclude -Ithird_party/cjson -I$(NGHTTP2_PREFIX)/include -I$(CARES_PREFIX)/include \
	-I$(YAML_PREFIX)/include -I$(NGTCP2_PREFIX)/include -I$(OPENSSL_PREFIX)/include
ASAN_LIBS := $(NGHTTP2_LIB) $(CARES_LIB) $(YAML_LIB) $(OPENSSL_LIBSSL) $(OPENSSL_LIBCRYPTO) -ldl -lpthread
ifneq ($(QUIC_SRC),)
ASAN_LIBS := $(NGTCP2_LIB) $(NGTCP2_CRYPTO_LIB) $(ASAN_LIBS)
endif

asan: $(DEPLIBS) $(SRC) $(wildcard tests/*.c) $(wildcard include/*.h)
	mkdir -p .build/asan
	$(CC) $(ASAN_FLAGS) $(ASAN_INCLUDES) $(SRC) $(ASAN_LIBS) -o .build/asan/cloudflared-mini
	$(CC) $(ASAN_FLAGS) $(ASAN_INCLUDES) \
	  tests/test_protocol.c src/util.c src/control_stream.c src/capnp_minimal.c \
	  src/config.c src/route.c src/log.c third_party/cjson/cJSON.c \
	  $(YAML_LIB) $(OPENSSL_LIBSSL) $(OPENSSL_LIBCRYPTO) -lpthread -o .build/asan/test-protocol
	$(CC) $(ASAN_FLAGS) -Iinclude tests/test_log.c src/log.c -lpthread -o .build/asan/test-log
	$(CC) $(ASAN_FLAGS) $(ASAN_INCLUDES) tests/test_backpressure.c $(TEST_SUPPORT_SRC) \
	  $(QUIC_SRC) $(ASAN_LIBS) -o .build/asan/test-backpressure
	$(CC) $(ASAN_FLAGS) -Iinclude tests/test_fair.c src/fair.c -lpthread -o .build/asan/test-fair
	$(CC) $(ASAN_FLAGS) $(ASAN_INCLUDES) tests/test_config.c src/config.c src/route.c \
	  src/log.c third_party/cjson/cJSON.c $(YAML_LIB) $(OPENSSL_LIBSSL) $(OPENSSL_LIBCRYPTO) \
	  -lpthread -o .build/asan/test-config
	$(CC) $(ASAN_FLAGS) $(ASAN_INCLUDES) tests/test_route.c src/route.c src/log.c \
	  -lpthread -o .build/asan/test-route

test: asan
	ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 .build/asan/test-protocol
	ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 .build/asan/test-backpressure
	ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 .build/asan/test-fair
	ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 .build/asan/test-config
	ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 .build/asan/test-route
	python3 tests/test_log.py .build/asan/test-log
	python3 tests/runtime.py .build/asan/cloudflared-mini
	python3 tests/fairness.py .build/asan/cloudflared-mini
	python3 tests/fairness.py .build/asan/cloudflared-mini --transport tcp

clean:
	rm -rf $(BUILD_DIR) $(BIN)

distclean: clean
	rm -rf .deps .build dist