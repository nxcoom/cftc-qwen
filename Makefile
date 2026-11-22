CC ?= gcc
AR ?= ar
RANLIB ?= ranlib
STRIP ?= strip
CFLAGS ?= -O2 -g
STATIC ?= 1
CROSS_COMPILE ?=
TARGET ?= native

ifneq ($(CROSS_COMPILE),)
TARGET := $(notdir $(patsubst %-,%,$(CROSS_COMPILE)))
CC := $(CROSS_COMPILE)gcc
AR := $(CROSS_COMPILE)ar
RANLIB := $(CROSS_COMPILE)ranlib
STRIP := $(CROSS_COMPILE)strip
OPENSSL_TARGET ?= linux-generic32
CMAKE_CROSS_FLAGS := -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_C_COMPILER=$(CC) -DCMAKE_AR=$(AR) -DCMAKE_RANLIB=$(RANLIB)
else
OPENSSL_TARGET ?= linux-x86_64
endif

NGHTTP2_VERSION := 1.64.0
DEPS_PREFIX := $(CURDIR)/.deps/$(TARGET)
NGHTTP2_PREFIX := $(DEPS_PREFIX)/nghttp2
NGHTTP2_BUILD := $(CURDIR)/.deps/build/$(TARGET)/nghttp2
NGHTTP2_LIB := $(NGHTTP2_PREFIX)/lib/libnghttp2.a
CARES_VERSION := 1.34.9
CARES_PREFIX := $(DEPS_PREFIX)/c-ares
CARES_BUILD := $(CURDIR)/.deps/build/$(TARGET)/c-ares
CARES_LIB := $(CARES_PREFIX)/lib/libcares.a
OPENSSL_VERSION := 1.1.1w
OPENSSL_PREFIX := $(DEPS_PREFIX)/openssl
OPENSSL_LIBSSL := $(OPENSSL_PREFIX)/lib/libssl.a
OPENSSL_LIBCRYPTO := $(OPENSSL_PREFIX)/lib/libcrypto.a
OPENSSL_STAMP := $(OPENSSL_PREFIX)/.built

SRC := \
	src/main.c \
	src/util.c \
	src/net.c \
	src/log.c \
	src/fair.c \
	src/capnp_minimal.c \
	src/control_stream.c \
	src/json_helper.c \
	src/vless.c \
	src/edge_h2.c
TEST_SUPPORT_SRC := $(filter-out \
	src/main.c \
	src/edge_h2.c, \
	$(SRC))
BUILD_DIR := $(CURDIR)/.build/$(TARGET)
OBJ := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(SRC))
BIN := cloudflared-mini

CPPFLAGS += \
	-D_POSIX_C_SOURCE=200809L \
	-D_DEFAULT_SOURCE \
	-Iinclude \
	-I$(NGHTTP2_PREFIX)/include \
	-I$(CARES_PREFIX)/include
CFLAGS += -std=c11 -Wall -Wextra -Wno-unused-parameter
ifeq ($(STATIC),1)
CPPFLAGS += -I$(OPENSSL_PREFIX)/include
LDFLAGS += -static
LDLIBS := \
	$(NGHTTP2_LIB) \
	$(CARES_LIB) \
	$(OPENSSL_LIBSSL) \
	$(OPENSSL_LIBCRYPTO) \
	-ldl \
	-lpthread
DEPLIBS := \
	$(NGHTTP2_LIB) \
	$(CARES_LIB) \
	$(OPENSSL_LIBSSL) \
	$(OPENSSL_LIBCRYPTO)
else
LDLIBS := \
	$(NGHTTP2_LIB) \
	$(CARES_LIB) \
	-lssl \
	-lcrypto \
	-lz \
	-ldl \
	-lpthread
DEPLIBS := \
	$(NGHTTP2_LIB) \
	$(CARES_LIB)
endif

.PHONY: all clean distclean deps

all: $(BIN)

deps: $(DEPLIBS)

$(CARES_LIB):
	mkdir -p .deps/src
	test -f .deps/src/c-ares-$(CARES_VERSION).tar.gz || \
	  curl --fail -L -o .deps/src/c-ares-$(CARES_VERSION).tar.gz \
	    https://github.com/c-ares/c-ares/releases/download/v$(CARES_VERSION)/c-ares-$(CARES_VERSION).tar.gz
	tar -C .deps/src -xf .deps/src/c-ares-$(CARES_VERSION).tar.gz
	cmake -S .deps/src/c-ares-$(CARES_VERSION) -B $(CARES_BUILD) \
	  -DCMAKE_INSTALL_PREFIX=$(CARES_PREFIX) -DCMAKE_INSTALL_LIBDIR=lib \
	  -DCMAKE_BUILD_TYPE=Release $(CMAKE_CROSS_FLAGS) \
	  -DCARES_STATIC=ON -DCARES_SHARED=OFF -DCARES_BUILD_TOOLS=OFF -DCARES_THREADS=OFF
	cmake --build $(CARES_BUILD) --target install -j$$(nproc)

$(NGHTTP2_LIB):
	mkdir -p \
	  .deps/src \
	  .deps/build
	test -f .deps/src/nghttp2-$(NGHTTP2_VERSION).tar.gz || \
	  curl -L -o .deps/src/nghttp2-$(NGHTTP2_VERSION).tar.gz \
	    https://github.com/nghttp2/nghttp2/releases/download/v$(NGHTTP2_VERSION)/nghttp2-$(NGHTTP2_VERSION).tar.gz
	rm -rf .deps/src/nghttp2-$(NGHTTP2_VERSION)
	tar -C .deps/src -xf .deps/src/nghttp2-$(NGHTTP2_VERSION).tar.gz
	cmake -S .deps/src/nghttp2-$(NGHTTP2_VERSION) -B $(NGHTTP2_BUILD) \
	  -DCMAKE_INSTALL_PREFIX=$(NGHTTP2_PREFIX) \
	  -DCMAKE_BUILD_TYPE=Release \
	  $(CMAKE_CROSS_FLAGS) \
	  -DBUILD_SHARED_LIBS=OFF \
	  -DBUILD_STATIC_LIBS=ON \
	  -DENABLE_LIB_ONLY=ON \
	  -DENABLE_APP=OFF \
	  -DENABLE_EXAMPLES=OFF \
	  -DENABLE_DOC=OFF \
	  -DENABLE_TESTS=OFF \
	  -DBUILD_TESTING=OFF
	cmake --build $(NGHTTP2_BUILD) --target install -j$$(nproc)

$(OPENSSL_LIBSSL) \
$(OPENSSL_LIBCRYPTO): $(OPENSSL_STAMP)

$(OPENSSL_STAMP):
	mkdir -p .deps/src
	test -f .deps/src/openssl-$(OPENSSL_VERSION).tar.gz || \
	  curl -L -o .deps/src/openssl-$(OPENSSL_VERSION).tar.gz \
	    https://www.openssl.org/source/openssl-$(OPENSSL_VERSION).tar.gz
	rm -rf .deps/src/openssl-$(OPENSSL_VERSION)
	tar -C .deps/src -xf .deps/src/openssl-$(OPENSSL_VERSION).tar.gz
	cd .deps/src/openssl-$(OPENSSL_VERSION) && \
	  ./Configure $(OPENSSL_TARGET) no-shared no-tests no-zlib no-async no-engine no-asm \
	    --cross-compile-prefix=$(CROSS_COMPILE) \
	    --prefix=$(OPENSSL_PREFIX) --openssldir=$(OPENSSL_PREFIX)/ssl && \
	  $(MAKE) -j$$(nproc) && \
	  $(MAKE) install_sw
	touch $(OPENSSL_STAMP)

$(BIN): \
	$(DEPLIBS) \
	$(OBJ)
	$(CC) $(LDFLAGS) -o $@ \
	  $(OBJ) \
	  $(LDLIBS)

$(OBJ): $(DEPLIBS)

$(BUILD_DIR)/%.o: src/%.c
	mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c -o $@ $<

-include $(OBJ:.o=.d)

.PHONY: test asan
asan: \
	$(CARES_LIB) \
	$(NGHTTP2_LIB)
	mkdir -p .build/asan
	$(CC) -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -g -O1 \
	  -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Wno-unused-parameter \
	  -Iinclude \
	  -I$(NGHTTP2_PREFIX)/include \
	  -I$(CARES_PREFIX)/include \
	  $(SRC) \
	  $(NGHTTP2_LIB) \
	  $(CARES_LIB) \
	  -lssl \
	  -lcrypto \
	  -lpthread \
	  -o .build/asan/cloudflared-mini
	$(CC) -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -g -O1 \
	  -fsanitize=address,undefined -Iinclude \
	  tests/test_protocol.c \
	  src/util.c \
	  src/control_stream.c \
	  src/capnp_minimal.c \
	  -lcrypto \
	  -o .build/asan/test-protocol
	$(CC) -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -g -O1 \
	  -fsanitize=address,undefined -Iinclude \
	  tests/test_log.c \
	  src/log.c \
	  -lpthread \
	  -o .build/asan/test-log
	$(CC) -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -g -O1 \
	  -fsanitize=address,undefined -fno-omit-frame-pointer \
	  -Iinclude \
	  -I$(NGHTTP2_PREFIX)/include \
	  -I$(CARES_PREFIX)/include \
	  tests/test_backpressure.c \
	  $(TEST_SUPPORT_SRC) \
	  $(NGHTTP2_LIB) \
	  $(CARES_LIB) \
	  -lssl \
	  -lcrypto \
	  -lpthread \
	  -o .build/asan/test-backpressure
	$(CC) -std=c11 -D_POSIX_C_SOURCE=200809L -D_DEFAULT_SOURCE -g -O1 \
	  -fsanitize=address,undefined -Iinclude \
	  tests/test_fair.c \
	  src/fair.c \
	  -lpthread \
	  -o .build/asan/test-fair

test: asan
	ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 .build/asan/test-protocol
	ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 .build/asan/test-backpressure
	ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 .build/asan/test-fair
	python3 tests/test_log.py .build/asan/test-log
	python3 tests/runtime.py .build/asan/cloudflared-mini
	python3 tests/fairness.py .build/asan/cloudflared-mini
	python3 tests/fairness.py .build/asan/cloudflared-mini --transport tcp

clean:
	rm -rf \
	  $(BUILD_DIR) \
	  $(BIN)

distclean: clean
	rm -rf \
	  .deps \
	  .build
