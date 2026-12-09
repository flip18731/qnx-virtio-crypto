# Build with the QNX SDP 8.0 toolchain (source qnxsdp-env.sh first).
#   make            -> build/x86_64/{devc-vcrypto,vctest,qcrypto-vcrypto.so}
#   make ARCH=aarch64le
ARCH    ?= x86_64
ifeq ($(ARCH),x86_64)
  QV    := gcc_ntox86_64
else
  QV    := gcc_ntoaarch64le
endif
CC      := qcc -V$(QV)
CFLAGS  := -O2 -Wall -Wextra -Werror=implicit-function-declaration -std=gnu11 -D_QNX_SOURCE
OUT     := build/$(ARCH)

DRV_SRC := driver/main.c driver/vcrypto_hw.c driver/virtio_pci.c
DRV_HDR := driver/virtio.h driver/vcrypto_hw.h driver/log.h include/vcrypto.h

all: $(OUT)/devc-vcrypto $(OUT)/vctest

$(OUT):
	mkdir -p $@

$(OUT)/devc-vcrypto: $(DRV_SRC) $(DRV_HDR) | $(OUT)
	$(CC) $(CFLAGS) -o $@ $(DRV_SRC) -lpci -lslog2

$(OUT)/vctest: tools/vctest.c include/vcrypto.h | $(OUT)
	$(CC) $(CFLAGS) -o $@ tools/vctest.c -lcrypto

clean:
	rm -rf build

.PHONY: all clean
