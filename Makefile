# Build with the QNX SDP 8.0 toolchain (source qnxsdp-env.sh, or scripts/env.sh).
#   make                 -> build/x86_64/{devc-vcrypto,vctest,vcdemo,qcrypto-vcrypto.so,vcadv,vccombo,vcfuzz,vcota,vcguard,vcabuse,vcbench,vcsecoc,
#                           devcrypto-vcrypto.so,vcdevcr,vctop}
#   make ARCH=aarch64le  -> build/aarch64le/...   (QEMU virt, virtio-mmio: see docs/AARCH64.md)
#   make EXTRA_CFLAGS=-g
#   make PLUGIN_NO_KEY_CACHE=1  -> plugin keeps no key copy (no transparent reconnect after a driver restart)
ARCH    ?= x86_64
ifeq ($(ARCH),x86_64)
  QV    := gcc_ntox86_64
else ifeq ($(ARCH),aarch64le)
  QV    := gcc_ntoaarch64le
else
  $(error unsupported ARCH '$(ARCH)': use x86_64 or aarch64le)
endif
CC      := qcc -V$(QV)
CFLAGS  ?= -O2 -Wall -Wextra -Wshadow -Werror=implicit-function-declaration -fstack-protector-strong
CFLAGS  += -std=gnu11 -D_QNX_SOURCE $(EXTRA_CFLAGS)
OUT     := build/$(ARCH)
PLUGIN_DEFS := $(if $(filter 1,$(PLUGIN_NO_KEY_CACHE)),-DVCRYPTO_NO_KEY_CACHE)

DRV_SRC := driver/main.c driver/vcrypto_hw.c driver/virtio_pci.c driver/startup_test.c
DRV_HDR := driver/virtio.h driver/vcrypto_hw.h driver/log.h include/vcrypto.h

all: $(OUT)/devc-vcrypto $(OUT)/vctest $(OUT)/qcrypto-vcrypto.so $(OUT)/vcdemo $(OUT)/vcadv $(OUT)/vccombo $(OUT)/vcfuzz $(OUT)/vcota $(OUT)/vcguard $(OUT)/vcabuse $(OUT)/vcbench $(OUT)/vcsecoc \
     $(OUT)/devcrypto-vcrypto.so $(OUT)/vcdevcr $(OUT)/vctop

$(OUT):
	mkdir -p $@

$(OUT)/devc-vcrypto: $(DRV_SRC) $(DRV_HDR) Makefile | $(OUT)
	$(CC) $(CFLAGS) -o $@ $(DRV_SRC) -lpci -lslog2

# These executables are for a separate, disposable QEMU image only.
LAB := build/admission/$(ARCH)
.PHONY: admission-tests
admission-tests: $(OUT)/devc-vcrypto $(OUT)/vcota $(LAB)/vc-fault $(LAB)/vc-stream $(LAB)/vc-stage-fault

$(LAB)/vc-stage-fault: tools/vcota.c tools/vcota2.c tools/vcota2.h include/vcrypto.h tools/vcprovider.h tests/ota-stage-fault.c Makefile | $(LAB)
	$(CC) $(CFLAGS) -o $@ tools/vcota.c tools/vcota2.c tests/ota-stage-fault.c -Wl,--wrap=fsync -lqcrypto -lcrypto

$(LAB):
	mkdir -p $@

$(LAB)/vc-fault: $(DRV_SRC) $(DRV_HDR) tests/admission-fault.c Makefile | $(LAB)
	$(CC) $(CFLAGS) -o $@ $(DRV_SRC) tests/admission-fault.c -Wl,--wrap=MsgReplyv -Wl,--wrap=vcrypto_hw_cipher -Wl,--wrap=vq_kick -lpci -lslog2

$(LAB)/vc-stream: tests/admission-stream.c tools/vcprovider.h Makefile | $(LAB)
	$(CC) $(CFLAGS) -o $@ tests/admission-stream.c -lqcrypto

# Test-only driver for the MSI-X paths that QEMU's device never takes by itself (docs/MSIX.md)
MSIX := build/msix/$(ARCH)
.PHONY: msix-tests
msix-tests: $(OUT)/devc-vcrypto $(MSIX)/vc-msix-fault

$(MSIX):
	mkdir -p $@

$(MSIX)/vc-msix-fault: $(DRV_SRC) $(DRV_HDR) tests/msix-fault.c Makefile | $(MSIX)
	$(CC) $(CFLAGS) -o $@ $(DRV_SRC) tests/msix-fault.c -Wl,--wrap=virtio_pci_msix_on -Wl,--wrap=pci_device_cfg_cap_enable -lpci -lslog2

$(OUT)/vctest: tools/vctest.c include/vcrypto.h Makefile | $(OUT)
	$(CC) $(CFLAGS) -o $@ tools/vctest.c -lcrypto

$(OUT)/qcrypto-vcrypto.so: plugin/qcrypto_vcrypto.c include/vcrypto.h Makefile | $(OUT)
	$(CC) $(CFLAGS) $(PLUGIN_DEFS) -shared -fPIC -o $@ plugin/qcrypto_vcrypto.c -Wl,--whole-archive -lqcrypto_pluginS -Wl,--no-whole-archive -lqcrypto

# backend plugin for the QNX devcrypto service: /dev/crypto runs AES on the device, through the driver
$(OUT)/devcrypto-vcrypto.so: plugin/devcrypto_vcrypto.c include/vcrypto.h Makefile | $(OUT)
	$(CC) $(CFLAGS) -shared -fPIC -o $@ plugin/devcrypto_vcrypto.c

# live view of the driver: device, interrupts, clients, events (one read-only devctl per refresh)
$(OUT)/vctop: tools/vctop.c include/vcrypto.h Makefile | $(OUT)
	$(CC) $(CFLAGS) -Iinclude -o $@ tools/vctop.c

# cryptodev client that checks /dev/crypto against OpenSSL and the driver's request counter
$(OUT)/vcdevcr: tests/devcr.c include/vcrypto.h Makefile | $(OUT)
	$(CC) $(CFLAGS) -Iinclude -o $@ tests/devcr.c -ldevcr-ioctl -lcrypto

$(OUT)/vcdemo: tools/vcdemo.c tools/vcprovider.h Makefile | $(OUT)
	$(CC) $(CFLAGS) -o $@ tools/vcdemo.c -lqcrypto

# OTA update use case: verify (HMAC, software) then decrypt on the device
$(OUT)/vcota: tools/vcota.c tools/vcota2.c tools/vcota2.h include/vcrypto.h tools/vcprovider.h Makefile | $(OUT)
	$(CC) $(CFLAGS) -o $@ tools/vcota.c tools/vcota2.c -lqcrypto -lcrypto

# SecOC-style message authentication demo: AES-CMAC composed from the device's AES-CBC
$(OUT)/vcsecoc: tools/vcsecoc.c tools/vcprovider.h Makefile | $(OUT)
	$(CC) $(CFLAGS) -o $@ tools/vcsecoc.c -lqcrypto -lcrypto -lsocket

# adversarial regression tests (malformed requests, session abuse, concurrency, combine messages)
$(OUT)/vcadv: tests/adv.c include/vcrypto.h Makefile | $(OUT)
	$(CC) $(CFLAGS) -Iinclude -o $@ tests/adv.c -lcrypto

$(OUT)/vccombo: tests/combo.c include/vcrypto.h Makefile | $(OUT)
	$(CC) $(CFLAGS) -Iinclude -o $@ tests/combo.c -lcrypto

# randomised robustness test (message fuzzer with an OpenSSL oracle)
$(OUT)/vcfuzz: tests/fuzz.c include/vcrypto.h Makefile | $(OUT)
	$(CC) $(CFLAGS) -Iinclude -o $@ tests/fuzz.c -lcrypto

# timing of this driver (not of QNX): latency per request size and under lower-priority load
$(OUT)/vcbench: tests/bench.c include/vcrypto.h Makefile | $(OUT)
	$(CC) $(CFLAGS) -Iinclude -o $@ tests/bench.c

# on-device anomaly detection for the driver's clients (autoencoder, see docs/AI.md)
$(OUT)/vcguard: tools/vcguard.c include/vcrypto.h Makefile | $(OUT)
	$(CC) $(CFLAGS) -Iinclude -o $@ tools/vcguard.c -lm

# protocol-valid but misbehaving clients, to test vcguard
$(OUT)/vcabuse: tests/abuse.c include/vcrypto.h Makefile | $(OUT)
	$(CC) $(CFLAGS) -Iinclude -o $@ tests/abuse.c

clean:
	rm -rf build

.PHONY: all clean
