/*
 * virtio.h - minimal virtio 1.x (modern PCI and MMIO transports, split virtqueue)
 * definitions used by devc-vcrypto. Layouts follow the OASIS
 * "Virtual I/O Device (VIRTIO) Version 1.2" specification.
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#ifndef VIRTIO_H_INCLUDED
#define VIRTIO_H_INCLUDED

#include <stdint.h>
#include <stddef.h>
#include <pci/pci.h>

#define VIRTIO_MSI_NO_VECTOR        0xffffu     /* 4.1.5.1.2: no MSI-X vector for this event source */

/* 4.1.4 virtio structure PCI capabilities */
#define VIRTIO_PCI_CAP_COMMON_CFG   1
#define VIRTIO_PCI_CAP_NOTIFY_CFG   2
#define VIRTIO_PCI_CAP_ISR_CFG      3
#define VIRTIO_PCI_CAP_DEVICE_CFG   4
#define VIRTIO_PCI_CAP_PCI_CFG      5

/* 2.1 device status field */
#define VIRTIO_STATUS_ACKNOWLEDGE   1u
#define VIRTIO_STATUS_DRIVER        2u
#define VIRTIO_STATUS_DRIVER_OK     4u
#define VIRTIO_STATUS_FEATURES_OK   8u
#define VIRTIO_STATUS_NEEDS_RESET   64u
#define VIRTIO_STATUS_FAILED        128u

#define VIRTIO_F_VERSION_1          32u

/*
 * Memory barriers for ring memory shared with the device (virtio 1.2, 2.7.13).
 * x86 keeps stores ordered with stores and loads with loads, so only the
 * store->load case before the doorbell needs a real fence. AArch64 needs
 * outer-shareable barriers because the other observer is a bus master.
 */
#if defined(__x86_64__)
#define vio_wmb()       __asm__ __volatile__("" ::: "memory")
#define vio_rmb()       __asm__ __volatile__("" ::: "memory")
#define vio_mb()        __asm__ __volatile__("mfence" ::: "memory")
#define cpu_relax()     __builtin_ia32_pause()
#elif defined(__aarch64__)
#define vio_wmb()       __asm__ __volatile__("dmb oshst" ::: "memory")
#define vio_rmb()       __asm__ __volatile__("dmb oshld" ::: "memory")
#define vio_mb()        __asm__ __volatile__("dsb sy" ::: "memory")
#define cpu_relax()     __asm__ __volatile__("yield" ::: "memory")
#else
#error "unsupported architecture"
#endif

/* 4.1.4.3 common configuration structure */
struct virtio_pci_common_cfg {
    volatile uint32_t device_feature_select;
    volatile uint32_t device_feature;
    volatile uint32_t driver_feature_select;
    volatile uint32_t driver_feature;
    volatile uint16_t msix_config;
    volatile uint16_t num_queues;
    volatile uint8_t  device_status;
    volatile uint8_t  config_generation;
    volatile uint16_t queue_select;
    volatile uint16_t queue_size;
    volatile uint16_t queue_msix_vector;
    volatile uint16_t queue_enable;
    volatile uint16_t queue_notify_off;
    volatile uint32_t queue_desc_lo;
    volatile uint32_t queue_desc_hi;
    volatile uint32_t queue_driver_lo;
    volatile uint32_t queue_driver_hi;
    volatile uint32_t queue_device_lo;
    volatile uint32_t queue_device_hi;
};

/* 2.7 split virtqueue */
#define VRING_DESC_F_NEXT   1u
#define VRING_DESC_F_WRITE  2u

struct vring_desc {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
};

struct vring_used_elem {
    uint32_t id;
    uint32_t len;
};

typedef struct {
    uint16_t            size;
    uint16_t            index;          /* queue index on the device */
    struct vring_desc   *desc;
    volatile uint16_t   *avail_flags, *avail_idx, *avail_ring;
    volatile uint16_t   *used_flags, *used_idx;
    volatile struct vring_used_elem *used_ring;
    uint16_t            avail_shadow;   /* next avail idx we will publish */
    uint16_t            last_used;      /* last used idx we consumed */
    volatile uint16_t   *notify;        /* doorbell */
    int                 notify32;       /* doorbell takes 32-bit writes (virtio-mmio) */
    void                *mem;           /* ring memory */
    size_t              memsize;
} virtqueue_t;

/* A DMA-able, physically contiguous buffer */
typedef struct {
    void        *va;
    uint64_t    pa;
    size_t      size;
} dmabuf_t;

typedef struct {
    pci_bdf_t                       bdf;
    pci_devhdl_t                    hdl;
    struct virtio_pci_common_cfg    *common;
    volatile uint8_t                *isr;
    volatile uint8_t                *devcfg;
    volatile uint8_t                *notify_base;
    uint32_t                        notify_mult;
    uint32_t                        notify_len;     /* length of the notify region */
    int                             irq;            /* -1 if none */
    /* MSI-X (PCI only). nvec == 0: the legacy INTx line, or virtio-mmio */
    pci_cap_t                       msix_cap;       /* the capability, NULL if not usable */
    unsigned                        nvec;           /* MSI-X vectors in use: 0, 1 or 2 */
    uint16_t                        vec_queue;      /* table entry of the virtqueues, or VIRTIO_MSI_NO_VECTOR */
    uint16_t                        vec_config;     /* table entry of configuration changes, or VIRTIO_MSI_NO_VECTOR */
    int                             irq_cfg;        /* IRQ of the configuration vector, -1 if none */
    int                             irq_intx;       /* the legacy line, kept for the fallback */
    void                            *bar_va[6];
    uint64_t                        bar_size[6];
    /* virtio-mmio transport (4.2): set instead of the PCI fields above */
    volatile uint32_t               *mmio;          /* this device's register block */
    uint64_t                        mmio_pa;
    void                            *mmio_map;      /* page-aligned mapping containing it */
    size_t                          mmio_map_size;
} virtio_pci_t;

/* 4.2.2 virtio-mmio register offsets (version 2, "modern") */
#define VIRTIO_MMIO_MAGIC           0x000   /* "virt" */
#define VIRTIO_MMIO_VERSION         0x004
#define VIRTIO_MMIO_DEVICE_ID       0x008
#define VIRTIO_MMIO_DEV_FEATURES    0x010
#define VIRTIO_MMIO_DEV_FEATURES_SEL 0x014
#define VIRTIO_MMIO_DRV_FEATURES    0x020
#define VIRTIO_MMIO_DRV_FEATURES_SEL 0x024
#define VIRTIO_MMIO_QUEUE_SEL       0x030
#define VIRTIO_MMIO_QUEUE_NUM_MAX   0x034
#define VIRTIO_MMIO_QUEUE_NUM       0x038
#define VIRTIO_MMIO_QUEUE_READY     0x044
#define VIRTIO_MMIO_QUEUE_NOTIFY    0x050
#define VIRTIO_MMIO_INT_STATUS      0x060
#define VIRTIO_MMIO_INT_ACK         0x064
#define VIRTIO_MMIO_STATUS          0x070
#define VIRTIO_MMIO_QUEUE_DESC_LO   0x080
#define VIRTIO_MMIO_QUEUE_DESC_HI   0x084
#define VIRTIO_MMIO_QUEUE_DRV_LO    0x090
#define VIRTIO_MMIO_QUEUE_DRV_HI    0x094
#define VIRTIO_MMIO_QUEUE_DEV_LO    0x0a0
#define VIRTIO_MMIO_QUEUE_DEV_HI    0x0a4
#define VIRTIO_MMIO_CONFIG_GEN      0x0fc
#define VIRTIO_MMIO_CONFIG          0x100
#define VIRTIO_MMIO_MAGIC_VALUE     0x74726976u

/* Where to look for virtio-mmio transports. QEMU "virt": 32 slots of 0x200
   bytes at 0x0a000000, slot n raises GIC SPI 16+n (QNX IRQ 48+n). */
typedef struct {
    uint64_t    base;
    unsigned    count;
    uint32_t    stride;
    int         irq0;           /* IRQ of slot 0, -1 = poll */
} virtio_mmio_window_t;
#define VIRTIO_MMIO_QEMU_VIRT   { 0x0a000000ull, 32u, 0x200u, 48 }

int  dma_alloc(dmabuf_t *b, size_t size);
void dma_free(dmabuf_t *b);

int  virtio_pci_find(virtio_pci_t *vp, uint16_t did, unsigned idx);
int  virtio_pci_init(virtio_pci_t *vp, uint64_t want_features, uint64_t *got_features);
int  virtio_pci_setup_queue(virtio_pci_t *vp, uint16_t qidx, virtqueue_t *vq, uint16_t maxsize);
void virtio_pci_driver_ok(virtio_pci_t *vp);
int  virtio_pci_reset(virtio_pci_t *vp);
void virtio_pci_release(virtio_pci_t *vp);

/* PCI: move from the legacy INTx line to MSI-X. Call after virtio_pci_find()
   and before virtio_pci_init(); on failure the INTx line stays in use.
   virtio_pci_init() and virtio_pci_setup_queue() return ENOSPC if the device
   does not take a vector: call virtio_pci_msix_off() and start again. */
int  virtio_pci_msix_on(virtio_pci_t *vp);
void virtio_pci_msix_off(virtio_pci_t *vp);
int  virtio_pci_msix_unmask(virtio_pci_t *vp);     /* once the interrupt threads are attached */

/* virtio-mmio discovery: the idx-th transport in the window whose device id
   matches (did is the PCI-style 0x1040+id, as for virtio_pci_find). After it
   succeeds every virtio_pci_* call above works on the mmio device. */
int  virtio_mmio_find(virtio_pci_t *vp, uint16_t did, unsigned idx, const virtio_mmio_window_t *w);

/* Transport-neutral helpers used by the device driver */
uint32_t virtio_isr_ack(virtio_pci_t *vp);         /* read + acknowledge interrupt status */
uint32_t virtio_config_generation(virtio_pci_t *vp);
volatile uint8_t *virtio_devcfg(virtio_pci_t *vp);
void     virtio_set_failed(virtio_pci_t *vp);

/* One buffer of a descriptor chain */
typedef struct {
    uint64_t pa;
    uint32_t len;
    int      device_writes;
} vq_seg_t;

int  vq_submit(virtqueue_t *vq, const vq_seg_t *segs, unsigned nsegs);     /* descriptors 0.. */
/* the chain in descriptors first..first+nsegs-1, head = first: several chains can be
   in the ring at once as long as each owns its own range of descriptors */
int  vq_submit_at(virtqueue_t *vq, uint16_t first, const vq_seg_t *segs, unsigned nsegs);
int  vq_poll_used(virtqueue_t *vq, uint32_t *id, uint32_t *len);
void vq_kick(virtqueue_t *vq);

#endif
