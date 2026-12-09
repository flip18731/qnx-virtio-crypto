/*
 * virtio.h - minimal virtio 1.x (modern PCI transport, split virtqueue)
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
    int                             irq;            /* -1 if none */
    void                            *bar_va[6];
    uint64_t                        bar_size[6];
} virtio_pci_t;

int  dma_alloc(dmabuf_t *b, size_t size);
void dma_free(dmabuf_t *b);

int  virtio_pci_find(virtio_pci_t *vp, uint16_t did, unsigned idx);
int  virtio_pci_init(virtio_pci_t *vp, uint64_t want_features, uint64_t *got_features);
int  virtio_pci_setup_queue(virtio_pci_t *vp, uint16_t qidx, virtqueue_t *vq, uint16_t maxsize);
void virtio_pci_driver_ok(virtio_pci_t *vp);
void virtio_pci_reset(virtio_pci_t *vp);
void virtio_pci_release(virtio_pci_t *vp);

/* One buffer of a descriptor chain */
typedef struct {
    uint64_t pa;
    uint32_t len;
    int      device_writes;
} vq_seg_t;

int  vq_submit(virtqueue_t *vq, const vq_seg_t *segs, unsigned nsegs);
int  vq_poll_used(virtqueue_t *vq, uint32_t *id, uint32_t *len);
void vq_kick(virtqueue_t *vq);

#endif
