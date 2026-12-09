/*
 * virtio_pci.c - virtio 1.x modern PCI transport for QNX 8.0 (libpci + pci-server)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include "virtio.h"
#include "log.h"

#define PCI_CAP_PTR         0x34
#define PCI_CAPID_VNDR      0x09
#define PCI_CMD_MEM         0x0002u
#define PCI_CMD_BUSMASTER   0x0004u
#define PCI_CMD_INTX_DIS    0x0400u
#define VIRTIO_VENDOR       0x1af4

/* ---- DMA memory -------------------------------------------------------- */

int dma_alloc(dmabuf_t *b, size_t size)
{
    size = (size + 4095u) & ~(size_t)4095u;
    /* MAP_PHYS|MAP_ANON gives physically contiguous RAM (needs PROCMGR_AID_MEM_PHYS) */
    void *va = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PHYS | MAP_ANON | MAP_SHARED, NOFD, 0);
    if (va == MAP_FAILED) {
        return errno;
    }
    off64_t pa;
    size_t contig = 0;
    if (mem_offset64(va, NOFD, size, &pa, &contig) == -1 || contig < size) {
        int e = errno ? errno : ENOMEM;
        munmap(va, size);
        return e;
    }
    memset(va, 0, size);
    b->va = va;
    b->pa = (uint64_t)pa;
    b->size = size;
    return EOK;
}

void dma_free(dmabuf_t *b)
{
    if (b->va) {
        munmap(b->va, b->size);
    }
    memset(b, 0, sizeof(*b));
}

/* ---- device discovery and capability parsing --------------------------- */

int virtio_pci_find(virtio_pci_t *vp, uint16_t did, unsigned idx)
{
    memset(vp, 0, sizeof(*vp));
    vp->irq = -1;
    vp->bdf = pci_device_find(idx, VIRTIO_VENDOR, did, PCI_CCODE_ANY);
    if (vp->bdf == PCI_BDF_NONE) {
        return ENODEV;
    }
    pci_err_t err;
    vp->hdl = pci_device_attach(vp->bdf, pci_attachFlags_EXCLUSIVE_OWNER, &err);
    if (vp->hdl == NULL) {
        log_err("pci_device_attach failed: %s", pci_strerror(err));
        return EBUSY;
    }

    /* Map every memory BAR */
    pci_ba_t ba[7];
    int_t nba = 7;
    err = pci_device_read_ba(vp->hdl, &nba, ba, pci_reqType_e_UNSPECIFIED);
    if (err != PCI_ERR_OK) {
        log_err("pci_device_read_ba failed: %s", pci_strerror(err));
        return EIO;
    }
    for (int i = 0; i < nba; i++) {
        if (ba[i].type != pci_asType_e_MEM || ba[i].bar_num < 0 || ba[i].bar_num > 5) {
            continue;
        }
        pci_ba_t xl;
        if (pci_device_map_as(vp->hdl, &ba[i], &xl) != PCI_ERR_OK) {
            xl = ba[i];
        }
        void *va = mmap_device_memory(NULL, xl.size, PROT_READ | PROT_WRITE | PROT_NOCACHE, 0, xl.addr);
        if (va == MAP_FAILED) {
            /* not fatal: only BARs referenced by virtio capabilities are needed */
            log_info("BAR%d (phys 0x%llx size 0x%llx attr 0x%x) not mapped: %s", ba[i].bar_num,
                     (unsigned long long)xl.addr, (unsigned long long)xl.size, (unsigned)xl.attr, strerror(errno));
            continue;
        }
        vp->bar_va[ba[i].bar_num] = va;
        vp->bar_size[ba[i].bar_num] = xl.size;
        log_info("BAR%d: phys 0x%llx size 0x%llx", ba[i].bar_num,
                 (unsigned long long)xl.addr, (unsigned long long)xl.size);
    }

    /* Walk the PCI capability list looking for virtio vendor capabilities (4.1.4) */
    uint8_t ptr = 0;
    pci_device_cfg_rd8(vp->bdf, PCI_CAP_PTR, &ptr);
    int guard = 48;
    while (ptr != 0 && guard-- > 0) {
        uint8_t id, next, cfg_type, bar;
        uint32_t off, len;
        pci_device_cfg_rd8(vp->bdf, ptr, &id);
        pci_device_cfg_rd8(vp->bdf, ptr + 1, &next);
        if (id == PCI_CAPID_VNDR) {
            pci_device_cfg_rd8(vp->bdf, ptr + 3, &cfg_type);
            pci_device_cfg_rd8(vp->bdf, ptr + 4, &bar);
            pci_device_cfg_rd32(vp->bdf, ptr + 8, &off);
            pci_device_cfg_rd32(vp->bdf, ptr + 12, &len);
            uint8_t *base = (bar < 6) ? vp->bar_va[bar] : NULL;
            if (base != NULL && (uint64_t)off + len <= vp->bar_size[bar]) {
                switch (cfg_type) {
                case VIRTIO_PCI_CAP_COMMON_CFG:
                    if (!vp->common) vp->common = (struct virtio_pci_common_cfg *)(base + off);
                    break;
                case VIRTIO_PCI_CAP_NOTIFY_CFG:
                    if (!vp->notify_base) {
                        vp->notify_base = base + off;
                        pci_device_cfg_rd32(vp->bdf, ptr + 16, &vp->notify_mult);
                    }
                    break;
                case VIRTIO_PCI_CAP_ISR_CFG:
                    if (!vp->isr) vp->isr = base + off;
                    break;
                case VIRTIO_PCI_CAP_DEVICE_CFG:
                    if (!vp->devcfg) vp->devcfg = base + off;
                    break;
                default:
                    break;
                }
            }
        }
        ptr = next;
    }
    if (!vp->common || !vp->notify_base || !vp->isr || !vp->devcfg) {
        log_err("device lacks required virtio PCI capabilities");
        return ENOTSUP;
    }

    /* Legacy INTx line (MSI-X is left disabled: msix vectors = NO_VECTOR) */
    pci_irq_t irqs[1];
    int_t nirq = 1;
    if (pci_device_read_irq(vp->hdl, &nirq, irqs) == PCI_ERR_OK && nirq > 0) {
        vp->irq = irqs[0];
    }

    /* Enable memory decoding + bus mastering (DMA), keep INTx enabled */
    pci_cmd_t cmd = 0;
    pci_device_read_cmd(vp->bdf, &cmd);
    cmd = (pci_cmd_t)((cmd | PCI_CMD_MEM | PCI_CMD_BUSMASTER) & ~PCI_CMD_INTX_DIS);
    pci_device_write_cmd(vp->hdl, cmd, NULL);
    return EOK;
}

void virtio_pci_reset(virtio_pci_t *vp)
{
    vp->common->device_status = 0;
    for (int i = 0; i < 1000 && vp->common->device_status != 0; i++) {
        usleep(100);
    }
}

int virtio_pci_init(virtio_pci_t *vp, uint64_t want, uint64_t *got)
{
    struct virtio_pci_common_cfg *c = vp->common;
    virtio_pci_reset(vp);
    c->device_status = VIRTIO_STATUS_ACKNOWLEDGE;
    c->device_status = VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER;

    uint64_t dev = 0;
    c->device_feature_select = 0;
    dev = c->device_feature;
    c->device_feature_select = 1;
    dev |= (uint64_t)c->device_feature << 32;

    uint64_t drv = dev & (want | (1ull << VIRTIO_F_VERSION_1));
    if (!(drv & (1ull << VIRTIO_F_VERSION_1))) {
        log_err("device does not offer VIRTIO_F_VERSION_1");
        c->device_status |= VIRTIO_STATUS_FAILED;
        return ENOTSUP;
    }
    c->driver_feature_select = 0;
    c->driver_feature = (uint32_t)drv;
    c->driver_feature_select = 1;
    c->driver_feature = (uint32_t)(drv >> 32);
    c->device_status |= VIRTIO_STATUS_FEATURES_OK;
    if (!(c->device_status & VIRTIO_STATUS_FEATURES_OK)) {
        log_err("device rejected features 0x%llx", (unsigned long long)drv);
        c->device_status |= VIRTIO_STATUS_FAILED;
        return ENOTSUP;
    }
    c->msix_config = 0xffff;    /* VIRTIO_MSI_NO_VECTOR */
    if (got) *got = drv;
    return EOK;
}

int virtio_pci_setup_queue(virtio_pci_t *vp, uint16_t qidx, virtqueue_t *vq, uint16_t maxsize)
{
    struct virtio_pci_common_cfg *c = vp->common;
    memset(vq, 0, sizeof(*vq));
    c->queue_select = qidx;
    uint16_t size = c->queue_size;
    if (size == 0) {
        return ENOENT;
    }
    if (size > maxsize) {
        size = maxsize;     /* any value <= device max is allowed for split queues... */
        while (size & (size - 1)) size &= (uint16_t)(size - 1);  /* ...keep it a power of 2 */
        c->queue_size = size;
    }
    size_t desc_sz  = 16u * size;
    size_t avail_sz = 6u + 2u * size;
    size_t used_off = (desc_sz + avail_sz + 3u) & ~(size_t)3u;
    size_t used_sz  = 6u + 8u * size;

    dmabuf_t m;
    int rc = dma_alloc(&m, used_off + used_sz);
    if (rc != EOK) {
        return rc;
    }
    uint8_t *b = m.va;
    vq->size = size;
    vq->index = qidx;
    vq->mem = m.va;
    vq->memsize = m.size;
    vq->desc = (struct vring_desc *)b;
    vq->avail_flags = (uint16_t *)(b + desc_sz);
    vq->avail_idx   = vq->avail_flags + 1;
    vq->avail_ring  = vq->avail_flags + 2;
    vq->used_flags  = (uint16_t *)(b + used_off);
    vq->used_idx    = vq->used_flags + 1;
    vq->used_ring   = (struct vring_used_elem *)(b + used_off + 4);

    c->queue_msix_vector = 0xffff;
    c->queue_desc_lo   = (uint32_t)m.pa;
    c->queue_desc_hi   = (uint32_t)(m.pa >> 32);
    c->queue_driver_lo = (uint32_t)(m.pa + desc_sz);
    c->queue_driver_hi = (uint32_t)((m.pa + desc_sz) >> 32);
    c->queue_device_lo = (uint32_t)(m.pa + used_off);
    c->queue_device_hi = (uint32_t)((m.pa + used_off) >> 32);
    vq->notify = (volatile uint16_t *)(vp->notify_base + (size_t)c->queue_notify_off * vp->notify_mult);
    c->queue_enable = 1;
    return EOK;
}

void virtio_pci_driver_ok(virtio_pci_t *vp)
{
    vp->common->device_status |= VIRTIO_STATUS_DRIVER_OK;
}

void virtio_pci_release(virtio_pci_t *vp)
{
    if (vp->common) {
        virtio_pci_reset(vp);
    }
    for (int i = 0; i < 6; i++) {
        if (vp->bar_va[i]) munmap_device_memory(vp->bar_va[i], vp->bar_size[i]);
    }
    if (vp->hdl) {
        pci_device_detach(vp->hdl);
    }
    memset(vp, 0, sizeof(*vp));
}

/* ---- split virtqueue --------------------------------------------------- */

/*
 * The driver keeps at most one request in flight per queue, so the
 * descriptor chain always starts at descriptor 0. That keeps the ring logic
 * trivial and is enough for a synchronous, single-request-per-queue design.
 */
int vq_submit(virtqueue_t *vq, const vq_seg_t *segs, unsigned nsegs)
{
    if (nsegs == 0 || nsegs > vq->size) {
        return EINVAL;
    }
    for (unsigned i = 0; i < nsegs; i++) {
        struct vring_desc *d = &vq->desc[i];
        d->addr  = segs[i].pa;
        d->len   = segs[i].len;
        d->flags = (uint16_t)((segs[i].device_writes ? VRING_DESC_F_WRITE : 0) |
                              (i + 1 < nsegs ? VRING_DESC_F_NEXT : 0));
        d->next  = (uint16_t)(i + 1 < nsegs ? i + 1 : 0);
    }
    vq->avail_ring[vq->avail_shadow % vq->size] = 0;   /* head descriptor */
    __asm__ __volatile__("" ::: "memory");             /* x86: stores are ordered */
    vq->avail_shadow++;
    *vq->avail_idx = vq->avail_shadow;
    return EOK;
}

void vq_kick(virtqueue_t *vq)
{
    __asm__ __volatile__("mfence" ::: "memory");
    *vq->notify = vq->index;
}

int vq_poll_used(virtqueue_t *vq, uint32_t *id, uint32_t *len)
{
    if (*vq->used_idx == vq->last_used) {
        return 0;
    }
    __asm__ __volatile__("" ::: "memory");
    volatile struct vring_used_elem *e = &vq->used_ring[vq->last_used % vq->size];
    if (id)  *id = e->id;
    if (len) *len = e->len;
    vq->last_used++;
    return 1;
}
