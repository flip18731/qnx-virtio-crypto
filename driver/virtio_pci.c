/*
 * virtio_pci.c - virtio 1.x transports for QNX 8.0: modern PCI (libpci + pci-server)
 *                and virtio-mmio (device-tree platforms such as QEMU virt on AArch64)
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <pci/cap_msix.h>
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
#if defined(__x86_64__)
    const int prot = PROT_READ | PROT_WRITE;                   /* PCI DMA is cache-coherent on x86 */
#else
    const int prot = PROT_READ | PROT_WRITE | PROT_NOCACHE;    /* no snooping guarantee: uncached */
#endif
    void *va = mmap(NULL, size, prot, MAP_PHYS | MAP_ANON | MAP_SHARED, NOFD, 0);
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

/* ---- MSI-X ------------------------------------------------------------- */

/* libpci loads capability modules from PCI_CAP_MODULE_DIR (default /lib/dll/pci).
   pci-server gets that variable from the boot script; a driver started later,
   from a shell or by SLM, may not have it. Without it, look where images keep
   the modules. */
static void cap_module_dir(void)
{
    static const char *const dirs[] = { "/lib/dll/pci", "/proc/boot", "/system/lib/dll/pci", "/usr/lib/dll/pci" };
    if (getenv("PCI_CAP_MODULE_DIR")) return;
    for (unsigned i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        char p[64];
        snprintf(p, sizeof(p), "%s/pci_cap-0x11.so", dirs[i]);
        if (access(p, R_OK) == 0) {
            if (i != 0) setenv("PCI_CAP_MODULE_DIR", dirs[i], 0);   /* dirs[0] is libpci's default */
            return;
        }
    }
}

/* Load the MSI-X capability module. The capability must start disabled: a
   predecessor that was killed had no chance to turn it off. NULL: no MSI-X. */
static pci_cap_t msix_open(virtio_pci_t *vp)
{
    cap_module_dir();
    int_t idx = pci_device_find_capid(vp->bdf, CAPID_MSIX);
    if (idx < 0) return NULL;
    pci_cap_t cap = NULL;
    pci_err_t r = pci_device_read_cap(vp->bdf, &cap, (uint_t)idx);
    if (r != PCI_ERR_OK) {
        log_info("MSI-X capability module not loaded (%s): the INTx line is used", pci_strerror(r));
        return NULL;
    }
    if (pci_device_cfg_cap_isenabled(vp->hdl, cap)) {
        r = pci_device_cfg_cap_disable(vp->hdl, pci_reqType_e_UNSPECIFIED, cap);
        log_info("MSI-X was still enabled from a previous instance: disabled (%s)", pci_strerror(r));
    }
    return cap;
}

/*
 * Two vectors when the device has them: table entry 0 for configuration
 * changes, entry 1 for both virtqueues. The thread that wakes requesters is
 * then never woken for anything else and has no status register to read. With
 * a single entry it carries the virtqueues and configuration changes get no
 * vector. Entries beyond those are marked unused, so no IRQ is taken for them.
 */
int virtio_pci_msix_on(virtio_pci_t *vp)
{
    pci_cap_t cap = vp->msix_cap;
    if (cap == NULL) return ENOTSUP;
    uint_t have = cap_msix_get_nirq(cap);
    if (have == 0) return ENOTSUP;
    unsigned want = have >= 2 ? 2 : 1;
    for (uint_t e = want; e < have; e++) (void)cap_msix_set_irq_entry(vp->hdl, cap, e, -1);
    pci_err_t r = pci_device_cfg_cap_enable(vp->hdl, pci_reqType_e_MANDATORY, cap);
    pci_irq_t irqs[2] = { -1, -1 };
    int_t n = 2;
    if (r == PCI_ERR_OK) r = pci_device_read_irq(vp->hdl, &n, irqs);    /* in table entry order */
    if (r != PCI_ERR_OK || n != (int_t)want) {
        log_info("MSI-X not enabled (%s, %d IRQ(s) for %u vector(s)): the INTx line is used",
                 pci_strerror(r), (int)n, want);
        virtio_pci_msix_off(vp);
        return EIO;
    }
    vp->nvec = want;
    vp->vec_config = (want == 2) ? 0 : VIRTIO_MSI_NO_VECTOR;
    vp->vec_queue = (uint16_t)(want - 1);
    vp->irq_cfg = (want == 2) ? irqs[0] : -1;
    vp->irq = irqs[want - 1];
    return EOK;
}

/* Back to the INTx line: the device did not take our vectors, or shutdown. */
void virtio_pci_msix_off(virtio_pci_t *vp)
{
    if (vp->msix_cap && pci_device_cfg_cap_isenabled(vp->hdl, vp->msix_cap)) {
        (void)pci_device_cfg_cap_disable(vp->hdl, pci_reqType_e_UNSPECIFIED, vp->msix_cap);
    }
    vp->nvec = 0;
    vp->vec_queue = vp->vec_config = VIRTIO_MSI_NO_VECTOR;
    vp->irq_cfg = -1;
    vp->irq = vp->irq_intx;
    pci_cmd_t cmd = 0;      /* the line may have been switched off together with MSI-X on */
    if (vp->hdl && pci_device_read_cmd(vp->bdf, &cmd) == PCI_ERR_OK && (cmd & PCI_CMD_INTX_DIS)) {
        pci_device_write_cmd(vp->hdl, (pci_cmd_t)(cmd & ~PCI_CMD_INTX_DIS), NULL);
    }
}

/* MSI-X table entries come out of reset masked: open the ones in use. */
int virtio_pci_msix_unmask(virtio_pci_t *vp)
{
    for (unsigned e = 0; e < vp->nvec; e++) {
        pci_err_t r = cap_msix_unmask_irq_entry(vp->hdl, vp->msix_cap, e);
        if (r != PCI_ERR_OK && r != PCI_ERR_EALREADY) {
            log_err("cannot unmask MSI-X table entry %u: %s", e, pci_strerror(r));
            return EIO;
        }
    }
    return EOK;
}

/* ---- device discovery and capability parsing --------------------------- */

int virtio_pci_find(virtio_pci_t *vp, uint16_t did, unsigned idx)
{
    memset(vp, 0, sizeof(*vp));
    vp->irq = vp->irq_intx = vp->irq_cfg = -1;
    vp->vec_queue = vp->vec_config = VIRTIO_MSI_NO_VECTOR;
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
    ptr &= 0xfcu;                               /* the low two bits are reserved */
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
                        vp->notify_len = len;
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
        ptr = (uint8_t)(next & 0xfcu);
    }
    if (!vp->common || !vp->notify_base || !vp->isr || !vp->devcfg) {
        log_err("device lacks required virtio PCI capabilities");
        return ENOTSUP;
    }

    /* The legacy INTx line. virtio_pci_msix_on() replaces it with MSI-X vectors
       where it can; msix_open() comes first so that the line is what is read here. */
    vp->msix_cap = msix_open(vp);
    pci_irq_t irqs[1];
    int_t nirq = 1;
    if (pci_device_read_irq(vp->hdl, &nirq, irqs) == PCI_ERR_OK && nirq > 0) {
        vp->irq = irqs[0];
    }
    vp->irq_intx = vp->irq;

    /* Enable memory decoding + bus mastering (DMA), keep INTx enabled */
    pci_cmd_t cmd = 0;
    pci_device_read_cmd(vp->bdf, &cmd);
    cmd = (pci_cmd_t)((cmd | PCI_CMD_MEM | PCI_CMD_BUSMASTER) & ~PCI_CMD_INTX_DIS);
    pci_device_write_cmd(vp->hdl, cmd, NULL);
    return EOK;
}

/* ---- virtio-mmio transport (virtio 1.2, 4.2) ---------------------------- */

#define MR(vp, off)     ((vp)->mmio[(off) / 4u])    /* 32-bit register access only */

int virtio_mmio_find(virtio_pci_t *vp, uint16_t did, unsigned idx, const virtio_mmio_window_t *w)
{
    memset(vp, 0, sizeof(*vp));
    vp->irq = vp->irq_intx = vp->irq_cfg = -1;      /* no MSI-X on this transport */
    vp->vec_queue = vp->vec_config = VIRTIO_MSI_NO_VECTOR;
    vp->bdf = PCI_BDF_NONE;
    const uint32_t want = (uint32_t)did - 0x1040u;      /* PCI 0x1040+id -> virtio device id */
    size_t len = ((size_t)w->count * w->stride + 4095u) & ~(size_t)4095u;
    uint64_t pa0 = w->base & ~(uint64_t)4095u;
    len += (size_t)(w->base - pa0);
    void *map = mmap_device_memory(NULL, len, PROT_READ | PROT_WRITE | PROT_NOCACHE, 0, pa0);
    if (map == MAP_FAILED) {
        log_err("cannot map virtio-mmio window 0x%llx: %s", (unsigned long long)w->base, strerror(errno));
        return errno;
    }
    unsigned seen = 0;
    for (unsigned slot = 0; slot < w->count; slot++) {
        volatile uint32_t *r = (volatile uint32_t *)((uint8_t *)map + (w->base - pa0) + (size_t)slot * w->stride);
        if (r[VIRTIO_MMIO_MAGIC / 4] != VIRTIO_MMIO_MAGIC_VALUE || r[VIRTIO_MMIO_DEVICE_ID / 4] != want) {
            continue;       /* not virtio, empty slot (id 0) or another device type */
        }
        if (seen++ != idx) {
            continue;
        }
        uint32_t ver = r[VIRTIO_MMIO_VERSION / 4];
        if (ver != 2) {
            log_err("virtio-mmio slot %u is version %u; only version 2 (virtio 1.x) is supported"
                    " (QEMU: -global virtio-mmio.force-legacy=false)", slot, ver);
            munmap_device_memory(map, len);
            return ENOTSUP;
        }
        vp->mmio = r;
        vp->mmio_pa = w->base + (uint64_t)slot * w->stride;
        vp->mmio_map = map;
        vp->mmio_map_size = len;
        vp->devcfg = (volatile uint8_t *)r + VIRTIO_MMIO_CONFIG;
        vp->irq = (w->irq0 >= 0) ? w->irq0 + (int)slot : -1;
        log_info("virtio-mmio slot %u at 0x%llx, irq %d", slot, (unsigned long long)vp->mmio_pa, vp->irq);
        return EOK;
    }
    munmap_device_memory(map, len);
    return ENODEV;
}

static uint8_t get_status(virtio_pci_t *vp)
{
    return vp->mmio ? (uint8_t)MR(vp, VIRTIO_MMIO_STATUS) : vp->common->device_status;
}

static void set_status(virtio_pci_t *vp, uint8_t s)
{
    if (vp->mmio) MR(vp, VIRTIO_MMIO_STATUS) = s;
    else vp->common->device_status = s;
}

uint32_t virtio_isr_ack(virtio_pci_t *vp)
{
    if (vp->mmio) {
        uint32_t s = MR(vp, VIRTIO_MMIO_INT_STATUS);
        MR(vp, VIRTIO_MMIO_INT_ACK) = s;            /* mmio needs an explicit ack */
        return s;
    }
    return *vp->isr;                                /* PCI: reading clears it */
}

uint32_t virtio_config_generation(virtio_pci_t *vp)
{
    return vp->mmio ? MR(vp, VIRTIO_MMIO_CONFIG_GEN) : vp->common->config_generation;
}

volatile uint8_t *virtio_devcfg(virtio_pci_t *vp)
{
    return vp->devcfg;
}

void virtio_set_failed(virtio_pci_t *vp)
{
    if (vp->mmio || vp->common) set_status(vp, (uint8_t)(get_status(vp) | VIRTIO_STATUS_FAILED));
}

static int mmio_init(virtio_pci_t *vp, uint64_t want, uint64_t *got)
{
    if (virtio_pci_reset(vp) != EOK) {
        log_err("device did not complete reset");
        return EIO;
    }
    set_status(vp, VIRTIO_STATUS_ACKNOWLEDGE);
    set_status(vp, VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER);
    MR(vp, VIRTIO_MMIO_DEV_FEATURES_SEL) = 0;
    uint64_t dev = MR(vp, VIRTIO_MMIO_DEV_FEATURES);
    MR(vp, VIRTIO_MMIO_DEV_FEATURES_SEL) = 1;
    dev |= (uint64_t)MR(vp, VIRTIO_MMIO_DEV_FEATURES) << 32;
    uint64_t drv = dev & (want | (1ull << VIRTIO_F_VERSION_1));
    if (!(drv & (1ull << VIRTIO_F_VERSION_1))) {
        log_err("device does not offer VIRTIO_F_VERSION_1");
        virtio_set_failed(vp);
        return ENOTSUP;
    }
    MR(vp, VIRTIO_MMIO_DRV_FEATURES_SEL) = 0;
    MR(vp, VIRTIO_MMIO_DRV_FEATURES) = (uint32_t)drv;
    MR(vp, VIRTIO_MMIO_DRV_FEATURES_SEL) = 1;
    MR(vp, VIRTIO_MMIO_DRV_FEATURES) = (uint32_t)(drv >> 32);
    set_status(vp, (uint8_t)(get_status(vp) | VIRTIO_STATUS_FEATURES_OK));
    if (!(get_status(vp) & VIRTIO_STATUS_FEATURES_OK)) {
        log_err("device rejected features 0x%llx", (unsigned long long)drv);
        virtio_set_failed(vp);
        return ENOTSUP;
    }
    if (got) *got = drv;
    return EOK;
}

/* ---- transport-neutral entry points ------------------------------------ */

int virtio_pci_reset(virtio_pci_t *vp)
{
    set_status(vp, 0);
    for (int i = 0; i < 1000; i++) {            /* up to 100 ms */
        if (get_status(vp) == 0) return EOK;
        usleep(100);
    }
    return ETIMEDOUT;
}

int virtio_pci_init(virtio_pci_t *vp, uint64_t want, uint64_t *got)
{
    if (vp->mmio) {
        return mmio_init(vp, want, got);
    }
    struct virtio_pci_common_cfg *c = vp->common;
    if (virtio_pci_reset(vp) != EOK) {
        log_err("device did not complete reset");
        return EIO;
    }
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
    /* Configuration changes get an MSI-X vector of their own when two are in use.
       A device that cannot use the vector answers the read with NO_VECTOR (4.1.5.1.2). */
    uint16_t cv = vp->vec_config;
    c->msix_config = cv;
    if (cv != VIRTIO_MSI_NO_VECTOR && c->msix_config != cv) {
        log_info("the device did not take MSI-X vector %u for configuration changes", (unsigned)cv);
        return ENOSPC;
    }
    if (got) *got = drv;
    return EOK;
}

int virtio_pci_setup_queue(virtio_pci_t *vp, uint16_t qidx, virtqueue_t *vq, uint16_t maxsize)
{
    struct virtio_pci_common_cfg *c = vp->common;
    memset(vq, 0, sizeof(*vq));
    uint16_t size;
    if (vp->mmio) {
        MR(vp, VIRTIO_MMIO_QUEUE_SEL) = qidx;
        if (MR(vp, VIRTIO_MMIO_QUEUE_READY) != 0) {
            return EBUSY;
        }
        uint32_t max = MR(vp, VIRTIO_MMIO_QUEUE_NUM_MAX);
        size = (uint16_t)(max > 0xffffu ? 0xffffu : max);
    } else {
        c->queue_select = qidx;
        size = c->queue_size;
    }
    if (size == 0) {
        return ENOENT;
    }
    if (size > maxsize) {
        size = maxsize;     /* any value <= device max is allowed for split queues... */
        while (size & (size - 1)) size &= (uint16_t)(size - 1);  /* ...keep it a power of 2 */
        if (!vp->mmio) c->queue_size = size;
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

    if (vp->mmio) {
        MR(vp, VIRTIO_MMIO_QUEUE_NUM)     = size;   /* mmio: the driver always sets the size */
        MR(vp, VIRTIO_MMIO_QUEUE_DESC_LO) = (uint32_t)m.pa;
        MR(vp, VIRTIO_MMIO_QUEUE_DESC_HI) = (uint32_t)(m.pa >> 32);
        MR(vp, VIRTIO_MMIO_QUEUE_DRV_LO)  = (uint32_t)(m.pa + desc_sz);
        MR(vp, VIRTIO_MMIO_QUEUE_DRV_HI)  = (uint32_t)((m.pa + desc_sz) >> 32);
        MR(vp, VIRTIO_MMIO_QUEUE_DEV_LO)  = (uint32_t)(m.pa + used_off);
        MR(vp, VIRTIO_MMIO_QUEUE_DEV_HI)  = (uint32_t)((m.pa + used_off) >> 32);
        vq->notify = (volatile uint16_t *)&MR(vp, VIRTIO_MMIO_QUEUE_NOTIFY);
        vq->notify32 = 1;
        MR(vp, VIRTIO_MMIO_QUEUE_READY) = 1;
        return EOK;
    }
    /* Both virtqueues share one MSI-X vector: one request is in flight at a time,
       so a second vector would never be busy. */
    uint16_t qv = vp->vec_queue;
    c->queue_msix_vector = qv;
    if (qv != VIRTIO_MSI_NO_VECTOR && c->queue_msix_vector != qv) {
        log_info("the device did not take MSI-X vector %u for queue %u", (unsigned)qv, (unsigned)qidx);
        dma_free(&m);
        memset(vq, 0, sizeof(*vq));
        return ENOSPC;
    }
    c->queue_desc_lo   = (uint32_t)m.pa;
    c->queue_desc_hi   = (uint32_t)(m.pa >> 32);
    c->queue_driver_lo = (uint32_t)(m.pa + desc_sz);
    c->queue_driver_hi = (uint32_t)((m.pa + desc_sz) >> 32);
    c->queue_device_lo = (uint32_t)(m.pa + used_off);
    c->queue_device_hi = (uint32_t)((m.pa + used_off) >> 32);
    /* the doorbell must lie inside the notify capability the device described */
    uint64_t noff = (uint64_t)c->queue_notify_off * vp->notify_mult;
    if (noff + 2u > vp->notify_len) {
        dma_free(&m);
        memset(vq, 0, sizeof(*vq));
        return EINVAL;
    }
    vq->notify = (volatile uint16_t *)(vp->notify_base + noff);
    c->queue_enable = 1;
    return EOK;
}

void virtio_pci_driver_ok(virtio_pci_t *vp)
{
    set_status(vp, (uint8_t)(get_status(vp) | VIRTIO_STATUS_DRIVER_OK));
}

void virtio_pci_release(virtio_pci_t *vp)
{
    if (vp->mmio) {
        virtio_pci_reset(vp);               /* the device stops all DMA on reset */
        munmap_device_memory(vp->mmio_map, vp->mmio_map_size);
        memset(vp, 0, sizeof(*vp));
        return;
    }
    if (vp->common) {
        virtio_pci_reset(vp);
    }
    for (int i = 0; i < 6; i++) {
        if (vp->bar_va[i]) munmap_device_memory(vp->bar_va[i], vp->bar_size[i]);
    }
    if (vp->hdl) {
        /* stop the device from touching memory we are about to free */
        pci_cmd_t cmd = 0, now = 0;
        pci_err_t err = pci_device_read_cmd(vp->bdf, &cmd);
        if (err == PCI_ERR_OK) err = pci_device_write_cmd(vp->hdl, (pci_cmd_t)(cmd & ~PCI_CMD_BUSMASTER), &now);
        if (err != PCI_ERR_OK) log_err("cannot turn off bus mastering: %s", pci_strerror(err));
        else log_info("bus mastering off (PCI command 0x%x)", (unsigned)now);
        if (vp->msix_cap) {
            virtio_pci_msix_off(vp);
            free(vp->msix_cap);
        }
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
    vio_wmb();                                         /* descriptors before avail idx */
    vq->avail_shadow++;
    *vq->avail_idx = vq->avail_shadow;
    return EOK;
}

/* the same for a chain in descriptors first..first+nsegs-1 (requests in flight together, -q) */
int vq_submit_at(virtqueue_t *vq, uint16_t first, const vq_seg_t *segs, unsigned nsegs)
{
    if (nsegs == 0 || (unsigned)first + nsegs > vq->size) {
        return EINVAL;
    }
    for (unsigned i = 0; i < nsegs; i++) {
        struct vring_desc *d = &vq->desc[first + i];
        d->addr  = segs[i].pa;
        d->len   = segs[i].len;
        d->flags = (uint16_t)((segs[i].device_writes ? VRING_DESC_F_WRITE : 0) |
                              (i + 1 < nsegs ? VRING_DESC_F_NEXT : 0));
        d->next  = (uint16_t)(i + 1 < nsegs ? first + i + 1 : 0);
    }
    vq->avail_ring[vq->avail_shadow % vq->size] = first;   /* head descriptor */
    vio_wmb();                                         /* descriptors before avail idx */
    vq->avail_shadow++;
    *vq->avail_idx = vq->avail_shadow;
    return EOK;
}

void vq_kick(virtqueue_t *vq)
{
    vio_mb();                                          /* avail idx visible before the doorbell */
    if (vq->notify32) *(volatile uint32_t *)vq->notify = vq->index;
    else *vq->notify = vq->index;
}

int vq_poll_used(virtqueue_t *vq, uint32_t *id, uint32_t *len)
{
    if (*vq->used_idx == vq->last_used) {
        return 0;
    }
    vio_rmb();                                         /* used idx before used ring / data */
    volatile struct vring_used_elem *e = &vq->used_ring[vq->last_used % vq->size];
    if (id)  *id = e->id;
    if (len) *len = e->len;
    vq->last_used++;
    return 1;
}
