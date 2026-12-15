/* SPDX-License-Identifier: Apache-2.0
 * Isolated test binary ONLY. Link wrapping is not used by devc-vcrypto.
 * The standard executable and the standard IFS contain neither wrapper.
 *
 * QEMU's virtio-crypto device takes every MSI-X vector a driver asks for,
 * pci-server always has vectors to give, and the device never sends a
 * configuration-change interrupt. Three parts of the driver would therefore
 * never run in a test. This wrapper changes what the driver is told at two
 * places; everything that happens afterwards is the driver's own, unchanged
 * code, and where a vector is refused it is the device that refuses it.
 *
 *   VC_MSIX_CASE=no-vectors     pci-server cannot enable the capability
 *   VC_MSIX_CASE=queue-vector   the driver asks for a queue vector that is not in the
 *                               device's table: the device answers NO_VECTOR
 *   VC_MSIX_CASE=config-vector  the same for the configuration vector
 *   VC_MSIX_CASE=swap           the device is told to send completions on the
 *                               configuration vector: the configuration thread runs once
 *                               per completion, the completion thread never does, and
 *                               the lost-interrupt watchdog has to find every completion
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../driver/virtio.h"

static const char *lab_case(void)
{
    const char *c = getenv("VC_MSIX_CASE");
    return c ? c : "";
}

extern pci_err_t __real_pci_device_cfg_cap_enable(pci_devhdl_t, pci_reqType_t, pci_cap_t);
pci_err_t __wrap_pci_device_cfg_cap_enable(pci_devhdl_t hdl, pci_reqType_t type, pci_cap_t cap)
{
    if (!strcmp(lab_case(), "no-vectors")) {
        fprintf(stderr, "LAB msix: pci_device_cfg_cap_enable() answers PCI_ERR_CAP_NIRQ\n");
        fflush(stderr);
        return PCI_ERR_CAP_NIRQ;
    }
    return __real_pci_device_cfg_cap_enable(hdl, type, cap);
}

extern int __real_virtio_pci_msix_on(virtio_pci_t *);
int __wrap_virtio_pci_msix_on(virtio_pci_t *vp)
{
    int rc = __real_virtio_pci_msix_on(vp);
    const char *c = lab_case();
    if (rc != EOK || vp->nvec == 0) return rc;
    if (!strcmp(c, "queue-vector")) {
        vp->vec_queue = (uint16_t)(vp->nvec + 6u);
        fprintf(stderr, "LAB msix: the driver will ask for queue vector %u; the table has %u\n", (unsigned)vp->vec_queue, vp->nvec);
    } else if (!strcmp(c, "config-vector") && vp->nvec == 2) {
        vp->vec_config = (uint16_t)(vp->nvec + 6u);
        fprintf(stderr, "LAB msix: the driver will ask for configuration vector %u; the table has %u\n",
                (unsigned)vp->vec_config, vp->nvec);
    } else if (!strcmp(c, "swap") && vp->nvec == 2) {
        vp->vec_queue = 0;
        vp->vec_config = 1;
        fprintf(stderr, "LAB msix: completions are routed to the configuration vector (IRQ %d)\n", vp->irq_cfg);
    }
    fflush(stderr);
    return rc;
}
