/* SPDX-License-Identifier: MIT */
/*
 * The memory the MTP gets: every buffer comes out of "mtp-buffers", after the page tables,
 * handed out in 16 KiB pages since the cold start and never given back (the buffers stay
 * with the MTP while it runs). Under the mailbox's lock.
 */

#include "mtp.h"

bool mtp_take(PMTP_DEVICE d, uint64_t size, uint64_t *offset)
{
    uint64_t need = (size + MTP_PAGE - 1) & ~(uint64_t)(MTP_PAGE - 1);

    if (need > d->layout.buf_size - d->used) {
        mtp_log("mtp-buffers: no room for 0x%llx bytes; 0x%llx of 0x%llx given out",
                (unsigned long long)need, (unsigned long long)d->used,
                (unsigned long long)d->layout.buf_size);
        return false;
    }
    *offset = d->used;
    d->used += need;
    return true;
}

/* A buffer RTKit asks for, at a device address of the driver's choosing. */
static enum coproc_rtkit_given mtp_buffer(void *ctx, struct coproc_rtkit_buffer *buf)
{
    PMTP_DEVICE d = ctx;
    uint64_t off;

    if (buf->iova) {
        mtp_log("buffer at the MTP's own address %016llx: not in mtp-buffers",
                (unsigned long long)buf->iova);
        return COPROC_RTKIT_REFUSED;
    }
    if (!mtp_take(d, buf->size, &off))
        return COPROC_RTKIT_REFUSED;
    buf->iova = MTP_IOVA_BASE + off;
    buf->dma.va = (char *)d->region.va + d->layout.buf_offset + off;
    buf->dma.dva = d->region.dva + d->layout.buf_offset + off;
    buf->dma.size = buf->size;
    return COPROC_RTKIT_TELL;
}

static bool mtp_unbuffer(void *ctx, struct coproc_rtkit_buffer *buf)
{
    UNREFERENCED_PARAMETER(ctx);
    UNREFERENCED_PARAMETER(buf);
    return true;
}

const struct coproc_rtkit_ops mtp_rtkit_ops = {mtp_buffer, mtp_unbuffer, NULL};
