/* SPDX-License-Identifier: MIT */
/* Android Binder virtual device sub-driver (VDEV_TYPE_BINDER). */
#include "vdev_internal.h"

/* ---- Binder BINDER_WRITE_READ marshaler ---- */
static uint32_t binder_bc_arg_size(uint32_t cmd)
{
    return (cmd >> 16) & 0x3fffu;
}

static void slot_record_fda_fds(struct vdev_open_slot *slot, uint64_t buf_ptr,
                                const int32_t *fds, uint32_t count)
{
    if (!buf_ptr || !fds || count == 0)
        return;
    if (count > VDEV_MAX_FDS)
        count = VDEV_MAX_FDS;
    vdev_lock();
    struct vdev_fda_entry *tbl = slot->fda_entries;
    if (!tbl) {
        size_t bytes = (size_t)VDEV_FDA_SLOTS * sizeof(struct vdev_fda_entry);
        long addr = svbox_internal_mmap(bytes, PROT_READ_ | PROT_WRITE_,
                                        MAP_PRIVATE_ | MAP_ANONYMOUS_, -1, 0);
        if (addr < 0 && addr >= -4095) {
            vdev_unlock();
            return;
        }
        tbl = (struct vdev_fda_entry *)(uintptr_t)addr;
        __atomic_store_n(&slot->fda_entries, tbl, __ATOMIC_RELEASE);
    }
    int free_idx = -1;
    for (uint32_t i = 0; i < VDEV_FDA_SLOTS; i++) {
        if (tbl[i].buf_ptr == buf_ptr) {
            free_idx = (int)i;
            break;
        }
        if (tbl[i].buf_ptr == 0 && free_idx < 0)
            free_idx = (int)i;
    }
    if (free_idx >= 0) {
        tbl[free_idx].buf_ptr = buf_ptr;
        tbl[free_idx].fd_count = count;
        for (uint32_t j = 0; j < count; j++)
            tbl[free_idx].fds[j] = fds[j];
    }
    vdev_unlock();
}

static void slot_record_fda_from_br(struct vdev_open_slot *slot, const uint8_t *br, size_t br_len)
{
    uint64_t mb = slot->map_base;
    uint64_t me = mb + slot->map_len;
    if (!mb || me <= mb)
        return;
    size_t pos = 0;
    while (pos + 4 <= br_len) {
        uint32_t br_cmd = 0;
        memcpy(&br_cmd, br + pos, 4);
        uint32_t br_asz = binder_bc_arg_size(br_cmd);
        if (pos + 4 + br_asz > br_len)
            break;
        if ((br_cmd == SV_BR_TRANSACTION || br_cmd == SV_BR_TRANSACTION_SEC_CTX || br_cmd == SV_BR_REPLY) &&
            br_asz >= sizeof(struct sv_binder_transaction_data)) {
            struct sv_binder_transaction_data txn;
            memcpy(&txn, br + pos + 4, sizeof(txn));
            if (txn.offsets_size >= sizeof(uint64_t) && (txn.offsets_size & 7u) == 0 &&
                txn.data.ptr.buffer >= mb && txn.data.ptr.buffer <= me &&
                txn.data_size <= me - txn.data.ptr.buffer &&
                txn.data.ptr.offsets >= mb && txn.data.ptr.offsets <= me &&
                txn.offsets_size <= me - txn.data.ptr.offsets) {
                const uint8_t *data = (const uint8_t *)(uintptr_t)txn.data.ptr.buffer;
                const uint64_t *offs = (const uint64_t *)(uintptr_t)txn.data.ptr.offsets;
                size_t n_offs = (size_t)(txn.offsets_size / sizeof(uint64_t));
                int32_t fda_fds[VDEV_MAX_FDS];
                uint32_t fda_count = 0;
                for (size_t k = 0; k < n_offs; k++) {
                    uint64_t o = offs[k];
                    if (o > txn.data_size || txn.data_size - o < sizeof(struct sv_binder_fd_array_object))
                        continue;
                    uint32_t otype = 0;
                    memcpy(&otype, data + o, 4);
                    if (otype != SV_BINDER_TYPE_FDA)
                        continue;
                    struct sv_binder_fd_array_object fda;
                    memcpy(&fda, data + o, sizeof(fda));
                    if (fda.parent >= k || fda.parent >= n_offs)
                        continue;
                    uint64_t po = offs[fda.parent];
                    if (po > txn.data_size || txn.data_size - po < sizeof(struct sv_binder_buffer_object))
                        continue;
                    struct sv_binder_buffer_object bbo;
                    memcpy(&bbo, data + po, sizeof(bbo));
                    if (bbo.type != SV_BINDER_TYPE_PTR)
                        continue;
                    if (bbo.buffer < mb || bbo.buffer > me || bbo.length > me - bbo.buffer)
                        continue;
                    const uint8_t *pbuf = (const uint8_t *)(uintptr_t)bbo.buffer;
                    for (uint64_t j = 0; j < fda.num_fds; j++) {
                        uint64_t foff = fda.parent_offset + j * 4u;
                        if (foff > bbo.length || bbo.length - foff < 4u)
                            break;
                        int32_t fd = -1;
                        memcpy(&fd, pbuf + foff, 4);
                        if (fd >= 0 && fda_count < VDEV_MAX_FDS)
                            fda_fds[fda_count++] = fd;
                    }
                }
                if (fda_count > 0)
                    slot_record_fda_fds(slot, txn.data.ptr.buffer, fda_fds, fda_count);
            }
        }
        pos += 4 + br_asz;
    }
}

static void slot_close_fda_for_buffer(struct vdev_open_slot *slot, uint64_t buf_ptr)
{
    if (!buf_ptr || !__atomic_load_n(&slot->fda_entries, __ATOMIC_ACQUIRE))
        return;
    int32_t to_close[VDEV_MAX_FDS];
    uint32_t close_count = 0;
    vdev_lock();
    struct vdev_fda_entry *tbl = slot->fda_entries;
    if (tbl) {
        for (uint32_t i = 0; i < VDEV_FDA_SLOTS; i++) {
            if (tbl[i].buf_ptr == buf_ptr) {
                close_count = tbl[i].fd_count;
                if (close_count > VDEV_MAX_FDS)
                    close_count = VDEV_MAX_FDS;
                for (uint32_t j = 0; j < close_count; j++)
                    to_close[j] = tbl[i].fds[j];
                tbl[i].buf_ptr = 0;
                tbl[i].fd_count = 0;
                break;
            }
        }
    }
    vdev_unlock();
    for (uint32_t j = 0; j < close_count; j++) {
        if (to_close[j] >= 0)
            raw_syscall(__NR_close, to_close[j], 0, 0, 0, 0, 0);
    }
}

static long binder_write_read(struct vdev_open_slot *slot, unsigned long arg)
{
    if (!arg)
        return -EFAULT;
    struct sv_binder_write_read bwr;
    memcpy(&bwr, (const void *)arg, sizeof(bwr));

    int32_t cur_pid = 0, cur_tid = 0;
    int rpc_fd = vdev_get_thread_rpc_fd_ex(slot, &cur_pid, &cur_tid);
    if (rpc_fd < 0)
        return rpc_fd;

    /* Drain level-triggered epoll wakeup bytes only when actually reading. */
    if (bwr.read_size > 0) {
        char drain[64];
        while (raw_syscall(__NR_recvfrom, slot->fd, (long)drain, sizeof(drain),
                           MSG_DONTWAIT_, 0, 0) > 0) {
        }
    }

    uint64_t rcap = bwr.read_size > bwr.read_consumed ? bwr.read_size - bwr.read_consumed : 0;
    if (rcap > 65536)
        rcap = 65536;
    uint64_t wrem = bwr.write_size > bwr.write_consumed ? bwr.write_size - bwr.write_consumed : 0;
    const uint8_t *src = (const uint8_t *)(uintptr_t)(bwr.write_buffer + bwr.write_consumed);

    /* Estimate total marshaled payload size for write commands so we can choose:
     * 1) 8 KiB stack fast-path (99% of calls, zero mmap),
     * 2) 256 KiB cached per-thread scratch, or
     * 3) one-shot mmap up to VDEV_MAX_PAYLOAD (2 MiB) for large IPC transfers. */
    size_t est = sizeof(struct vdev_binder_wr_req);
    int has_sg = 0;
    {
        size_t p = 0;
        while (p + 4 <= wrem) {
            uint32_t cmd;
            memcpy(&cmd, src + p, 4);
            uint32_t asz = binder_bc_arg_size(cmd);
            if (p + 4 + asz > wrem)
                break;
            if (cmd == SV_BC_TRANSACTION || cmd == SV_BC_REPLY ||
                cmd == SV_BC_TRANSACTION_SG || cmd == SV_BC_REPLY_SG) {
                struct sv_binder_transaction_data txn;
                memcpy(&txn, src + p + 4, sizeof(txn));
                if (txn.data_size > VDEV_MAX_PAYLOAD || txn.offsets_size > VDEV_MAX_PAYLOAD) {
                    est = (size_t)VDEV_MAX_PAYLOAD + 1u;
                    break;
                }
                est += 4 + asz + (size_t)txn.data_size + (size_t)txn.offsets_size;
                if (cmd == SV_BC_TRANSACTION_SG || cmd == SV_BC_REPLY_SG) {
                    has_sg = 1;
                    if (p + 4 + sizeof(struct sv_binder_transaction_data_sg) <= wrem) {
                        struct sv_binder_transaction_data_sg tsg;
                        memcpy(&tsg, src + p + 4, sizeof(tsg));
                        if (tsg.buffers_size > VDEV_MAX_PAYLOAD) {
                            est = (size_t)VDEV_MAX_PAYLOAD + 1u;
                            break;
                        }
                        est += (size_t)tsg.buffers_size;
                    }
                }
            } else {
                est += 4 + asz;
            }
            if (est > VDEV_MAX_PAYLOAD) {
                est = (size_t)VDEV_MAX_PAYLOAD + 1u;
                break;
            }
            p += 4 + asz;
        }
    }

    int use_stack = (!has_sg && rcap <= VDEV_BWR_STACK_CAP - 1024u && est <= VDEV_BWR_STACK_CAP);
    uint8_t stack_buf[VDEV_BWR_STACK_CAP];
    uint8_t *scratch;
    size_t buf_cap;
    size_t dyn_mmap_cap = 0;
    if (use_stack) {
        scratch = stack_buf;
        buf_cap = sizeof(stack_buf);
    } else if (est <= VDEV_BWR_SCRATCH_CAP) {
        scratch = vdev_get_thread_bwr_scratch(slot, cur_pid, cur_tid);
        if (!scratch)
            return -ENOMEM;
        buf_cap = VDEV_BWR_SCRATCH_CAP;
    } else if (est <= VDEV_MAX_PAYLOAD) {
        size_t need_cap = est;
        if (need_cap < (size_t)rcap + 4096u)
            need_cap = (size_t)rcap + 4096u;
        need_cap = (need_cap + 4095ul) & ~4095ul;
        if (need_cap > VDEV_MAX_PAYLOAD)
            need_cap = VDEV_MAX_PAYLOAD;
        long addr = svbox_internal_mmap(need_cap, PROT_READ_ | PROT_WRITE_,
                                        MAP_PRIVATE_ | MAP_ANONYMOUS_, -1, 0);
        if (addr < 0 && addr >= -4095)
            return -ENOMEM;
        scratch = (uint8_t *)(uintptr_t)addr;
        buf_cap = need_cap;
        dyn_mmap_cap = need_cap;
    } else {
        return -ENOMEM;
    }

    struct vdev_binder_wr_req *wreq = (struct vdev_binder_wr_req *)scratch;
    memset(wreq, 0, sizeof(*wreq));
    wreq->pid = (uint32_t)cur_pid;
    wreq->tid = (uint32_t)cur_tid;
    wreq->uid = g_payload_config.fake_ids[1];
    wreq->read_cap = (uint32_t)rcap;

    uint8_t *dst = scratch + sizeof(*wreq);
    size_t dst_cap = buf_cap - sizeof(*wreq);
    size_t dst_off = 0;

    int send_fds[VDEV_MAX_FDS];
    uint32_t send_fd_count = 0;

    uint64_t freed_bufs[32];
    uint32_t freed_buf_count = 0;

    wreq->raw_write_size = (uint32_t)wrem;
    size_t soff = 0;
    long rc = 0;

    while (soff + 4 <= wrem) {
        uint32_t cmd;
        memcpy(&cmd, src + soff, 4);
        uint32_t asz = binder_bc_arg_size(cmd);
        if (soff + 4 + asz > wrem) {
            rc = -EINVAL;
            break;
        }
        if (cmd == SV_BC_TRANSACTION || cmd == SV_BC_REPLY ||
            cmd == SV_BC_TRANSACTION_SG || cmd == SV_BC_REPLY_SG) {
            struct sv_binder_transaction_data txn;
            memcpy(&txn, src + soff + 4, sizeof(txn));
            size_t total = 4 + asz + (size_t)txn.data_size + (size_t)txn.offsets_size;
            if (dst_off + total > dst_cap) {
                rc = -ENOMEM;
                break;
            }
            memcpy(dst + dst_off, src + soff, 4 + asz);
            uint8_t *tdata = dst + dst_off + 4 + asz;
            uint8_t *toffs = tdata + txn.data_size;
            if (txn.data_size > 0 && txn.data.ptr.buffer)
                memcpy(tdata, (const void *)(uintptr_t)txn.data.ptr.buffer, (size_t)txn.data_size);
            if (txn.offsets_size > 0 && txn.data.ptr.offsets)
                memcpy(toffs, (const void *)(uintptr_t)txn.data.ptr.offsets, (size_t)txn.offsets_size);

            /* Extract any BINDER_TYPE_FD / BINDER_TYPE_FDA objects into SCM_RIGHTS
             * array, and append BINDER_TYPE_PTR scatter-gather payloads right after offsets. */
            size_t sg_extra = 0;
            size_t n_offs = (size_t)txn.offsets_size / sizeof(uint64_t);
            uint8_t *sg_packed_ptrs[64];
            size_t sg_packed_lens[64];
            memset(sg_packed_ptrs, 0, sizeof(sg_packed_ptrs));
            memset(sg_packed_lens, 0, sizeof(sg_packed_lens));
            for (size_t k = 0; k < n_offs; k++) {
                uint64_t o;
                memcpy(&o, toffs + k * sizeof(uint64_t), sizeof(uint64_t));
                if (o + 4 <= txn.data_size) {
                    uint32_t otype;
                    memcpy(&otype, tdata + o, 4);
                    if (otype == SV_BINDER_TYPE_FD && o + sizeof(struct sv_binder_fd_object) <= txn.data_size) {
                        struct sv_binder_fd_object fobj;
                        memcpy(&fobj, tdata + o, sizeof(fobj));
                        if (send_fd_count >= VDEV_MAX_FDS) {
                            rc = -EMFILE;
                            break;
                        }
                        uint32_t fidx = send_fd_count;
                        send_fds[send_fd_count++] = (int)fobj.fd;
                        fobj.fd = fidx;
                        memcpy(tdata + o, &fobj, sizeof(fobj));
                    } else if (otype == SV_BINDER_TYPE_PTR && o + sizeof(struct sv_binder_buffer_object) <= txn.data_size) {
                        struct sv_binder_buffer_object bbo;
                        memcpy(&bbo, tdata + o, sizeof(bbo));
                        if (dst_off + total + sg_extra + bbo.length > dst_cap) {
                            rc = -ENOMEM;
                            break;
                        }
                        uint8_t *sg_dst = dst + dst_off + total + sg_extra;
                        if (bbo.length > 0 && bbo.buffer)
                            memcpy(sg_dst, (const void *)(uintptr_t)bbo.buffer, (size_t)bbo.length);
                        if (k < 64) {
                            sg_packed_ptrs[k] = sg_dst;
                            sg_packed_lens[k] = (size_t)bbo.length;
                        }
                        sg_extra += (size_t)bbo.length;
                    } else if (otype == SV_BINDER_TYPE_FDA && o + sizeof(struct sv_binder_fd_array_object) <= txn.data_size) {
                        struct sv_binder_fd_array_object fda;
                        memcpy(&fda, tdata + o, sizeof(fda));
                        if (fda.parent < k && fda.parent < 64 && sg_packed_ptrs[fda.parent]) {
                            for (uint64_t j = 0; j < fda.num_fds; j++) {
                                size_t foff = (size_t)fda.parent_offset + (size_t)j * 4;
                                if (foff + 4 > sg_packed_lens[fda.parent])
                                    break;
                                int32_t raw_fd = -1;
                                memcpy(&raw_fd, sg_packed_ptrs[fda.parent] + foff, 4);
                                int32_t fidx = -1;
                                if (raw_fd >= 0) {
                                    if (send_fd_count >= VDEV_MAX_FDS) {
                                        rc = -EMFILE;
                                        break;
                                    }
                                    fidx = (int32_t)send_fd_count;
                                    send_fds[send_fd_count++] = raw_fd;
                                }
                                memcpy(sg_packed_ptrs[fda.parent] + foff, &fidx, 4);
                            }
                            if (rc < 0)
                                break;
                        }
                    }
                }
            }
            if (rc < 0)
                break;
            dst_off += total + sg_extra;
        } else {
            if (dst_off + 4 + asz > dst_cap) {
                rc = -ENOMEM;
                break;
            }
            if (cmd == SV_BC_FREE_BUFFER && asz >= 8 && freed_buf_count < 32) {
                uint64_t fptr = 0;
                memcpy(&fptr, src + soff + 4, 8);
                if (fptr != 0)
                    freed_bufs[freed_buf_count++] = fptr;
            }
            memcpy(dst + dst_off, src + soff, 4 + asz);
            dst_off += 4 + asz;
        }
        soff += 4 + asz;
    }

    if (rc == 0) {
        /* Close BINDER_TYPE_FDA FDs owned by freed transaction buffers before sending
         * BC_FREE_BUFFER to the daemon so no reuse race on the same buf_ptr can occur. */
        for (uint32_t i = 0; i < freed_buf_count; i++)
            slot_close_fda_for_buffer(slot, freed_bufs[i]);
        wreq->packed_len = (uint32_t)dst_off;
        rc = vdev_send_msg(rpc_fd, VDEV_OP_BINDER_WR, slot->proc_id, 0, 0,
                      scratch, (uint32_t)(sizeof(*wreq) + dst_off),
                      send_fds, send_fd_count);
    }

    struct vdev_hdr rhdr;
    int recv_fds[VDEV_MAX_FDS];
    uint32_t recv_fd_count = 0;
    if (rc == 0)
        rc = vdev_recv_msg(rpc_fd, &rhdr, scratch, (uint32_t)buf_cap,
                      recv_fds, VDEV_MAX_FDS, &recv_fd_count);

    if (rc == 0 && rhdr.status < 0)
        rc = rhdr.status;

    if (rc == 0 && rhdr.payload_len >= sizeof(struct vdev_binder_wr_rep)) {
        struct vdev_binder_wr_rep wrep;
        memcpy(&wrep, scratch, sizeof(wrep));
        size_t patch_bytes = (size_t)wrep.fd_patch_count * sizeof(uint64_t);
        if (sizeof(wrep) + patch_bytes + wrep.read_bytes <= rhdr.payload_len) {
            /* Patch received FDs into guest's shared memfd mapping if any. */
            uint32_t patched_fds = 0;
            if (wrep.fd_patch_count > 0 && slot->map_base && slot->map_len) {
                /* Daemon wrote the memfd; guest mapping is PROT_READ unless
                 * daemon passed memfd offsets that we patch via pwrite on slot->memfd. */
                const uint8_t *poffs = scratch + sizeof(wrep);
                for (uint32_t i = 0; i < wrep.fd_patch_count && i < recv_fd_count; i++) {
                    uint64_t fd_off;
                    memcpy(&fd_off, poffs + i * sizeof(uint64_t), sizeof(uint64_t));
                    if (slot->memfd >= 0 && fd_off + 4 <= slot->map_len) {
                        uint32_t new_fd = (uint32_t)recv_fds[i];
                        raw_syscall(__NR_pwrite64, slot->memfd, (long)&new_fd, 4, (long)fd_off, 0, 0);
                        patched_fds = i + 1;
                    } else if (recv_fds[i] >= 0) {
                        raw_syscall(__NR_close, recv_fds[i], 0, 0, 0, 0, 0);
                        recv_fds[i] = -1;
                    }
                }
            }
            for (uint32_t i = patched_fds; i < recv_fd_count; i++) {
                if (recv_fds[i] >= 0) {
                    raw_syscall(__NR_close, recv_fds[i], 0, 0, 0, 0, 0);
                    recv_fds[i] = -1;
                }
            }
            const uint8_t *br = scratch + sizeof(wrep) + patch_bytes;
            if (patched_fds > 0 && wrep.read_bytes > 0 && slot->map_base && slot->map_len)
                slot_record_fda_from_br(slot, br, wrep.read_bytes);
            if (wrep.read_bytes > 0 && bwr.read_buffer) {
                size_t copy_n = wrep.read_bytes;
                if (copy_n > rcap)
                    copy_n = (size_t)rcap;
                memcpy((void *)(uintptr_t)(bwr.read_buffer + bwr.read_consumed), br, copy_n);
                bwr.read_consumed += copy_n;
            }
            bwr.write_consumed += wrep.write_consumed;
            memcpy((void *)arg, &bwr, sizeof(bwr));
        } else {
            rc = -EPROTO;
        }
    }

    if (rc < 0) {
        for (uint32_t i = 0; i < recv_fd_count; i++) {
            if (recv_fds[i] >= 0)
                raw_syscall(__NR_close, recv_fds[i], 0, 0, 0, 0, 0);
        }
    }
    if (dyn_mmap_cap > 0) {
        svbox_internal_munmap(scratch, dyn_mmap_cap);
    }
    return rc;
}

long vdev_binder_ioctl(struct vdev_open_slot *slot, unsigned long cmd, unsigned long arg)
{
    uint32_t c32 = (uint32_t)cmd;
    if (c32 == SV_BINDER_VERSION) {
        int32_t ver = SV_BINDER_PROTOCOL_VERSION;
        if (!arg)
            return -EFAULT;
        memcpy((void *)arg, &ver, sizeof(ver));
        return 0;
    }
    if (c32 == SV_BINDER_ENABLE_ONEWAY_SPAM_DET)
        return 0;
    if (c32 == SV_BINDER_WRITE_READ)
        return binder_write_read(slot, arg);

    int rpc_fd = vdev_get_thread_rpc_fd(slot);
    if (rpc_fd < 0)
        return rpc_fd;

    if (c32 == SV_BINDER_SET_MAX_THREADS ||
        c32 == SV_BINDER_SET_CONTEXT_MGR ||
        c32 == SV_BINDER_SET_CONTEXT_MGR_EXT ||
        c32 == SV_BINDER_THREAD_EXIT) {
        uint8_t data[32];
        uint32_t dlen = 0;
        memset(data, 0, sizeof(data));
        if (c32 == SV_BINDER_SET_MAX_THREADS && arg) {
            memcpy(data, (const void *)arg, 4);
            dlen = 4;
        } else if (c32 == SV_BINDER_SET_CONTEXT_MGR_EXT && arg) {
            memcpy(data, (const void *)arg, sizeof(struct sv_flat_binder_object));
            dlen = sizeof(struct sv_flat_binder_object);
        }
        uint32_t tid = (uint32_t)raw_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0);
        long rc = vdev_send_msg(rpc_fd, VDEV_OP_BINDER_CTL, slot->proc_id, c32, tid,
                           data, dlen, NULL, 0);
        struct vdev_hdr rep;
        if (rc == 0)
            rc = vdev_recv_msg(rpc_fd, &rep, NULL, 0, NULL, 0, NULL);
        if (c32 == SV_BINDER_THREAD_EXIT)
            vdev_drop_thread_rpc_fd(slot);
        if (rc < 0)
            return rc;
        return rep.status;
    }
    return -ENOTTY;
}
