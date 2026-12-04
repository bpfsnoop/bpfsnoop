// SPDX-License-Identifier: GPL-2.0 OR Apache-2.0
/* Copyright 2026 Leon Hwang */

#ifndef __BPFSNOOP_EVENT_OUTPUT_H_
#define __BPFSNOOP_EVENT_OUTPUT_H_

#include "vmlinux.h"

#include "bpf_helpers.h"

#include "bpfsnoop_arg_output.h"
#include "bpfsnoop_cfg.h"
#include "bpfsnoop_event.h"
#include "bpfsnoop_fn_args_output.h"
#include "bpfsnoop_lbr.h"
#include "bpfsnoop_pkt.h"
#include "bpfsnoop_pkt_output.h"

static __always_inline void
copy_comm(__u8 dst[16], __u8 src[16])
{
    *(__u64 *)dst = *(__u64 *)src;
    *(__u64 *)(dst + 8) = *(__u64 *)(src + 8);
}

static __always_inline int
output_event(void *ctx, __u16 event_type, __u64 session_id, __u64 func_ip,
             __u32 cpu, __u32 ring_cpu, __u32 pid, __u8 comm[16], struct bpfsnoop_lbr_data *lbr,
             bool can_output_lbr, __u64 *args, __u64 retval, bool can_output_pkt,
             bool can_output_arg, bool filter_pass)
{
    void *buffer, *ptr;
    struct event *evt;
    size_t buffer_sz;
    void *ringbuf;

    ringbuf = bpfsnoop_event_ringbuf(ring_cpu);
    if (!ringbuf)
        return BPF_OK;

    buffer_sz = sizeof(*evt) + cfg->fn_args.buf_size + cfg->fn_args.data_size;
    buffer_sz += cfg->flags.output_pkt ? sizeof(struct bpfsnoop_pkt_data) : 0;
    buffer_sz += cfg->flags.output_stack ? cfg->stack_buffer_size : 0;
    buffer = bpf_ringbuf_reserve(ringbuf, buffer_sz, 0);
    if (!buffer)
        return BPF_OK;

    evt = buffer;
    evt->type = event_type;
    evt->length = sizeof(*evt);
    evt->kernel_ts = (__u32) bpf_ktime_get_ns();
    evt->session_id = session_id;
    evt->func_ip = func_ip;
    evt->cpu = cpu;
    evt->pid = pid;
    copy_comm(evt->comm, comm);
    evt->func_stack_size = -1;
    evt->tracee_flags = cfg->tracee_flags;
    evt->flags.output_lbr &= can_output_lbr;
    evt->flags.output_pkt &= can_output_pkt;
    evt->flags.output_arg &= can_output_arg;
    evt->flags.deferred_filter = filter_pass;
    evt->tracee_arg_entry_size = cfg->tracee_arg_entry_size;
    evt->tracee_arg_exit_size = cfg->tracee_arg_exit_size;
    evt->tracee_arg_data_size = cfg->tracee_arg_data_size;
    evt->lbr_retval = lbr->nr_bytes;

    if (can_output_lbr)
        output_lbr_data(lbr, session_id);

    ptr = buffer + sizeof(*evt);
    output_fn_args(args, ptr, retval);
    ptr += cfg->fn_args.buf_size;

    if (can_output_arg) {
        output_arg(args, ptr);
        ptr += cfg->fn_args.data_size;
    } else {
        evt->tracee_arg_data_size = 0;
    }

    if (can_output_pkt) {
        output_pkt(args, ptr);
        ptr += sizeof(struct bpfsnoop_pkt_data);
    }

    if (cfg->flags.output_stack)
        evt->func_stack_size = bpf_get_stack(ctx, ptr, cfg->stack_buffer_size, 0);

    bpf_ringbuf_submit(evt, 0);
    return BPF_OK;
}

#endif // __BPFSNOOP_EVENT_OUTPUT_H_
