// SPDX-License-Identifier: GPL-2.0 OR Apache-2.0
/* Copyright 2026 Leon Hwang */
#include "vmlinux.h"
#include "bpf_helpers.h"
#include "bpf_tracing.h"
#include "bpf_map_helpers.h"

#include "bpfsnoop.h"
#include "bpfsnoop_arg_filter.h"
#include "bpfsnoop_arg_output.h"
#include "bpfsnoop_cfg.h"
#include "bpfsnoop_comm_filter.h"
#include "bpfsnoop_event.h"
#include "bpfsnoop_event_output.h"
#include "bpfsnoop_fn_args_output.h"
#include "bpfsnoop_lbr.h"
#include "bpfsnoop_mode.h"
#include "bpfsnoop_pkt_filter.h"
#include "bpfsnoop_pkt_output.h"
#include "bpfsnoop_sess.h"
#include "bpfsnoop_session.h"
#include "bpfsnoop_stack.h"
#include "bpfsnoop_str.h"
#include "bpfsnoop_tracing.h"

volatile const __u32 PID = -1;
volatile const __u32 CPU_MASK = 0xFFFF;
volatile const __u64 FUNC_IP = 0;
volatile const bool TRACING_MULTI = false;

__u32 ready SEC(".data.ready") = 0;

static __always_inline void
read_kprobe_args(struct pt_regs *ctx, __u64 *args)
{
    args[0] = PT_REGS_PARM1(ctx);
    args[1] = PT_REGS_PARM2(ctx);
    args[2] = PT_REGS_PARM3(ctx);
    args[3] = PT_REGS_PARM4(ctx);
    args[4] = PT_REGS_PARM5(ctx);
    args[5] = PT_REGS_PARM6(ctx);
#if defined(bpf_target_arm64)
    args[6] = PT_REGS_PARM7(ctx);
    args[7] = PT_REGS_PARM8(ctx);
#endif
}

static __always_inline void
read_tracing_args(void *ctx, __u64 *args)
{
    /* tracing_multi forbids direct context access. Targets in the same
     * group can have different argument counts. Leave unused slots zero.
     */
#pragma unroll
    for (__u32 i = 0; i < MAX_FN_ARGS; i++) {
        if (bpf_get_func_arg(ctx, i, &args[i]))
            break;
    }
}

static __always_inline __u64
read_multi_args_and_retval(struct pt_regs *ctx, __u64 *args, enum bpfsnoop_mode mode)
{
    __u64 retval = 0;
    bool is_exit;

    is_exit = mode == BPFSNOOP_MODE_EXIT || mode == BPFSNOOP_MODE_SESSION_EXIT;
    if (TRACING_MULTI) {
        read_tracing_args(ctx, args);
        if (is_exit)
            (void) bpf_get_func_ret(ctx, &retval);
    } else {
        read_kprobe_args(ctx, args);
        if (is_exit)
            retval = PT_REGS_RC(ctx);
    }

    return retval;
}

static __always_inline bool
filter_kmulti(__u64 *args, __u64 session_id)
{
    return filter_arg(args) && filter_pkt(args, session_id);
}

static __always_inline int
emit_bpfsnoop_kmulti_event(struct pt_regs *ctx)
{
    bool output_pkt = cfg->flags.output_pkt;
    bool output_arg = cfg->flags.output_arg;
    struct bpfsnoop_lbr_data *lbr;
    __u64 retval, session_id = 0;
    __u64 args[MAX_FN_ARGS] = {};
    __u32 cpu, ring_cpu, pid;
    __u64 pid_tgid, func_ip;
    enum bpfsnoop_mode mode;
    bool can_output_lbr;
    __u16 event_type;
    __u8 comm[16];

    if (!ready)
        return BPF_OK;

    cpu = bpf_get_smp_processor_id() & CPU_MASK;
    ring_cpu = cpu;

    lbr = &bpfsnoop_lbr_buff[has_percpu_data ? 0 : cpu];
    mode = get_bpfsnoop_mode(ctx);

    can_output_lbr = !cfg->flags.both_entry_exit || (mode == BPFSNOOP_MODE_SESSION_ENTRY);
    can_output_lbr &= cfg->flags.output_lbr;
    if (can_output_lbr)
        lbr->nr_bytes = bpf_get_branch_snapshot(lbr->entries, sizeof(lbr->entries), 0);
    else
        lbr->nr_bytes = 0;

    func_ip = bpf_get_func_ip(ctx);
    pid_tgid = bpf_get_current_pid_tgid();
    pid = pid_tgid >> 32;
    if (pid == PID)
        return BPF_OK;
    if (cfg->pid && pid != cfg->pid)
        return BPF_OK;

    bpf_get_current_comm(comm, sizeof(comm));
    if (!filter_comm(comm))
        return BPF_OK;

    retval = read_multi_args_and_retval(ctx, args, mode);

    switch (mode) {
    case BPFSNOOP_MODE_SESSION_ENTRY:
        /*
         * One multi program can trace several symbols. Use the
         * function IP as the hint because attach cookies may be absent.
         */
        session_id = bpfsnoop_session_id(gen_session_id(func_ip), cpu);
        if (!bpfsnoop_session_enter(ctx, pid_tgid, func_ip, session_id,
                                    filter_kmulti(args, session_id),
                                    &session_id, cfg->flags.is_session,
                                    cfg->flags.graph_mode || cfg->flags.insn_mode))
            return BPF_OK;

        event_type = BPFSNOOP_EVENT_TYPE_FUNC_ENTRY;
        break;

    case BPFSNOOP_MODE_SESSION_EXIT:
        if (!bpfsnoop_session_exit(ctx, pid_tgid, func_ip, &session_id, cfg->flags.is_session,
                                   cfg->flags.graph_mode || cfg->flags.insn_mode))
            return BPF_OK;

        /* Session exits use the entry ID minus one on the wire. */
        ring_cpu = bpfsnoop_session_cpu(session_id + 1);
        event_type = BPFSNOOP_EVENT_TYPE_FUNC_EXIT;
        output_pkt = false;
        output_arg = false;
        break;

    case BPFSNOOP_MODE_ENTRY:
    case BPFSNOOP_MODE_EXIT:
        session_id = gen_session_id(func_ip);
        if (!filter_kmulti(args, session_id))
            return BPF_OK;

        event_type = (mode == BPFSNOOP_MODE_ENTRY) ? BPFSNOOP_EVENT_TYPE_FUNC_ENTRY
                                                   : BPFSNOOP_EVENT_TYPE_FUNC_EXIT;
        break;
    }

    return output_event(ctx, event_type, session_id, func_ip,
                        cpu, ring_cpu, pid, comm, lbr, can_output_lbr, args, retval, output_pkt,
                        output_arg, true);
}

SEC("kprobe.multi")
int BPF_KPROBE(bpfsnoop_kmulti)
{
    return emit_bpfsnoop_kmulti_event(ctx);
}

char __license[] SEC("license") = "GPL";
