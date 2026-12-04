// SPDX-License-Identifier: GPL-2.0 OR Apache-2.0
/* Copyright 2026 Leon Hwang */

#ifndef __BPFSNOOP_SESSION_H_
#define __BPFSNOOP_SESSION_H_

#include "vmlinux.h"

#include "bpf_helpers.h"
#include "bpf_tracing.h"

#include "bpfsnoop_sess.h"
#include "bpfsnoop_tracing.h"

static __always_inline __u64
gen_session_id(__u64 hint)
{
    __u32 rnd = bpf_get_prandom_u32();

    return ((__u64)rnd << 32) | (hint & 0xFFFFFFFFULL);
}

/* Paired records share the entry CPU's ring buffer even after migration. */
#define BPFSNOOP_SESSION_CPU_MASK 0xFFFFULL

static __always_inline __u64
bpfsnoop_session_id(__u64 id, __u32 cpu)
{
    /* Keep the random high word and the low 16 bits of the stack/IP hint. */
    return (id & 0xFFFFFFFF00000000ULL) |
           ((id & BPFSNOOP_SESSION_CPU_MASK) << 16) |
           (cpu & BPFSNOOP_SESSION_CPU_MASK);
}

static __always_inline __u32
bpfsnoop_session_cpu(__u64 id)
{
    return id & BPFSNOOP_SESSION_CPU_MASK;
}

static __always_inline bool
bpfsnoop_session_enter(void *ctx, __u64 pid_tgid, __u64 func_ip, __u64 sid, bool pass,
                       __u64 *session_id, bool is_session, bool update_session_map)
{
    if (!pass)
        return false;

    if (is_session) {
        __u64 *cookie = bpfsnoop_session_cookie(ctx);
        *cookie = sid;
        if (update_session_map)
            add_session(pid_tgid, func_ip, sid);
    } else {
        add_session(pid_tgid, func_ip, sid);
    }

    *session_id = sid;
    return true;
}

static __always_inline bool
bpfsnoop_session_exit(void *ctx, __u64 pid_tgid, __u64 func_ip, __u64 *session_id, bool is_session,
                      bool update_session_map)
{
    if (is_session) {
        __u64 *cookie = bpfsnoop_session_cookie(ctx);
        __u64 sid = *cookie;

        if (!sid)
            return false;

        *session_id = sid - 1;
        if (update_session_map)
            get_and_del_session(pid_tgid, func_ip);
    } else {
        __u64 sid = get_and_del_session(pid_tgid, func_ip);

        if (!sid)
            return false;

        *session_id = sid - 1;
    }

    return true;
}

#endif // __BPFSNOOP_SESSION_H_
