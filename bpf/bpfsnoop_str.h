// SPDX-License-Identifier: GPL-2.0 OR Apache-2.0
/* Copyright 2026 Liang Tang */

#ifndef __BPFSNOOP_STR_H_
#define __BPFSNOOP_STR_H_

#include "vmlinux.h"

#include "bpf_helpers.h"

#include "bpfsnoop_cfg.h"
#include "bpfsnoop_event.h"

/* The most bytes of a string compared with a literal, with its NUL. A literal
 * takes this many bytes in .rodata.strlit, with its NUL and zero padding.
 *
 * Reserve scratch space from the CPU's event ringbuf since the program and
 * its callees share a 512-byte stack budget.
 */
#define BPFSNOOP_STRLIT_SIZE 256

/* The string literals that str() is compared with, and their lengths with the
 * NUL. bpfsnoop sizes and fills them when loading the prog.
 */
const volatile char bpfsnoop_strlit[1] SEC(".rodata.strlit");
const volatile __u32 bpfsnoop_strlit_len[1] SEC(".rodata.strlit.length");

/* Compare src with literal idx for == (is_eq) or !=. Both operators
 * return false if the string cannot be read or the ringbuf is full.
 */
__stub bool
bpfsnoop_str_cmp(const void *src, __u32 size, __u32 idx, bool is_eq)
{
    const volatile char *lits = bpfsnoop_strlit, *lit;
    const volatile __u32 *lens = bpfsnoop_strlit_len;
    __u32 len, read_size, buf_size;
    bool eq = false;
    void *ringbuf;
    char *s;
    long n;

    /* The arrays are resized when loading: hide their size from the
     * compiler, which would take idx for 0 otherwise.
     */
    barrier_var(lens);
    barrier_var(lits);

    lit = lits + idx * BPFSNOOP_STRLIT_SIZE;
    len = lens[idx];

    /* Read one byte past the expected NUL when the source bound permits
     * it, so a longer string with a matching prefix has a different length.
     */
    if (!size)
        return false;
    read_size = size < len + 1 ? size : len + 1;
    buf_size = (read_size + 7) & ~7U;

    ringbuf = bpfsnoop_event_ringbuf(bpf_get_smp_processor_id());
    if (!ringbuf)
        return false;

    s = bpf_ringbuf_reserve(ringbuf, buf_size, 0);
    if (!s)
        return false;

    /* Zero the padding used by the eight-byte comparison below. */
    *(__u64 *) &s[buf_size - 8] = 0;

    n = bpf_probe_read_kernel_str(s, read_size, src);
    if (read_size < len || n != len)
        goto out;

    /* has_strncmp tells whether the kernel has bpf_strncmp(), since 5.17: the
     * verifier drops the code of the other case. The literal must be at a
     * constant offset in .rodata.strlit: idx is a constant in the insns
     * calling this func.
     */
    if (cfg->flags.has_strncmp) {
        eq = bpf_strncmp(s, buf_size, (const char *) lit) == 0;
        goto out;
    }

    eq = true;
    for (__u32 i = 0; i < len; i += 8) {
        if (*(__u64 *) &s[i] != *(const volatile __u64 *) &lit[i]) {
            eq = false;
            break;
        }
    }

out:
    /* A sleeping reader must advance past this record to see later events. */
    bpf_ringbuf_discard(s, 0);
    return n > 0 && eq == is_eq;
}

#endif // __BPFSNOOP_STR_H_
