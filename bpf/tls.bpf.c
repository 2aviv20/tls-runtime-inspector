#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "tls.h"


struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct call_key);
    __type(value, struct call_state);
} inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

char LICENSE[] SEC("license") = "GPL";

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct namespace_config);
} config SEC(".maps");



/* Set by the Inspector before loading, and only if the target is one of the
 * test executables from tests/tls. Otherwise no application buffer is read. */
const volatile __u32 capture_payload = 0;

static __always_inline int read_data_from_user(struct call_state *state, const void *buffer_ptr,__s32 max_bytes)
{
   if (max_bytes <= 0) {
        state->read_err = -22;
        return 0;
    }

    if (!buffer_ptr) {
        state->read_err = -14;
        return 0;
    }

    if (!capture_payload)
        return 0;

   __u32 copy_size = (__u32)max_bytes;
    if (copy_size > MAX_DATA_SIZE)
        copy_size = MAX_DATA_SIZE;

    copy_size &= (MAX_DATA_SIZE - 1);
    if (copy_size == 0)
        copy_size = MAX_DATA_SIZE;


    long ret = bpf_probe_read_user(
        state->readUserData,
        copy_size,
        buffer_ptr
    );

    state->read_err = (__s32)ret;

    if (ret != 0)
        return 0;

    state->captured_size = copy_size;

    return 0;
}

static __always_inline int handle_entry(
    struct pt_regs *ctx,
    __u32 operation)
{
    struct call_key key = {
        .pid_tgid = bpf_get_current_pid_tgid(),
        .operation = operation,
        .padding = 0
    };

   struct call_state state = {
        .requested_bytes = (__s32)PT_REGS_PARM3(ctx),
        .padding = 0,
        .captured_size = 0,
        .read_err = 0,
        .buf = (__u64)PT_REGS_PARM2(ctx),
    };
    
    if (operation == TLS_WRITE) {
        read_data_from_user(
            &state,
            (const void *)(unsigned long)state.buf,
            state.requested_bytes
        );
    }

    /* Taken after the payload copy, so that the duration excludes it. */
    state.start_ns = bpf_ktime_get_ns();

    bpf_map_update_elem(
        &inflight,
        &key,
        &state,
        BPF_ANY
    );
    
    return 0;
}

SEC("uprobe/SSL_read")
int handle_ssl_read_entry(struct pt_regs *ctx)
{
    return handle_entry(ctx, TLS_READ);
}

SEC("uprobe/SSL_write")
int handle_ssl_write_entry(struct pt_regs *ctx)
{
    return handle_entry(ctx, TLS_WRITE);
}

static __always_inline int handle_return(
    struct pt_regs *ctx,
    __u32 operation)
{
    __u64 end_ns = bpf_ktime_get_ns();

    struct call_key key = {
        .pid_tgid = bpf_get_current_pid_tgid(),
        .operation = operation,
        .padding = 0
    };

    struct call_state *state =
        bpf_map_lookup_elem(&inflight, &key);

    if (!state)
        return 0;

    __s32 result = (__s32)PT_REGS_RC(ctx);

    if (operation == TLS_READ && result > 0) {
        __s32 readable = result < state->requested_bytes
            ? result
            : state->requested_bytes;
        read_data_from_user(
            state,
            (const void *)(unsigned long)state->buf,
            readable
        );
    }
    __u32 config_key = 0;

    struct namespace_config *cfg =
        bpf_map_lookup_elem(&config, &config_key);

    struct bpf_pidns_info ns_info = {};
    long ns_result = -1;

    if (cfg) {
        ns_result = bpf_get_ns_current_pid_tgid(
            cfg->dev,
            cfg->ino,
            &ns_info,
            sizeof(ns_info)
        );
    }

    struct tls_event *e =
        bpf_ringbuf_reserve(
            &events,
            sizeof(*e),
            0
        );

    if (e) {
        e->pid = key.pid_tgid >> 32;
        e->tid = (__u32)key.pid_tgid;

        e->ns_pid = 0;
        e->ns_tid = 0;

        if (ns_result == 0) {
            e->ns_pid = ns_info.tgid;
            e->ns_tid = ns_info.pid;
        }

        e->operation = operation;
        e->requested_bytes = state->requested_bytes;
        e->result = result;
        e->padding = 0;
        e->tail_padding = 0;
        e->duration_ns = end_ns - state->start_ns;

        __u32 cap = state->captured_size;
        if (cap > MAX_DATA_SIZE)
            cap = 0;

        /* A failed write sent nothing, although its input was copied at entry. */
        if (result <= 0)
            cap = 0;

        e->captured_size = cap;
        __builtin_memset(e->data, 0, sizeof(e->data));

        if (cap > 0) {
            /* Clamp with a mask/check so the verifier stays happy on older kernels. */
            cap &= (MAX_DATA_SIZE - 1);
            if (cap == 0)
                cap = MAX_DATA_SIZE;
            __builtin_memcpy(e->data, state->readUserData, MAX_DATA_SIZE);
        }

        bpf_ringbuf_submit(e, 0);
    }

    bpf_map_delete_elem(&inflight, &key);

    return 0;
}

SEC("uretprobe/SSL_read")
int handle_ssl_read_return(struct pt_regs *ctx)
{
    return handle_return(ctx, TLS_READ);
}

SEC("uretprobe/SSL_write")
int handle_ssl_write_return(struct pt_regs *ctx)
{
    return handle_return(ctx, TLS_WRITE);
}
