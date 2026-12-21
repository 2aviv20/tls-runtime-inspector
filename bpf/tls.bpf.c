#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

enum tls_operation {
    TLS_READ  = 1,
    TLS_WRITE = 2
};

struct call_key {
    __u64 pid_tgid;
    __u32 operation;
    __u32 padding;
};

struct call_state {
    __u64 start_ns;
    __s32 requested_bytes;
    __u32 padding;
};

struct tls_event {
    __u32 pid;
    __u32 tid;
    __u32 ns_pid;
    __u32 ns_tid;
    __u32 operation;
    __s32 requested_bytes;
    __s32 result;
    __u32 padding;
    __u64 duration_ns;
};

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

struct namespace_config {
    __u64 dev;
    __u64 ino;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct namespace_config);
} config SEC(".maps");

_Static_assert(
    sizeof(struct call_key) == 16,
    "Invalid call_key size"
);

_Static_assert(
    sizeof(struct call_state) == 16,
    "Invalid call_state size"
);

_Static_assert(
    sizeof(struct tls_event) == 40,
    "Invalid tls_event size"
);

_Static_assert(
    sizeof(struct namespace_config) == 16,
    "Invalid namespace_config size"
);

_Static_assert(
    __builtin_offsetof(struct tls_event, pid) == 0,
    "Invalid PID offset"
);

_Static_assert(
    __builtin_offsetof(struct tls_event, tid) == 4,
    "Invalid TID offset"
);

_Static_assert(
    __builtin_offsetof(struct tls_event, ns_pid) == 8,
    "Invalid namespace PID offset"
);

_Static_assert(
    __builtin_offsetof(struct tls_event, ns_tid) == 12,
    "Invalid namespace TID offset"
);

_Static_assert(
    __builtin_offsetof(struct tls_event, operation) == 16,
    "Invalid operation offset"
);

_Static_assert(
    __builtin_offsetof(struct tls_event, requested_bytes) == 20,
    "Invalid requested bytes offset"
);

_Static_assert(
    __builtin_offsetof(struct tls_event, result) == 24,
    "Invalid result offset"
);

_Static_assert(
    __builtin_offsetof(struct tls_event, padding) == 28,
    "Invalid padding offset"
);

_Static_assert(
    __builtin_offsetof(struct tls_event, duration_ns) == 32,
    "Invalid duration offset"
);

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
        .start_ns = bpf_ktime_get_ns(),
        .requested_bytes = (__s32)PT_REGS_PARM3(ctx),
        .padding = 0
    };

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
        e->result = (__s32)PT_REGS_RC(ctx);
        e->padding = 0;

        e->duration_ns = end_ns - state->start_ns;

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