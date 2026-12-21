//go:build ignore

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct call_state {
    __u64 start_ns;
    __s32 a;
    __s32 b;
};

struct event {
    __u32 pid;
    __u32 tid;

    __s32 a;
    __s32 b;
    __s32 result;
    __u32 padding;

    __u64 duration_ns;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, struct call_state);
} inflight SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");


SEC("uprobe/calculate")
int handle_entry(struct pt_regs *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();

    struct call_state state = {
        .start_ns = bpf_ktime_get_ns(),
        .a = (__s32)PT_REGS_PARM1(ctx),
        .b = (__s32)PT_REGS_PARM2(ctx)
    };

    bpf_map_update_elem(
        &inflight,
        &id,
        &state,
        BPF_ANY
    );

    return 0;
}


SEC("uretprobe/calculate")
int handle_return(struct pt_regs *ctx)
{
    __u64 end_ns = bpf_ktime_get_ns();
    __u64 id = bpf_get_current_pid_tgid();

    struct call_state *state =
        bpf_map_lookup_elem(&inflight, &id);

    if (!state)
        return 0;

    struct event *e =
        bpf_ringbuf_reserve(&events, sizeof(*e), 0);

    if (e) {
        e->pid = id >> 32;
        e->tid = (__u32)id;

        e->a = state->a;
        e->b = state->b;
        e->result = (__s32)PT_REGS_RC(ctx);
        e->padding = 0;

        e->duration_ns = end_ns - state->start_ns;

        bpf_ringbuf_submit(e, 0);
    }

    bpf_map_delete_elem(&inflight, &id);

    return 0;
}

char LICENSE[] SEC("license") = "GPL";