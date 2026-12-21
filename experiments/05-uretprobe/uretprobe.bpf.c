//go:build ignore

#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct event {
    __u32 pid;
    __u32 tid;
    __s32 result;
    __u32 padding;
    __u64 timestamp;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

SEC("uretprobe/calculate")
int handle_calculate_return(struct pt_regs *ctx)
{
    struct event *e;

    e = bpf_ringbuf_reserve(
        &events,
        sizeof(*e),
        0
    );

    if (!e)
        return 0;

    __u64 id = bpf_get_current_pid_tgid();

    e->pid = id >> 32;
    e->tid = (__u32)id;

    e->result = (__s32)PT_REGS_RC(ctx);
    e->padding = 0;

    e->timestamp = bpf_ktime_get_ns();

    bpf_ringbuf_submit(e, 0);

    return 0;
}

char LICENSE[] SEC("license") = "GPL";