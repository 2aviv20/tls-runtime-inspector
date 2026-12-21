//go:build ignore

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct event {
    __u32 pid;
    __u32 tid;
    __u64 timestamp;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_getpid")
int handle_getpid(void *ctx)
{
    struct event *e;

    e = bpf_ringbuf_reserve(
        &events,
        sizeof(struct event),
        0
    );

    if (!e)
        return 0;

    __u64 id = bpf_get_current_pid_tgid();

    e->pid = id >> 32;
    e->tid = (__u32)id;
    e->timestamp = bpf_ktime_get_ns();

    bpf_ringbuf_submit(e, 0);

    return 0;
}

char LICENSE[] SEC("license") = "GPL";