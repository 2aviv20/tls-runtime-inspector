//go:build ignore

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("tracepoint/syscalls/sys_enter_getpid")
int hello(void *ctx)
{
    bpf_printk("Hello from eBPF!");

    return 0;
}

char LICENSE[] SEC("license") = "GPL";