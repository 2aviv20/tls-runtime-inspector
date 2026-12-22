#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define MAX_DATA_SIZE 64

SEC("tracepoint/syscalls/sys_enter_getpid")
int test_bounds(void *ctx)
{
    volatile char data[MAX_DATA_SIZE] = {};

    __u32 index = bpf_get_prandom_u32();

    if (index >= MAX_DATA_SIZE)
        return 0;

    data[index] = 'A';

    return 0;
}

char LICENSE[] SEC("license") = "GPL";