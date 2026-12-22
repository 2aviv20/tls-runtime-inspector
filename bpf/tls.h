#ifndef TLS_INSPECTOR_TLS_H
#define TLS_INSPECTOR_TLS_H

#include <linux/types.h>

#define MAX_DATA_SIZE 64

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
    __u64 buf;                  /* saved SSL_write/SSL_read buffer pointer */
    __s32 requested_bytes;
    __u32 padding;
    __u32 captured_size;
    __s32 read_err;            
    char readUserData[MAX_DATA_SIZE];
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
    __u32 captured_size;
    char data[MAX_DATA_SIZE];
    __u32 tail_padding;
};

struct namespace_config {
    __u64 dev;
    __u64 ino;
};

_Static_assert(
    sizeof(struct call_key) == 16,
    "Invalid call_key size"
);

_Static_assert(
    sizeof(struct call_state) == 96,
    "Invalid call_state size"
);

_Static_assert(
    sizeof(struct tls_event) == 112,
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

_Static_assert(
    __builtin_offsetof(struct tls_event, captured_size) == 40,
    "Invalid captured size offset"
);

_Static_assert(
    __builtin_offsetof(struct tls_event, data) == 44,
    "Invalid data offset"
);

_Static_assert(
    __builtin_offsetof(struct tls_event, tail_padding) == 108,
    "Invalid tail padding offset"
);

#endif
