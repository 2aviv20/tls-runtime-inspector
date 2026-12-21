# TLS Runtime Inspector

A Linux eBPF research prototype that observes OpenSSL `SSL_read` and `SSL_write`
calls in a running process. Uprobes and uretprobes record requested byte counts,
return values, call duration, and process/thread identity. Application buffers are
never read, so no plaintext or key material is collected.

## Layout

```text
bpf/tls.bpf.c        Final eBPF program
cmd/inspector/       Final Go loader, event reader and statistics
tests/tls/           Single- and multi-threaded TLS clients
tests/integration/   End-to-end test
experiments/         Incremental experiments that led to the inspector
research/            Write-up and development journal
```

## Requirements

Linux x86-64 with BTF and uprobe support, Go (version in `go.mod`), Clang, GCC,
libbpf headers, and OpenSSL 3.x with development headers. Loading BPF programs
requires root. Developed on Ubuntu 22.04 under WSL2.

Run all commands from the repository root; the loaders use root-relative paths.

## Build

```sh
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
  -I/usr/include/x86_64-linux-gnu \
  -c bpf/tls.bpf.c -o bpf/tls.bpf.o

go build -o /tmp/tls-inspector ./cmd/inspector

gcc -O0 -g -Wall -Wextra tests/tls/client.c \
  -o tests/tls/client -lssl -lcrypto
```

## Run

Generate a local test certificate (ignored by Git):

```sh
mkdir -p tests/tls/certs
openssl req -x509 -newkey rsa:2048 \
  -keyout tests/tls/certs/server.key \
  -out tests/tls/certs/server.crt \
  -sha256 -days 30 -nodes -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1'
```

Then, in three terminals:

```sh
# 1. Local TLS server
openssl s_server -accept 127.0.0.1:8443 \
  -cert tests/tls/certs/server.crt -key tests/tls/certs/server.key -www

# 2. Client: prints its PID and waits for ENTER
./tests/tls/client

# 3. Inspector: attach, then press ENTER in the client terminal
/tmp/tls-inspector -pid <PID>
```

Use `-lib` if `libssl.so.3` is not in `/usr/lib/x86_64-linux-gnu/`.

## Test

```sh
go test -v ./cmd/inspector

# Requires root, the certificate above, and a free port 8443
bash tests/integration/test_tls.sh single
bash tests/integration/test_tls.sh multi
```

## Experiments

| Directory | Topic | BPF source |
|---|---|---|
| `01-hello` | Tracepoint and `bpf_printk` | `hello.bpf.c` |
| `02-counter` | Array map shared with user space | `counter.bpf.c` |
| `03-ring-buffer` | Structured events over a ring buffer | `events.bpf.c` |
| `04-uprobe` | Function arguments at entry | `uprobe.bpf.c` |
| `05-uretprobe` | Function return values | `uretprobe.bpf.c` |
| `06-correlation` | Entry/return correlation and duration | `correlation.bpf.c` |
| `07-thread-demo` | PID and TID identity across threads | None (native C) |

Experiments 01–06 each build the same way, for example:

```sh
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
  -I/usr/include/x86_64-linux-gnu \
  -c experiments/04-uprobe/uprobe.bpf.c \
  -o experiments/04-uprobe/uprobe.bpf.o

go run ./experiments/04-uprobe
```

Experiments 04–06 probe a shared target program. Build it first, and keep it
running in another terminal:

```sh
gcc -O0 -g experiments/target/target.c -o experiments/target/target
./experiments/target/target
```

The thread demo is standalone:

```sh
gcc -O0 -g experiments/07-thread-demo/thread_demo.c \
  -o experiments/07-thread-demo/thread_demo -pthread
./experiments/07-thread-demo/thread_demo
```

## Research

- [TLS Runtime Inspection Using eBPF](research/tls-runtime-inspection.md): design, validation and limitations
- [Development journal](research/development-journal.md): the full experimental record
