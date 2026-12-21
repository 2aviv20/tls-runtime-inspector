![TLS Runtime Inspector: Linux eBPF instrumentation of OpenSSL](assets/header.png)

# TLS Runtime Inspector

TLS Runtime Inspector is a Linux eBPF research prototype that instruments
OpenSSL's `SSL_read` and `SSL_write` in a running process. Uprobes and uretprobes on
`libssl` pair each call's entry with its return in kernel space, and a Go controller
consumes the resulting events.

Each event records the requested byte count, signed return value, call duration, and
process and thread IDs. IDs are reported both as the kernel sees them and as they
appear in the target's PID namespace; under WSL2 the two differ. Application buffers
are never read, so no plaintext or key material is collected.

**Research write-up: [TLS Runtime Inspection Using eBPF](research/tls-runtime-inspection.md)**
covers the OpenSSL binary analysis, x86-64 calling conventions, probe mechanics,
entry/return correlation, the PID namespace investigation, the C/Go event ABI, and
experimental validation.

## Research Inspiration

The project was inspired by Odigos' work on eBPF instrumentation and TLS observability:
[The Future of Go Observability](https://odigos.io/blog/the-future-of-go-observability),
which describes observing TLS traffic in Go applications with uprobes;
[eBPF based instrumentation](https://odigos.io/blog/ebpf-instrumentation); and
[Odigos DeepBPF](https://odigos.io/technology).

This is an independent investigation of OpenSSL at the native library level, not a
reproduction of Odigos' implementation.

## Technical Highlights

- **Per-thread correlation:** in-flight calls are keyed by `pid_tgid` and operation, so
  neither threads nor reads and writes within a thread overwrite each other.
- **Namespace-aware identity:** the target's PID namespace is resolved at startup and
  used in the BPF program to translate both PID and TID.
- **Signed results:** zero and negative return values count as calls but never
  contribute to byte totals.
- **Explicit event ABI:** compile-time assertions in C and unit tests in Go check the
  40-byte layout independently.
- **Single resource owner:** one Go type holds the BPF collection, probe links, and ring
  buffer reader, and releases them after a failed startup as well as at shutdown.

## Architecture

```mermaid
flowchart TB
    subgraph user["User space"]
        app["Target process<br/>SSL_read / SSL_write in libssl.so.3"]
        go["Go Inspector"]
    end
    subgraph kernel["Kernel space"]
        entry["Entry uprobes"]
        ret["Return uretprobes"]
        inflight[("inflight<br/>hash map")]
        config[("config<br/>array map")]
        events[("events<br/>ring buffer")]
    end
    app -- "call" --> entry
    app -- "return" --> ret
    entry -- "size, start time" --> inflight
    inflight -- "saved state" --> ret
    config -- "PID namespace" --> ret
    ret -- "40-byte event" --> events
    go -. "namespace device and inode" .-> config
    events --> go
```

At startup, the Go Inspector loads `bpf/tls.bpf.o`, writes the device and inode of the
target's PID namespace to the `config` map, and attaches the return probes followed by
the entry probes. Attachment is limited to the target PID.

In the kernel, the entry probe saves the requested size and start time. The return probe
looks up that state, computes the duration, translates the IDs, and submits an event if
the ring buffer has space. It then deletes the state either way. The Inspector decodes
and prints the events, and reports per-operation statistics on Ctrl+C.

## Runtime Demo

![Terminal screenshot: the Inspector attached to PID 40915 while a second client, PID 40917, runs unmonitored](assets/runtime-demo.png)

Two identical clients connect to the same local server, with the Inspector attached only
to PID 40915. It reports that client's four operations, matching the client's own log:
5188 bytes read and 35 written, 5223 in total. The events carry kernel PID 44215 and
namespace PID 40915. None refers to the unmonitored client, PID 40917.

This is a single recorded run, not proof of process isolation in general or of lossless
capture.

## Multi-threaded Validation

Four workers in one process read with different buffer sizes (1024, 2048, 3072, and 4096
bytes), so any mix-up between threads would be visible. In the
[recorded run](assets/multi-thread-demo.png), all 21 operations (17 reads and 4 writes)
match the client's log by namespace TID. The run does not show that calls in different
threads overlapped; see the
[analysis](research/tls-runtime-inspection.md#multi-threaded-validation).

## Build and Run

### Requirements

- Linux x86-64 with uprobe, BPF ring buffer, and BTF support
- Go, at the version given in `go.mod`
- Clang, GCC, and Make
- libbpf headers, and OpenSSL 3.x with development headers
- Root privileges to load and attach BPF programs

On Ubuntu 22.04, everything except Go is available as packages:

```bash
sudo apt install clang gcc make libbpf-dev libssl-dev openssl
```

Run all commands from the repository root. The Inspector and the test clients open
files by root-relative paths.

### Build

```bash
make                # bpf/tls.bpf.o and build/tls-inspector
make client         # build/client
make multi-client   # build/multi_client
```

### Create a test certificate

The certificate and key are ignored by Git.

```bash
mkdir -p tests/tls/certs
openssl req -x509 -newkey rsa:2048 \
  -keyout tests/tls/certs/server.key \
  -out tests/tls/certs/server.crt \
  -sha256 -days 30 -nodes -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1'
```

### Run

Use three terminals:

```bash
# 1. Local TLS server
openssl s_server -accept 127.0.0.1:8443 \
  -cert tests/tls/certs/server.crt -key tests/tls/certs/server.key -www
```

```bash
# 2. Client: prints its PID, then waits for ENTER
./build/client
```

```bash
# 3. Inspector: use the PID printed by the client
sudo ./build/tls-inspector -pid <PID>
```

After the Inspector prints `All four probes attached.`, press ENTER in the client
terminal. Press Ctrl+C in the Inspector terminal to print the statistics.

Use `-lib` if `libssl.so.3` is not in `/usr/lib/x86_64-linux-gnu/`.

## Validation

```bash
make test
make integration
```

`make integration` requires root, the test certificate, and a free port 8443.

| Check | Coverage |
|---|---|
| 7 Go unit tests | Event size and field offsets, statistics aggregation |
| 13 compile-time assertions | C structure sizes and event field offsets |
| Single-threaded integration test | 4 operations compared with the client's log |
| Multi-threaded integration test | 21 operations across 4 threads, compared per thread |

Both integration tests compare the operation, requested size, return value, and namespace
TID of each event with the log written by the client itself. Operation counts depend on
the server's response; those above are from recorded runs.

## Repository Structure

```text
.
├── bpf/                  Final eBPF implementation
│   ├── tls.bpf.c         Maps and probe handlers
│   └── tls.h             Event ABI, data structures, and assertions
├── cmd/inspector/        Go Inspector and its unit tests
├── tests/
│   ├── tls/              Single- and multi-threaded OpenSSL clients
│   └── integration/      End-to-end test script
├── experiments/          Earlier programs, one concept each
├── research/             Technical write-up
├── assets/               Diagrams and screenshots
└── Makefile
```

The Inspector does not depend on anything in `experiments/`. Those programs are kept
as a record of the steps that led to it:

| Directory | Topic |
|---|---|
| `01-hello` | Tracepoint and `bpf_printk` |
| `02-counter` | Array map shared with user space |
| `03-ring-buffer` | Structured events over a ring buffer |
| `04-uprobe` | Function arguments at entry |
| `05-uretprobe` | Function return values |
| `06-correlation` | Entry/return correlation and duration |
| `07-thread-demo` | PID and TID identity across threads (native C) |

<details>
<summary>Building and running the experiments</summary>

Experiments 01–06 each build the same way, for example:

```bash
clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
  -I/usr/include/x86_64-linux-gnu \
  -c experiments/04-uprobe/uprobe.bpf.c \
  -o experiments/04-uprobe/uprobe.bpf.o

go run ./experiments/04-uprobe
```

Experiments 04–06 probe a shared target program. Build it first, and keep it running
in another terminal:

```bash
gcc -O0 -g experiments/target/target.c -o experiments/target/target
./experiments/target/target
```

The thread demo is standalone:

```bash
gcc -O0 -g experiments/07-thread-demo/thread_demo.c \
  -o experiments/07-thread-demo/thread_demo -pthread
./experiments/07-thread-demo/thread_demo
```

</details>

## Limitations

- Tested only on Linux x86-64 under WSL2 (Ubuntu 22.04, kernel 5.15, OpenSSL 3.0.2).
- Covers only the legacy `SSL_read` and `SSL_write` functions, not the `_ex` or
  early-data variants.
- Does not capture application payloads, by design.
- Does not support recursive calls to the same operation within one thread.
- Does not count lost events, for example when the ring buffer is full.
- May discard events still queued at shutdown.
- Instrumentation overhead has not been benchmarked. Reported durations include the
  cost of the probes.
