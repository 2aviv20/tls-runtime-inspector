![TLS Runtime Inspector: Linux eBPF instrumentation of OpenSSL](assets/header.png)

# TLS Runtime Inspector

TLS Runtime Inspector is a Linux eBPF research prototype that instruments
OpenSSL's `SSL_read` and `SSL_write` in a running process. It attaches uprobes and
uretprobes to `libssl`, pairs each function entry with its return in kernel space,
and streams one event per completed call to a Go controller.

Each event records the requested byte count, the signed return value, the call
duration, and the process and thread IDs. The BPF programs never dereference the
application's buffer pointers, so no plaintext or key material is collected.

Process identity is reported twice: as the kernel sees it, and as it appears inside
the target's PID namespace. The two differ under WSL2 and in containers, where the
raw kernel PID does not match the one the user passed to the tool.

**Research write-up: [TLS Runtime Inspection Using eBPF](research/tls-runtime-inspection.md)**

The write-up covers:

- ELF symbols, function offsets, and analysis of the OpenSSL binary
- x86-64 calling conventions, and how uprobes and uretprobes work
- Entry/return correlation with BPF maps, and event transport over a ring buffer
- The PID namespace investigation
- Binary compatibility between the C and Go event layouts
- Experimental validation and known limitations

## Research Inspiration

The project was inspired by Odigos' work on eBPF-based runtime instrumentation and
TLS observability:

- [Odigos Go Enterprise: The Future of Go Observability](https://odigos.io/blog/the-future-of-go-observability)
  describes using uprobes to observe TLS traffic in Go applications.
- [eBPF based instrumentation](https://odigos.io/blog/ebpf-instrumentation)
  introduces uprobes, ring buffers, and hash maps as instrumentation primitives.
- [Odigos DeepBPF](https://odigos.io/technology)
  presents capturing function arguments and return values from outside the process.

This is an independent investigation of a different target: OpenSSL, instrumented at
the native library level. It does not reproduce or describe Odigos' internal
implementation.

## Technical Highlights

- **Kernel-side instrumentation in C.** Four BPF programs cover the entry and return
  of both functions.
- **Go controller.** It loads, configures, and attaches the programs using
  `cilium/ebpf`, then decodes and aggregates events.
- **Per-thread correlation.** In-flight calls are keyed by `pid_tgid` and operation,
  so threads, and reads and writes within a thread, do not overwrite each other.
- **PID-scoped attachment.** Probes are attached for one target process only.
- **Namespace-aware identity.** The target's PID namespace is resolved at startup and
  used to translate both PID and TID.
- **Signed results.** Zero and negative return values count as calls but never
  contribute to byte totals.
- **Explicit event ABI.** The 40-byte layout is enforced by compile-time assertions
  in C and by unit tests in Go.
- **Explicit resource ownership.** One type owns the collection, links, and reader,
  and releases them on both failed initialization and shutdown.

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

At startup, the Inspector loads `bpf/tls.bpf.o`, reads the device and inode of
`/proc/<pid>/ns/pid`, and stores them in the `config` map. It then attaches the
return probes, followed by the entry probes, to the target process.

At runtime, the entry probe saves the requested size and a start timestamp. The
return probe looks up that state, computes the duration, translates the process and
thread IDs, submits an event, and deletes the state. In user space, the Inspector
reads events from the ring buffer, prints them, and reports per-operation statistics
on Ctrl+C.

## Runtime Demo

![Terminal screenshot: the Inspector attached to PID 40915 while a second client, PID 40917, runs unmonitored](assets/runtime-demo.png)

Two identical clients connect to the same local server. The Inspector is attached to
PID 40915 only.

- It reports four operations, one write and three reads, whose sizes and results
  match the monitored client's own log.
- It counts 5188 bytes read and 35 bytes written, 5223 in total. The final read
  returned 0 and adds no bytes.
- Every event carries kernel PID 44215 and namespace PID 40915, the PID given on the
  command line.
- No event refers to the unmonitored client, PID 40917.

This is one recorded run. It does not establish process isolation in general, or that
events are never lost.

## Multi-threaded Validation

The multi-threaded client runs four workers in one process, reading with buffers of
1024, 2048, 3072, and 4096 bytes. The different sizes make any mix-up between threads
visible. In the recorded run, all 21 operations (17 reads and 4 writes) match the
client's log, including the namespace TID of each worker.

The run shows correct per-thread correlation. It does not show that TLS calls in
different threads overlapped in time. See the
[screenshot](assets/multi-thread-demo.png) and the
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

The integration tests compare captured events with logs written independently by the
client: operation, requested size, return value, and namespace TID. The number of
operations depends on the server's response; the figures above are from recorded runs.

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
- Does not count events lost when the ring buffer is full.
- May discard events still queued at shutdown.
- Instrumentation overhead has not been benchmarked. Reported durations include the
  cost of the probes.
