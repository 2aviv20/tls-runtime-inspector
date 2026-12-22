![TLS Runtime Inspector: Linux eBPF instrumentation of OpenSSL](assets/header.png)

# TLS Runtime Inspector

TLS Runtime Inspector is a Linux eBPF research prototype that instruments
OpenSSL's `SSL_read` and `SSL_write` in a running process. Uprobes and uretprobes on
`libssl` pair each call's entry with its return in kernel space, and a Go controller
consumes the resulting events.

Each event records the requested byte count, signed return value, call duration, and
process and thread IDs. IDs are reported both as the kernel sees them and as they
appear in the target's PID namespace; under WSL2 the two differ.

The project also examines where plaintext exists relative to TLS encryption. At the
OpenSSL API, `SSL_write` input is not yet encrypted and `SSL_read` output is already
decrypted, so a probe there can read data that is ciphertext on the network. This is
demonstrated only with this repository's own test programs. At startup, the Inspector
checks whether the target process runs one of the executables built from `tests/tls`. For
any other process, the BPF programs are loaded without payload capture and report
metadata only.

**Research write-up: [TLS Runtime Inspection Using eBPF](research/tls-runtime-inspection.md)**
covers the OpenSSL binary analysis, x86-64 calling conventions, probe mechanics,
entry/return correlation, the TLS plaintext boundary, BPF verifier constraints, the PID
namespace investigation, the C/Go event ABI, and experimental validation.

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
- **User-space memory access:** `SSL_write` buffers are read at entry and `SSL_read`
  buffers at return, up to 64 bytes, and only for the test executables.
- **Namespace-aware identity:** the target's PID namespace is resolved at startup and
  used in the BPF program to translate both PID and TID.
- **Signed results:** zero and negative return values count as calls but never
  contribute to byte totals.
- **Explicit event ABI:** compile-time assertions in C and unit tests in Go check the
  112-byte layout independently.
- **Latency:** each call is timed with the kernel's monotonic clock. The interval excludes
  the payload copy but still includes part of the probe cost.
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
    entry -- "size, start time,<br/>buffer address" --> inflight
    inflight -- "saved state" --> ret
    config -- "PID namespace" --> ret
    app -. "SSL_write input<br/>(test executables only)" .-> entry
    app -. "SSL_read output<br/>(test executables only)" .-> ret
    ret -- "112-byte event" --> events
    go -. "namespace device and inode" .-> config
    events --> go
```

At startup, the Go Inspector compares the target's executable with the test programs in
`build/` and enables payload capture only on a match. It loads `bpf/tls.bpf.o`, writes the device and inode of the
target's PID namespace to the `config` map, and attaches the return probes followed by
the entry probes. Attachment is limited to the target PID.

In the kernel, the entry probe saves the requested size, buffer address, and start time.
With capture enabled, it also copies the `SSL_write` input. The return probe looks up that
state, computes the duration, translates the IDs, and submits an event if the ring buffer
has space. With capture enabled, it first copies the `SSL_read` output. It then deletes
the state either way. The Inspector decodes and prints the events, and reports
per-operation statistics on Ctrl+C.

## Runtime Demo

![Terminal screenshot: the Inspector reporting the synthetic messages of client PID 45500, above the TLS server and the client](assets/plaintext-demo.png)

The Inspector is attached to the local test client, which exchanges one message with the
local test server over TLS 1.3 (`TLS_AES_256_GCM_SHA384`):

| Operation | Requested | Result | CapturedSize | Duration |
|---|---:|---:|---:|---:|
| WRITE | 22 | 22 | 22 | 36099 ns |
| READ | 4096 | 22 | 22 | 227271 ns |
| READ | 4096 | 0 | 0 | 103530 ns |

The sizes and results match the client's own output, and the captured messages match the
server's. The final read returns 0 because the server closed the TLS session. Kernel PID
49068 and namespace PID 45500 identify the same process.

This is a single recorded run. It does not break TLS: the data is read inside an endpoint
that already holds the plaintext, using root privileges on that machine.

![Terminal screenshot: the Inspector reporting the synthetic messages of four worker threads in client PID 56777, beside the TLS server and the client](assets/plaintext-multi-thread-demo.png)

In a second run, four worker threads of one client process each send a different synthetic
message. The Inspector window has scrolled, so 11 of the 12 events are visible; worker
0's `SSL_write` is not. The visible events match the client's log by namespace TID
(56788–56791), requested size, and result, and the captured messages match the server's
output. Kernel PID 60827 and namespace PID 56777 identify the same process, and each
thread likewise has a kernel TID and a namespace TID. The run does not show that calls in
different threads overlapped.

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
make server         # build/server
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
# 1. Local TLS server: handles one connection, then exits
./build/server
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

For the multi-threaded client, run `./build/server 4` and `./build/multi_client` instead.

Use `-lib` if `libssl.so.3` is not in `/usr/lib/x86_64-linux-gnu/`.

## Validation

```bash
make test
make integration
```

`make integration` requires root, the test certificate, and a free port 8443.

| Check | Coverage |
|---|---|
| 8 Go unit tests | Event size, field offsets, and decoding; statistics aggregation |
| 16 compile-time assertions | C structure sizes and event field offsets |
| Single-threaded integration test | 3 operations compared with the client's log |
| Multi-threaded integration test | 12 operations across 4 threads, compared per thread |

Both integration tests compare the operation, requested size, return value, namespace TID,
and captured message of each event with the client's log and the fixed test messages. They
also require both sides to close the TLS session cleanly. Each worker thread sends a
different message and uses a different read size, so any mix-up between threads would be
visible. The test does not show that calls in different threads overlapped; see the
[analysis](research/tls-runtime-inspection.md#multi-threaded-validation).

## Repository Structure

```text
.
├── bpf/                  Final eBPF implementation
│   ├── tls.bpf.c         Maps and probe handlers
│   └── tls.h             Event ABI, data structures, and assertions
├── cmd/inspector/        Go Inspector and its unit tests
├── tests/
│   ├── tls/              OpenSSL test server and clients
│   └── integration/      End-to-end test script
├── experiments/          Earlier programs, one concept each
├── research/             Technical write-up
├── assets/               Diagrams and screenshots
└── Makefile
```

The Inspector does not depend on anything in `experiments/`. Those programs are kept
as a record of the steps that led to it, and of verifier behavior it relies on:

| Directory | Topic |
|---|---|
| `01-hello` | Tracepoint and `bpf_printk` |
| `02-counter` | Array map shared with user space |
| `03-ring-buffer` | Structured events over a ring buffer |
| `04-uprobe` | Function arguments at entry |
| `05-uretprobe` | Function return values |
| `06-correlation` | Entry/return correlation and duration |
| `07-thread-demo` | PID and TID identity across threads (native C) |
| `09-verifier-bounds` | Bounds check required for a variable stack offset (BPF only, no loader) |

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
- Reports payload only for `build/client`, `build/multi_client`, and `build/server`,
  truncated to 64 bytes. The executable is checked once, at startup.
- Reports `CapturedSize=0` both when capture is disabled and when a memory read fails.
- Does not support recursive calls to the same operation within one thread.
- Does not count lost events, for example when the ring buffer is full.
- May discard events still queued at shutdown.
- Instrumentation overhead has not been benchmarked. Reported durations include the
  cost of the probes.
