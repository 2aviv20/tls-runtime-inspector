# TLS Runtime Inspection Using eBPF

## Instrumenting OpenSSL at the User–Kernel Boundary

**Research prototype · Linux x86-64 · C · Go · OpenSSL 3.x**  
**Date:** 22 December 2026  
**Repository:** [tls-runtime-inspector](https://github.com/2aviv20/tls-runtime-inspector)

## 1. Abstract

This research investigates how Linux eBPF can observe application-level TLS operation metadata at the OpenSSL API boundary without modifying the monitored application at observation time. The prototype combines uprobes and uretprobes, per-thread entry/return correlation, a bounded kernel hash map, a BPF ring buffer, and a Go user-space controller. It records requested byte counts, signed return values, elapsed time and process/thread identities. For general targets it reports metadata only.

A controlled experiment extends the prototype to show where plaintext is accessible relative to TLS encryption. Payload capture is enabled only when the target process runs one of the test executables built from this repository.

The investigation also identified a process-identity discrepancy under WSL2. Experiments demonstrated that kernel-facing and namespace-relative process IDs differed for the same task; the solution dynamically resolves the selected target's PID namespace and exports both representations. Validation includes eight unit tests, 16 compile-time ABI assertions, and single- and multi-threaded integration tests that compare every event with logs written by the test clients. Instrumentation overhead and event loss were not measured.

## 2. Research motivation and scope

Network-level observation and application-level TLS observation measure different things. An encrypted packet capture can reveal transport metadata, timing and ciphertext lengths, but those values do not directly establish the byte counts requested and returned by OpenSSL. TLS framing, internal buffering, retries and transport behavior separate the application API from the wire.

Instrumenting public TLS library functions offers a useful alternative boundary for runtime observability. It can help characterize how a selected process uses its TLS library without requiring application-specific instrumentation. The prototype is deliberately scoped to a local test fixture, a dynamically linked OpenSSL 3.x library, explicit PID attachment and the legacy `SSL_read` and `SSL_write` APIs. It is not a generic traffic monitor or production interception system.

## 3. Instrumentation strategy

The entry probe observes arguments and records a monotonic start time. The return probe observes the result and computes the elapsed interval. The two events are correlated in kernel space so user space receives a single record per captured call.

On x86-64, Linux uprobes conventionally use a breakpoint mechanism with kernel-managed execution of the displaced instruction where needed. A uretprobe arranges return interception using a return trampoline and original return-address tracking. This makes return observation possible without instrumenting every `RET` in a function. The exact mechanics depend on the kernel and architecture. Compared with a ptrace-based per-hit user-space debugger, this design keeps the immediate observation logic in the BPF hook path. It still incurs trap and instrumentation overhead.

The loader resolves public dynamic symbols in the target library. ELF symbol values are translated to file offsets using the containing loadable segment:

```text
file_offset = symbol_value - segment.p_vaddr + segment.p_offset
```

Uprobe attachment is associated with the executable file identity and offset rather than a hardcoded runtime address. ASLR can relocate the library mapping without invalidating that file-relative location. The controller restricts attachment to the selected PID through `link.UprobeOptions`.

## 4. OpenSSL binary analysis

The observed environment used OpenSSL 3.0.2 on x86-64. Inspection with `nm -D`, `readelf` and native disassembly identified these exported symbols in `libssl.so.3`:

| API | Symbol value | Symbol version |
|---|---:|---|
| `SSL_read` | `0x32ca0` | OPENSSL_3.0.0 |
| `SSL_read_ex` | `0x32d20` | OPENSSL_3.0.0 |
| `SSL_write` | `0x33250` | OPENSSL_3.0.0 |
| `SSL_write_ex` | `0x332d0` | OPENSSL_3.0.0 |

The relevant executable `PT_LOAD` segment had both virtual base and file offset `0x1e000`. Consequently these particular symbol values were also file offsets. This equality is build-specific, not a general ELF rule. The addresses were used for analysis, not embedded as permanent probe offsets.

The public legacy read signature is:

```c
int SSL_read(SSL *ssl, void *buf, int num);
```

Under System V AMD64, the arguments arrive in RDI, RSI and EDX respectively; the signed integer result is returned in EAX. `SSL_write` takes a `const void *` buffer and otherwise has the same register semantics. Selected instructions from the observed read wrapper illustrate the implementation boundary:

```asm
test   edx, edx
js     0x32ce2
mov    rcx, rsp
movsxd rdx, edx
call   0x32ac0
test   eax, eax
cmovg  eax, DWORD PTR [rsp]
```

The negative-size branch returns -1 after error handling. The wrapper passes a stack output-count address to an internal routine and selects the resulting byte count when the internal status is positive. The write wrapper follows the same general pattern. The internal symbols were not conclusively named; the analysis does not rely on guessed function identities.

The extended APIs return a status and expose the byte count through a `size_t*` output parameter. Reusing the legacy return decoder for those functions would confuse success status with bytes transferred. The prototype therefore explicitly excludes `_ex` and early-data APIs. This decision favors a well-understood public ABI over brittle internal offsets.

A positive legacy return contributes to successful API byte totals. A nonpositive return is recorded without guessing whether it represents clean shutdown, retry or a fatal error. That distinction requires additional context such as `SSL_get_error`. Successful write bytes are not proof of peer delivery.

## 5. System architecture

```mermaid
flowchart TD
    A[Target process / OpenSSL] --> B[Entry uprobe]
    A --> C[Return uretprobe]
    A -. "SSL_write input (test executables only)" .-> B
    A -. "SSL_read output (test executables only)" .-> C
    B --> D[Inflight hash map: task + operation]
    D --> C
    N[Target namespace config] --> C
    C --> E[BPF ring buffer: 112-byte events]
    E --> F[Go reader and decoder]
    F --> G[Read/write statistics and CLI]
```

The C instrumentation is loaded by a Go controller using `github.com/cilium/ebpf`. Four probes cover entry and return for each selected API. The controller attaches return probes first, then entry probes, and reports when all four are attached. The test fixture waits for that message before starting its workload. An explicit target PID is mandatory, and the library path can be overridden.

The BPF verifier checks the program against permitted memory-access, control-flow and helper/resource rules. A successful load is not proof of correct application-level metrics. Independent fixture comparisons are used to validate those semantics.

## 6. Entry/return correlation and binary transport

The correlation key is deliberately task-specific:

```c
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
```

`bpf_get_current_pid_tgid()` packs TGID into the high 32 bits and task ID into the low 32 bits. Threads in the same process share TGID but have distinct task IDs. A process-only key could allow one worker to overwrite another's inflight state. The operation field additionally separates read and write state within a task. The bounded hash map holds at most 1,024 entries.

Entry records the buffer address from `PT_REGS_PARM2(ctx)`, the requested size from `PT_REGS_PARM3(ctx)`, and a `bpf_ktime_get_ns()` timestamp. The timestamp is taken after the payload copy described in section 8 and before the map update, so the duration excludes the copy. Return records its timestamp before event construction, looks up the saved state, extracts the signed result through `PT_REGS_RC(ctx)`, submits the event if ring reservation succeeds, and deletes the inflight state whether or not an event was emitted. Same-operation recursion within one task is not supported: an inner call overwrites the outer state, and its return deletes it, so the outer call produces no event.

Not every completed call produces an event. A call is missed if it was already in progress when the probes were attached, if inserting its state into the map fails, or if the ring buffer has no space at return. None of these cases is counted.

The event stream uses a 256 KiB BPF ring buffer. Producers reserve and submit records; the Go reader consumes the memory-mapped stream and decodes the fixed-width fields in little-endian order. No application buffer pointers are exported.

| Offset | Field | Type |
|---:|---|---|
| 0 / 4 | Kernel PID / TID | uint32 each |
| 8 / 12 | Namespace PID / TID | uint32 each |
| 16 | Operation | uint32 |
| 20 | Requested bytes | int32 |
| 24 | Result | int32 |
| 28 | Explicit padding | uint32 |
| 32 | Duration in ns | uint64 |
| 40 | Captured size | uint32 |
| 44 | Data | 64 bytes |
| 108 | Explicit tail padding | uint32 |

The total is 112 bytes. The first 40 are the original metadata-only event; the payload fields were appended, so no existing offset changed.

Both padding fields follow from C alignment rules. `duration_ns` must be 8-byte aligned, which leaves a gap at offset 28. The fields end at offset 108, but the structure's size must be a multiple of its 8-byte alignment, so the compiler rounds it up to 112. Go's `encoding/binary` decodes fields back to back and inserts no padding of its own. If the gaps were implicit, the C record and the Go decoder would disagree about size and offsets. Declaring them on both sides removes the difference, and zeroing them avoids exporting uninitialized ring buffer memory.

C compile-time assertions and Go unit tests check the size and every offset independently. The Go reader also rejects samples of an unexpected length, and captured sizes larger than the data field. Byte totals include positive results only, while zero and negative returns remain part of call counts.

## 7. PID namespace investigation

An early successful TLS capture was attached to PID 22030 but reported PID/TID 24679. The operation metadata still matched the expected client activity. Rather than assuming attachment failure, the investigation compared namespace information through `/proc` and instrumented both identity helpers.

![Terminal screenshot of /proc status fields showing three PIDs for one client process](../assets/namespace-investigation.png)

*Figure 1. Experimental screenshot from a separate run. `/proc/<pid>/status`, read from an outer PID namespace, lists the same client process as 24694, 22233 and 22042 in three nested namespaces. `NStgid` and `NSpid` are ordered from the outermost visible namespace to the innermost.*

The selected namespace was observed with device 4 and inode 4026532257. A temporary debug probe produced this representative result:

```text
Kernel PID=26271 Namespace PID=23478
```

Both values described the same task in different namespace views. The implementation resolves the target's namespace dynamically using `stat` on `/proc/<pid>/ns/pid`, stores the device and inode in a one-element BPF array map, and invokes `bpf_get_ns_current_pid_tgid()` on return. Both identity representations are included in the event.

![Diagram of PID namespace translation from the command line to the emitted event](../assets/namespace.png)

*Figure 2. Conceptual diagram of namespace translation, using IDs from a recorded run. The map labeled `namespace_config` is named `config` in the source; `namespace_config` is its value type. Only the return handlers call the namespace helper.*

The temporary debug printing and hardcoded namespace values were removed before the final recorded integration runs. If the namespace helper fails, the namespace fields are zero; failures are not counted separately. The translation is validated for the observed WSL2 configuration, not every possible namespace topology.

## 8. Plaintext at the TLS API boundary

### The encryption boundary

`SSL_write` accepts plaintext and produces encrypted TLS records. `SSL_read` accepts encrypted records and produces plaintext. An observer on the network sees only the records. A probe on these functions runs on the plaintext side of both conversions.

This does not break TLS. TLS protects data between endpoints, and the probe runs inside one endpoint, with the root privileges needed to attach it. No key is recovered and no cryptographic operation is bypassed.

### When each buffer is valid

```c
int SSL_write(SSL *ssl, const void *buf, int num);
int SSL_read(SSL *ssl, void *buf, int num);
```

For `SSL_write`, `buf` is an input. The plaintext is complete at entry, so the entry probe copies it. The copy is reported only if the call returns a positive result.

For `SSL_read`, `buf` is an output. At entry it holds whatever was there before. The plaintext exists only after a positive return, and only in the first `result` bytes, so the return probe limits the copy to the smaller of `result` and the requested size.

In both cases the data is copied into the `call_state` entry first and from there into the event.

### Registers, pointers and contents

At entry, RDI holds `ssl`, RSI holds `buf` and EDX holds `num`. All three registers are caller-saved in the System V AMD64 ABI: the callee may overwrite them, and the return probe cannot assume that they still hold the arguments. At return, only EAX has a defined meaning, the signed result. The entry probe must therefore save the buffer address for the return probe to use.

Saving the address does not save the contents. The inflight map holds a number that refers to the target's memory, which the application may overwrite or free. For `SSL_read` the address is used immediately after the function returns, before the calling thread resumes, although another thread could still modify the buffer. For `SSL_write` the contents are copied at entry, so later changes do not matter.

### Restriction to the test executables

Before loading the BPF programs, the controller compares `/proc/<pid>/exe` with `build/client`, `build/multi_client` and `build/server`. The comparison uses device and inode numbers, so it identifies the file itself rather than its name. The decision does not depend on message contents.

The result is passed to the BPF programs through a constant in read-only data:

```c
const volatile __u32 capture_payload = 0;
```

The controller sets it to 1 only on a match, before loading. Because the verifier knows the value of read-only data at load time, it treats a disabled capture branch as unreachable and the kernel removes it. This was checked by dumping the loaded programs: for a process outside the list, they contained no call to `bpf_probe_read_user`. For other processes, application buffers are therefore not read at all.

`bpf_probe_read_user` returns an error instead of faulting in a missing page. The error code of a failed payload copy is kept in `read_err` but not exported, so user space sees `CapturedSize=0`, the same as when capture is disabled.

### Stack limit

A BPF program has 512 bytes of stack. The entry handler builds a 96-byte `call_state`, including the 64-byte data field, next to a 16-byte key. The verifier reported a maximum depth of 112 bytes, for both entry programs. The return handler does not need this space: it works on the `call_state` stored in the map and builds the 112-byte event in reserved ring buffer memory. Capturing much larger payloads would require moving the entry-side buffer off the stack, for example into a per-CPU array.

### Scalar ranges and the verifier

The verifier must prove that every memory access is in bounds for all possible inputs. For a value it cannot know, it tracks a range per register and narrows that range at comparisons and arithmetic operations.

[`experiments/09-verifier-bounds`](../experiments/09-verifier-bounds/bounds.bpf.c) isolates this. It writes to a random index of a 64-byte stack array, after checking that the index is below 64. The program loads. In a separate test with the check removed, the kernel rejected the program with `invalid unbounded variable-offset write to stack`.

The inspector faces the same question for the copy size, which comes from the application:

```c
__u32 copy_size = (__u32)max_bytes;
if (copy_size > MAX_DATA_SIZE)
    copy_size = MAX_DATA_SIZE;

copy_size &= (MAX_DATA_SIZE - 1);
if (copy_size == 0)
    copy_size = MAX_DATA_SIZE;
```

Nonpositive sizes are rejected before this point. The comparison limits the size to 64. The mask then bounds the value to 0–63 through arithmetic, which does not depend on how the compiler arranged the comparison. Masking turns 64 into 0, so the final step restores it. With capture enabled, the verifier log shows the result: at the copy, the size register is either in the range 0–63 or exactly 64, and both fit the 64-byte destination.

### Recorded experiment

![Terminal screenshot of the inspector reporting the synthetic messages, above the TLS server and the monitored client](../assets/plaintext-demo.png)

*Figure 3. Experimental screenshot. The inspector is attached to the test client, namespace PID 45500 and kernel PID 49068. The session uses TLS 1.3 with `TLS_AES_256_GCM_SHA384`.*

| Operation | Requested (B) | Result (B) | Captured (B) | Duration (ns) |
|---|---:|---:|---:|---:|
| WRITE | 22 | 22 | 22 | 36,099 |
| READ | 4,096 | 22 | 22 | 227,271 |
| READ | 4,096 | 0 | 0 | 103,530 |

The inspector reported `Hello from TLS client` for the write and `Hello from TLS server` for the first read, matching the messages printed by the server. Requested sizes and results match the client's output. Each message is 22 bytes including its newline.

The final read returned 0, and `SSL_get_error` returned 6, `SSL_ERROR_ZERO_RETURN`. This means that the peer sent a TLS close_notify alert: it ended the session deliberately and will send no more data. A connection that was cut without the alert would be reported as an error instead.

The screenshot predates three small changes: the restriction to test executables, the exclusion of the payload copy from the `SSL_write` duration, and the test server's wait for the client's close_notify. The same commands were rerun afterwards and produced the same operations, sizes and messages; durations vary between runs.

## 9. Experimental validation

### Environment and fixture

Ubuntu 22.04.5 under WSL2, kernel `5.15.167.4-microsoft-standard-WSL2`, x86-64, Clang/LLVM 14, OpenSSL 3.0.2. The test server listens only on `127.0.0.1:8443` and uses a self-signed test certificate, which the clients verify explicitly. Every message is a fixed string. The clients log their own API arguments and return values, which serve as the reference for comparison.

### Automated tests

The integration runner compiles the components, starts the server, holds the client at its ENTER prompt, attaches the inspector and releases the workload. It then compares each event with the client's log and the fixed messages: namespace TID, operation, requested size, result, captured size and captured text. Duration must be present and nonzero. The run fails unless both client and server complete the TLS shutdown.

Five runs in single-threaded mode (three operations each) and five in multi-threaded mode (12 operations each) passed with the current code. An earlier metadata-only version, tested with an HTTP-style fixture, passed 20 consecutive single-threaded and ten consecutive multi-threaded runs.

Eight Go unit tests pass, and the 16 C assertions hold. Go statement coverage is 15.8%, because the unit tests do not exercise the code that interacts with the kernel. These results establish repeatability for this fixture, not general reliability.

### PID filtering and capture restriction

Two clients were monitored by separate inspectors while a third client ran unmonitored. Each inspector reported only its own target's three calls, and neither reported the third client.

The capture restriction was tested with byte-for-byte copies of the test client, one with the same file name in another directory and one with a different name. The inspector reported metadata only for both, with `CapturedSize=0` for every call. When `build/client` itself was rebuilt with a different message, the new text was captured, which confirms that the contents play no part in the decision.

In a further variant, `build/client` called `SSL_write` after closing the session. The inspector reported the result as -1 and exported no data.

These were manual checks of single runs. They do not establish isolation in general or the absence of event loss.

### Multi-threaded validation

Four workers share an `SSL_CTX` but use separate `SSL` objects, sockets and buffers. Each worker sends a different message and uses a different read size, so any mix-up between threads would be visible. One recorded run:

| Worker | Namespace TID | Captured write | Requested read size (B) | Write result | Read results |
|---|---:|---|---:|---:|---:|
| 0 | 54998 | `Hello from TLS worker 0` | 1,024 | 24 | 22, 0 |
| 1 | 55001 | `Hello from TLS worker 1` | 2,048 | 24 | 22, 0 |
| 2 | 55002 | `Hello from TLS worker 2` | 3,072 | 24 | 22, 0 |
| 3 | 55003 | `Hello from TLS worker 3` | 4,096 | 24 | 22, 0 |

All 12 events matched the client's log, with 184 bytes transferred. The server handles connections one at a time. The run therefore demonstrates correct thread identification and correlation, but not overlapping function intervals or behavior under stress.

![Terminal screenshot of the inspector reporting the synthetic messages of four worker threads, beside the TLS server and the monitored client](../assets/plaintext-multi-thread-demo.png)

*Figure 4. Experimental screenshot from a separate run, so the IDs differ from the table above. Four workers in one client process, namespace PID 56777 and kernel PID 60827, each send a different synthetic message. The inspector window has scrolled: 11 of the 12 events are visible, and worker 0's `SSL_write` is not. The visible events match the client's log by namespace TID (56788–56791, kernel TIDs 60838–60841), requested size and result, and the captured messages match the server's output.*

### Resource cleanup checks

One Go type owns the BPF collection, ring buffer reader and probe links. At shutdown, closing the reader unblocks the event loop. The same cleanup path then runs as after a failed initialization: links are closed in reverse order of attachment, then the reader (a no-op if already closed), then the collection.

This was checked with a temporary test, run under the Go race detector, that compared open file descriptors and goroutines before and after each scenario:

| Scenario | Point of failure or shutdown |
|---|---|
| Initialization failure | Library cannot be opened |
| Initialization failure | Target's PID namespace cannot be read |
| Initialization failure | Second probe fails to attach, after the first has attached |
| Shutdown | Cancelled while waiting for events |
| Shutdown | Cancelled before the event loop starts |

Each scenario was repeated five times. No leaked file descriptors or goroutines were observed, and the race detector reported nothing. The test is not part of the permanent suite, and these scenarios are not an exhaustive leak verification.

## 10. Performance observations and limitations

Reported durations describe the call, including any time it waits for the peer. One example came from the test server. While it waited for the client's close_notify without `TCP_NODELAY`, the client's first `SSL_read` took 43 to 59 ms. With the option set, it took well under 1 ms. The same delay appeared with no probes attached. This is consistent with Nagle's algorithm holding the reply until a delayed acknowledgment arrived.

These durations are **not measurements of instrumentation overhead**. The start is taken in the entry handler after the payload copy, and the end at the beginning of the return handler. The interval therefore:

- excludes the payload copy, although it still delays the application when capture is enabled;
- includes the inflight map update, the return from the entry probe, and the trap into the return probe;
- includes any scheduling or blocking time.

The run in section 8 was recorded before the start timestamp was moved, so its `SSL_write` duration includes the payload copy and is not directly comparable with later runs. Measuring overhead requires comparing equivalent workloads with and without the probes, which was not done. Throughput, CPU cost and event loss were not measured either.

Other known limitations:

- Calls that never return leave stale state in the inflight map, which holds at most 1,024 entries.
- Failed map updates and failed ring buffer reservations are not counted.
- Events still queued at shutdown may be discarded.
- The library path is supplied by the user or defaults to the Ubuntu location; the tool does not verify that the target maps that library.
- Only one real negative result was exercised, an `SSL_write` after shutdown. Retry conditions such as `SSL_ERROR_WANT_READ` on nonblocking sockets were not tested.
- Payload capture is limited to 64 bytes per call and to the three test executables. The executable is checked once, at startup; a process that later replaces itself through `execve` is not checked again.
- The restriction guards against capturing from other applications by accident. It is not a security boundary against a root user, who can replace the files in `build/` or modify the tool.
- Results apply to the tested x86-64 WSL2 environment and to dynamically linked OpenSSL 3.0.2. Other kernels, architectures and TLS libraries were not tested.

## 11. Conclusion

Entry and return probes on two public OpenSSL functions were sufficient to recover the requested size, signed result and duration of TLS calls. Analysis of the native ABI determined which functions could be decoded this way: the legacy and extended APIs return their byte counts differently, so a single decoder cannot serve both.

The same probes run on the plaintext side of TLS. The synthetic experiment showed that the two directions need different handling: `SSL_write` data must be read at entry, and `SSL_read` data only after a positive return, through an address saved at entry. The verifier's range tracking and the BPF stack limit constrained how that data could be copied.

Keying in-flight state by task and operation correctly attributed calls to threads in the four-worker experiment. Under WSL2, resolving the target's PID namespace at startup reconciled the kernel's process IDs with those visible to the user.

The prototype validates metadata-only OpenSSL instrumentation, and plaintext visibility for its own test programs, in the tested environment. It is not evidence of production readiness, low overhead or compatibility with other applications. Further evaluation would include additional runtime error scenarios, explicit event-loss accounting, and baseline-versus-instrumented performance measurements.

### Technical references

- [Linux kernel uprobe tracer](https://docs.kernel.org/trace/uprobetracer.html)
- [BPF verifier](https://docs.kernel.org/bpf/verifier.html)
- [BPF ring buffer](https://docs.kernel.org/bpf/ringbuf.html)
- [BPF helper interface](https://man7.org/linux/man-pages/man7/bpf-helpers.7.html)
- [System V x86-64 psABI](https://gitlab.com/x86-psABIs/x86-64-ABI)
- [OpenSSL SSL_read](https://docs.openssl.org/3.0/man3/SSL_read/) · [SSL_write](https://docs.openssl.org/3.0/man3/SSL_write/) · [SSL_get_error](https://docs.openssl.org/3.0/man3/SSL_get_error/)
- [cilium/ebpf](https://github.com/cilium/ebpf)
