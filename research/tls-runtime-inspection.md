# TLS Runtime Inspection Using eBPF

## Instrumenting OpenSSL at the User–Kernel Boundary

**Research prototype · Linux x86-64 · C · Go · OpenSSL 3.x**  
**Research checkpoint:** 21 December 2026  
**Repository:** [tls-runtime-inspector](https://github.com/2aviv20/tls-runtime-inspector)

## 1. Abstract

This research investigates how Linux eBPF can observe application-level TLS operation metadata at the OpenSSL API boundary without modifying the monitored application at observation time. The prototype combines uprobes and uretprobes, per-thread entry/return correlation, a bounded kernel hash map, a BPF ring buffer, and a Go user-space controller. It records requested byte counts, signed return values, elapsed time and process/thread identities. It does not read application buffers or collect plaintext, credentials or cryptographic keys.

The investigation also identified a process-identity discrepancy under WSL2. Experiments demonstrated that kernel-facing and namespace-relative process IDs differed for the same task; the solution dynamically resolves the selected target's PID namespace and exports both representations. Validation includes seven passing unit tests, 13 compile-time ABI assertions, 20 consecutive successful single-thread integration runs and a four-worker TLS experiment in which all 21 observed API calls matched independent application logs. A baseline-versus-instrumented performance benchmark and explicit event-loss accounting remain pending.

## 2. Research motivation and scope

Network-level observation and application-level TLS observation measure different things. An encrypted packet capture can reveal transport metadata, timing and ciphertext lengths, but those values do not directly establish the byte counts requested and returned by OpenSSL. TLS framing, internal buffering, retries and transport behavior separate the application API from the wire.

Instrumenting public TLS library functions offers a useful alternative boundary for runtime observability. It can help characterize how a selected process uses its TLS library without requiring application-specific instrumentation. The prototype is deliberately scoped to an owned local fixture, a dynamically linked OpenSSL 3.x library, explicit PID attachment and the legacy `SSL_read` and `SSL_write` APIs. It is not a generic traffic monitor or production interception system.

## 3. Instrumentation strategy

The entry probe observes arguments and records a monotonic start time. The return probe observes the result and computes the elapsed interval. The two events are correlated in kernel space so only a completed operation record is sent to user space.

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

Under System V AMD64, the arguments arrive in RDI, RSI and EDX respectively; the signed integer result is returned in EAX. The write API has analogous register semantics. Selected instructions from the observed read wrapper illustrate the implementation boundary:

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
    A[Owned TLS client / OpenSSL] --> B[Entry uprobe]
    A --> C[Return uretprobe]
    B --> D[Inflight hash map: task + operation]
    D --> C
    N[Target namespace config] --> C
    C --> E[BPF ring buffer: 40-byte events]
    E --> F[Go reader and decoder]
    F --> G[Read/write statistics and CLI]
```

The C instrumentation is loaded by a Go controller using `github.com/cilium/ebpf`. Four probes cover entry and return for each selected API. The controller attaches return probes first, then entry probes, and announces readiness before the fixture begins its workload. An explicit target PID is mandatory, and the library path can be overridden.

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
    __s32 requested_bytes;
    __u32 padding;
};
```

`bpf_get_current_pid_tgid()` packs TGID into the high 32 bits and task ID into the low 32 bits. Threads in the same process share TGID but have distinct task IDs. A process-only key could allow one worker to overwrite another's inflight state. The operation field additionally separates read and write state within a task. The bounded hash map holds at most 1,024 entries.

![Diagram of entry/return correlation from the target thread, through the probes and inflight map, to the Go Inspector](../assets/correlation.png)

*Figure 1. Conceptual diagram of entry/return correlation. Explicit padding fields are omitted. The return handler deletes the inflight state whether or not the event was emitted.*

Entry records `PT_REGS_PARM3(ctx)` and `bpf_ktime_get_ns()`. Return records its timestamp before event construction, looks up the saved state, extracts the signed result through `PT_REGS_RC(ctx)`, submits the event if ring reservation succeeds, and deletes the correlation entry even if transport fails. Same-operation recursion within one task is not supported: an inner call could overwrite the outer state.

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

The total is 40 bytes. C compile-time assertions and Go unit tests enforce sizes and field offsets independently. The Go reader also rejects samples of an unexpected length. The explicit padding ensures field-based decoding does not accidentally skip alignment bytes included in the native C representation. Byte totals include positive results only, while zero and negative returns remain part of call counts.

## 7. PID namespace investigation

An early successful TLS capture was attached to PID 22030 but reported PID/TID 24679. The operation metadata still matched the expected client activity. Rather than assuming attachment failure, the investigation compared namespace information through `/proc` and instrumented both identity helpers.

![Terminal screenshot of /proc status fields showing three PIDs for one client process](../assets/namespace-investigation.png)

*Figure 2. Experimental screenshot from a separate run. `/proc/<pid>/status`, read from an outer PID namespace, lists the same client process as 24694, 22233 and 22042 in three nested namespaces. `NStgid` and `NSpid` are ordered from the outermost visible namespace to the innermost.*

The selected namespace was observed with device 4 and inode 4026532257. A temporary debug probe produced this representative result:

```text
Kernel PID=26271 Namespace PID=23478
```

Both values described the same task in different namespace views. The implementation resolves the target's namespace dynamically using `stat` on `/proc/<pid>/ns/pid`, stores the device and inode in a one-element BPF array map, and invokes `bpf_get_ns_current_pid_tgid()` on return. Both identity representations are included in the event.

![Diagram of PID namespace translation from the command line to the emitted event](../assets/namespace.png)

*Figure 3. Conceptual diagram of namespace translation, using IDs from a recorded run. The map labeled `namespace_config` is named `config` in the source; `namespace_config` is its value type. Only the return handlers call the namespace helper.*

```mermaid
flowchart LR
 A[Selected target PID] --> B[stat PID namespace]
 B --> C[Device + inode config map]
 C --> D[Namespace-aware BPF helper]
 E[Kernel task identity] --> D
 D --> F[Kernel IDs + namespace IDs]
```

The temporary debug printing and hardcoded namespace values were removed before the final recorded integration runs. Namespace helper failures currently produce zero-valued namespace fields rather than a dedicated failure metric. The translation is validated for the observed WSL2 configuration, not every possible namespace topology.

## 8. Experimental validation

### Environment and fixture

Ubuntu 22.04.5 under WSL2, kernel `5.15.167.4-microsoft-standard-WSL2`, x86-64, Clang/LLVM 14, OpenSSL 3.0.2. The local TLS server listened on `127.0.0.1:8443` with an explicitly trusted self-signed test certificate. The client performed a 35-byte synthetic HTTP/1.0 request and read the response using the legacy OpenSSL APIs. The negotiated session used TLS 1.3. The test client independently printed API arguments and return values.

### Single-threaded validation

The integration runner compiles the components, starts the server, gates the client on a FIFO, attaches the inspector, releases the workload and compares the captured operations to the application log. A recorded run produced:

| Operation | Requested (B) | Result (B) | Instrumented duration (ns) |
|---|---:|---:|---:|
| WRITE | 35 | 35 | 54,592 |
| READ | 4,096 | 4,096 | 278,419 |
| READ | 4,096 | 1,092 | 4,821 |
| READ | 4,096 | 0 | 5,359 |

All four calls matched. Successful read bytes were 5,188 and successful write bytes 35, totaling 5,223. The client interpreted the final zero read as clean shutdown. The inspector correctly counted it as a nonpositive call without adding successful bytes.

Seven unit tests passed, including synthetic negative-result aggregation. Thirteen C ABI assertions compiled successfully. Twenty consecutive executions of the single-thread integration runner reported PASS. Go statement coverage was 14.1%, as most kernel-facing controller logic is outside the isolated unit tests. The results establish repeatability of this specific fixture, not exhaustive reliability or measured losslessness under stress.

### Runtime demonstration and PID filtering

A manual run used two instances of the same client, with the inspector attached to only one of them.

![Terminal screenshot of a monitored client, an unmonitored client, the TLS server and the inspector output](../assets/runtime-demo.png)

*Figure 4. Experimental screenshot. The inspector, attached to namespace PID 40915 (kernel PID 44215), reports four operations matching that client's log: 5,188 bytes read and 35 written, 5,223 in total. No event refers to the second client, PID 40917.*

The result is consistent with PID-scoped attachment. The screenshot does not record when the second client ran relative to the attachment, and a single run does not establish isolation in general or the absence of event loss.

### Multi-threaded validation

A four-worker fixture shares a configured `SSL_CTX` but uses independent `SSL` objects, sockets and read buffers. Different read sizes make accidental cross-thread argument correlation visible. All workers belonged to kernel process 31947, namespace process 28991.

| Worker | Namespace TID | Requested read size (B) | Read calls | Write calls | Read bytes |
|---|---:|---:|---:|---:|---:|
| 0 | 28999 | 1,024 | 7 | 1 | 5,188 |
| 1 | 29000 | 2,048 | 4 | 1 | 5,188 |
| 2 | 29001 | 3,072 | 3 | 1 | 5,188 |
| 3 | 29002 | 4,096 | 3 | 1 | 5,188 |
| **Total** | — | — | **17** | **4** | **20,752** |

All 21 events matched the application logs, including namespace TIDs, operation, requested bytes and results. Combined successful bytes were 20,892 (20,752 read and 140 written). No changes to the instrumentation were required for this fixture. The emitted events were grouped by worker, and the server may service connections serially. This demonstrates correct observed multi-thread identification and correlation, but does not establish overlapping function intervals or stress-test correctness. This multi-thread comparison was manual; it is not part of the 20 automated runs. The integration runner was subsequently extended with a multi-thread mode that performs the same per-thread comparison, and ten consecutive runs passed.

![Terminal screenshot of the four-worker client log beside the inspector output](../assets/multi-thread-demo.png)

*Figure 5. Experimental screenshot from a later run of the same fixture, so the IDs differ from the table above. All 21 operations (17 reads and four writes) match by namespace TID, operation, requested size and result. All four workers belong to namespace process 40991.*

## 9. Performance observations and limitations

First reads were consistently longer than subsequent reads in the four-worker run:

| Worker | First read (µs) | Subsequent read range (µs) |
|---|---:|---:|
| 0 | 90.445 | 2.200–7.053 |
| 1 | 338.177 | 3.242–6.286 |
| 2 | 229.236 | 4.402–5.252 |
| 3 | 122.494 | 4.026–5.356 |

Server response latency and OpenSSL internal buffering are plausible explanations, but they were not independently isolated. These durations include instrumented execution and may include scheduling or blocking time. They are **not measurements of instrumentation overhead**. A controlled baseline-versus-instrumented experiment is still required; throughput, CPU cost and loss rate have not yet been measured.

The prototype also has known reliability boundaries: same-operation nesting, stale state after abnormal exits, unchecked map-update failure, uncounted ring reservation failures and possible unread records at shutdown. It uses a manually selected library path rather than discovering the target's mapped library. Negative returns have been tested synthetically in aggregation, but a controlled actual negative TLS return has not yet been recorded. Formal resource-leak verification remains pending. No lossless, production-ready or cross-platform claim is made.

## 10. Conclusion

The research demonstrates a working metadata-only TLS runtime inspector built from native ABI analysis and Linux BPF primitives. The most significant findings are the differences between legacy and extended OpenSSL APIs, the need for task-aware call correlation, and the experimentally resolved WSL2 PID namespace discrepancy. The local experiments support the correctness of the observed argument/result records and aggregation in the exercised scenarios.

The remaining work is intentionally focused: one controlled runtime error experiment, explicit loss counters, a reproducible overhead benchmark and a resource-cleanup check. These results will be added to this write-up only when measured.

### Technical references

- [Linux kernel uprobe tracer](https://docs.kernel.org/trace/uprobetracer.html)
- [BPF verifier](https://docs.kernel.org/bpf/verifier.html)
- [BPF ring buffer](https://docs.kernel.org/bpf/ringbuf.html)
- [BPF helper interface](https://man7.org/linux/man-pages/man7/bpf-helpers.7.html)
- [System V x86-64 psABI](https://gitlab.com/x86-psABIs/x86-64-ABI)
- [OpenSSL SSL_read](https://docs.openssl.org/3.0/man3/SSL_read/) · [SSL_write](https://docs.openssl.org/3.0/man3/SSL_write/) · [SSL_get_error](https://docs.openssl.org/3.0/man3/SSL_get_error/)
- [cilium/ebpf](https://github.com/cilium/ebpf)
