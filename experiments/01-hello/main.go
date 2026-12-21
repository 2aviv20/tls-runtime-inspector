package main

import (
    "fmt"
    "log"
    "os"
    "os/signal"
    "syscall"

    "github.com/cilium/ebpf"
    "github.com/cilium/ebpf/link"
)

func main() {
    // 1. Parse the ELF file
    spec, err := ebpf.LoadCollectionSpec(
        "experiments/01-hello/hello.bpf.o",
    )
    if err != nil {
        log.Fatal(err)
    }

    // 2. Load BPF objects into the kernel
    collection, err := ebpf.NewCollection(spec)
    if err != nil {
        log.Fatal(err)
    }
    defer collection.Close()

    // 3. Get the loaded BPF program
    program := collection.Programs["hello"]
    if program == nil {
        log.Print("Program not found")
        return
    }

    fmt.Printf("Program FD: %d\n", program.FD())

    // 4. Attach the program to the tracepoint
    tp, err := link.Tracepoint(
        "syscalls",
        "sys_enter_getpid",
        program,
        nil,
    )
    if err != nil {
        log.Print(err)
        return
    }
    defer tp.Close()

    fmt.Println("Tracepoint attached")
    fmt.Println("Press Ctrl+C to exit")

    // 5. Wait for termination
    stop := make(chan os.Signal, 1)

    signal.Notify(
        stop,
        os.Interrupt,
        syscall.SIGTERM,
    )
    defer signal.Stop(stop)

    <-stop

    fmt.Println("Exiting...")
}