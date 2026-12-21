package main

import (
    "fmt"
    "log"
    "os"
    "os/signal"
    "syscall"
    "time"

    "github.com/cilium/ebpf"
    "github.com/cilium/ebpf/link"
)

func main() {
    spec, err := ebpf.LoadCollectionSpec(
        "experiments/02-counter/counter.bpf.o",
    )
    if err != nil {
        log.Fatal(err)
    }

    collection, err := ebpf.NewCollection(spec)
    if err != nil {
        log.Fatal(err)
    }
    defer collection.Close()

    program := collection.Programs["count_getpid"]
    counter := collection.Maps["counter"]

    if program == nil || counter == nil {
        log.Print("Program or map not found")
        return
    }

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

    fmt.Printf("Program FD: %d\n", program.FD())
    fmt.Printf("Map FD: %d\n", counter.FD())

    stop := make(chan os.Signal, 1)
    signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
    defer signal.Stop(stop)

    ticker := time.NewTicker(time.Second)
    defer ticker.Stop()

    var key uint32 = 0
    var value uint64

    for {
        select {
        case <-ticker.C:
            if err := counter.Lookup(&key, &value); err != nil {
                log.Print(err)
                return
            }

            fmt.Printf("getpid calls: %d\n", value)

        case <-stop:
            return
        }
    }
}