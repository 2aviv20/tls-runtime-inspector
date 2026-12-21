package main

import (
    "bytes"
    "encoding/binary"
    "errors"
    "fmt"
    "log"
    "os"
    "os/signal"
    "syscall"

    "github.com/cilium/ebpf"
    "github.com/cilium/ebpf/link"
    "github.com/cilium/ebpf/ringbuf"
)

type Event struct {
    PID       uint32
    TID       uint32
    Result    int32
    Padding   uint32
    Timestamp uint64
}

func run() error {
    spec, err := ebpf.LoadCollectionSpec(
        "experiments/05-uretprobe/uretprobe.bpf.o",
    )
    if err != nil {
        return err
    }

    collection, err := ebpf.NewCollection(spec)
    if err != nil {
        return err
    }
    defer collection.Close()

    program := collection.Programs["handle_calculate_return"]
    events := collection.Maps["events"]

    if program == nil || events == nil {
        return fmt.Errorf("program or map not found")
    }

    reader, err := ringbuf.NewReader(events)
    if err != nil {
        return err
    }
    defer reader.Close()

    ex, err := link.OpenExecutable("experiments/target/target")
    if err != nil {
        return err
    }

    up, err := ex.Uretprobe(
        "calculate",
        program,
        nil,
    )

    if err != nil {
        return err
    }

    defer up.Close()

    stop := make(chan os.Signal, 1)
    signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
    defer signal.Stop(stop)

    done := make(chan struct{})
    defer close(done)

    go func() {
        select {
        case <-stop:
            reader.Close()
        case <-done:
        }
    }()

    fmt.Println("Listening for calculate return events...")

    for {
        record, err := reader.Read()

        if errors.Is(err, ringbuf.ErrClosed) {
            return nil
        }

        if err != nil {
            return err
        }

        var event Event

        err = binary.Read(
            bytes.NewReader(record.RawSample),
            binary.LittleEndian,
            &event,
        )
        if err != nil {
            return err
        }

        fmt.Printf(
            "PID=%d TID=%d Result=%d Timestamp=%d\n",
            event.PID,
            event.TID,
            event.Result,
            event.Timestamp,
        )
    }
}

func main() {
    if err := run(); err != nil {
        log.Fatal(err)
    }
}