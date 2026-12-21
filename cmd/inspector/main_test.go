package main

import (
    "encoding/binary"
    "testing"
    "unsafe"
)

func TestEventSize(t *testing.T) {
    var event Event

    if size := binary.Size(event); size != 40 {
        t.Fatalf(
            "invalid binary event size: got %d, want 40",
            size,
        )
    }

    if size := unsafe.Sizeof(event); size != 40 {
        t.Fatalf(
            "invalid memory event size: got %d, want 40",
            size,
        )
    }
}

func TestNamespaceConfigSize(t *testing.T) {
    var config NamespaceConfig

    if size := binary.Size(config); size != 16 {
        t.Fatalf(
            "invalid config size: got %d, want 16",
            size,
        )
    }
}

func TestEventOffsets(t *testing.T) {
    var event Event

    fields := []struct {
        name string
        got  uintptr
        want uintptr
    }{
        {"PID", unsafe.Offsetof(event.PID), 0},
        {"TID", unsafe.Offsetof(event.TID), 4},
        {"NSPID", unsafe.Offsetof(event.NSPID), 8},
        {"NSTID", unsafe.Offsetof(event.NSTID), 12},
        {"Operation", unsafe.Offsetof(event.Operation), 16},
        {"RequestedBytes", unsafe.Offsetof(event.RequestedBytes), 20},
        {"Result", unsafe.Offsetof(event.Result), 24},
        {"Padding", unsafe.Offsetof(event.Padding), 28},
        {"DurationNS", unsafe.Offsetof(event.DurationNS), 32},
    }

    for _, field := range fields {
        if field.got != field.want {
            t.Errorf(
                "%s: offset=%d, want=%d",
                field.name,
                field.got,
                field.want,
            )
        }
    }
}