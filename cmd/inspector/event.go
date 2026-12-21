package main

import (
	"encoding/binary"
	"fmt"
)

// Operation values match enum tls_operation in bpf/tls.bpf.c.
const (
	operationRead  uint32 = 1
	operationWrite uint32 = 2
)

// Event mirrors struct tls_event in bpf/tls.bpf.c: 40 bytes, with explicit
// padding so that DurationNS is 8-byte aligned on both sides.
type Event struct {
	PID            uint32
	TID            uint32
	NSPID          uint32
	NSTID          uint32
	Operation      uint32
	RequestedBytes int32
	Result         int32
	Padding        uint32
	DurationNS     uint64
}

// decodeEvent decodes one ring buffer sample. The size must match exactly, so
// that a mismatch with the BPF object is reported instead of misread.
func decodeEvent(sample []byte) (Event, error) {
	var event Event

	if size := binary.Size(event); len(sample) != size {
		return Event{}, fmt.Errorf("invalid event size: got %d, expected %d", len(sample), size)
	}

	if _, err := binary.Decode(sample, binary.LittleEndian, &event); err != nil {
		return Event{}, fmt.Errorf("decode event: %w", err)
	}

	return event, nil
}

// String returns the event line format that tests/integration/test_tls.sh parses.
func (e Event) String() string {
	return fmt.Sprintf(
		"PID=%d TID=%d NS_PID=%d NS_TID=%d OP=%s Requested=%d Result=%d Duration=%dns",
		e.PID, e.TID, e.NSPID, e.NSTID,
		operationName(e.Operation), e.RequestedBytes, e.Result, e.DurationNS,
	)
}

func operationName(operation uint32) string {
	switch operation {
	case operationRead:
		return "READ"
	case operationWrite:
		return "WRITE"
	default:
		return "UNKNOWN"
	}
}
