package main

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

func TestEventSize(t *testing.T) {
	const expectedSize = 112

	var event Event

	if size := binary.Size(event); size != expectedSize {
		t.Fatalf(
			"invalid binary event size: got %d, want %d",
			size,
			expectedSize,
		)
	}

	if size := unsafe.Sizeof(event); size != expectedSize {
		t.Fatalf(
			"invalid memory event size: got %d, want %d",
			size,
			expectedSize,
		)
	}
}

func TestDecodeEventCapturedSize(t *testing.T) {
	const message = "Hello from TLS client\n"

	event := Event{CapturedSize: uint32(len(message))}
	copy(event.Data[:], message)

	sample, err := binary.Append(nil, binary.LittleEndian, event)
	if err != nil {
		t.Fatal(err)
	}

	decoded, err := decodeEvent(sample)
	if err != nil {
		t.Fatal(err)
	}
	if decoded != event {
		t.Errorf("got %+v, want %+v", decoded, event)
	}

	// A size larger than Data must be rejected, not used as a slice bound.
	binary.LittleEndian.PutUint32(sample[40:], maxDataSize+1)
	if _, err := decodeEvent(sample); err == nil {
		t.Error("oversized CapturedSize was accepted")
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
		{"CapturedSize", unsafe.Offsetof(event.CapturedSize), 40},
		{"Data", unsafe.Offsetof(event.Data), 44},
		{"TailPadding", unsafe.Offsetof(event.TailPadding), 108},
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
