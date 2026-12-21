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

func TestOperationStatsUpdate(t *testing.T) {
	var stats OperationStats

	events := []Event{
		{
			RequestedBytes: 4096,
			Result:         4096,
			DurationNS:     100,
		},
		{
			RequestedBytes: 4096,
			Result:         1092,
			DurationNS:     300,
		},
		{
			RequestedBytes: 4096,
			Result:         0,
			DurationNS:     200,
		},
		{
			RequestedBytes: 4096,
			Result:         -1,
			DurationNS:     400,
		},
	}

	for _, event := range events {
		stats.Update(event)
	}

	expected := OperationStats{
		Calls:              4,
		PositiveResults:    2,
		NonPositiveResults: 2,
		RequestedBytes:     16384,
		TransferredBytes:   5188,
		TotalDurationNS:    1000,
		MinDurationNS:      100,
		MaxDurationNS:      400,
	}

	if stats != expected {
		t.Errorf(
			"got %+v, want %+v",
			stats,
			expected,
		)
	}

	if avg := stats.AverageDurationNS(); avg != 250 {
		t.Errorf(
			"average=%f, want=250",
			avg,
		)
	}
}

func TestEmptyStatistics(t *testing.T) {
	var stats OperationStats

	if avg := stats.AverageDurationNS(); avg != 0 {
		t.Errorf(
			"empty average=%f, want=0",
			avg,
		)
	}
}

func TestNegativeRequestedBytes(t *testing.T) {
	var stats OperationStats

	stats.Update(Event{
		RequestedBytes: -1,
		Result:         -1,
		DurationNS:     100,
	})

	if stats.RequestedBytes != 0 {
		t.Errorf(
			"requested=%d, want=0",
			stats.RequestedBytes,
		)
	}

	if stats.TransferredBytes != 0 {
		t.Errorf(
			"transferred=%d, want=0",
			stats.TransferredBytes,
		)
	}

	if stats.NonPositiveResults != 1 {
		t.Errorf(
			"nonpositive=%d, want=1",
			stats.NonPositiveResults,
		)
	}
}

func TestStatisticsOperationSeparation(t *testing.T) {
	var stats Statistics

	stats.Update(Event{
		Operation:      1,
		RequestedBytes: 4096,
		Result:         1000,
		DurationNS:     100,
	})

	stats.Update(Event{
		Operation:      2,
		RequestedBytes: 35,
		Result:         35,
		DurationNS:     200,
	})

	expectedRead := OperationStats{
		Calls:            1,
		PositiveResults:  1,
		RequestedBytes:   4096,
		TransferredBytes: 1000,
		TotalDurationNS:  100,
		MinDurationNS:    100,
		MaxDurationNS:    100,
	}

	expectedWrite := OperationStats{
		Calls:            1,
		PositiveResults:  1,
		RequestedBytes:   35,
		TransferredBytes: 35,
		TotalDurationNS:  200,
		MinDurationNS:    200,
		MaxDurationNS:    200,
	}

	if stats.Read != expectedRead {
		t.Errorf(
			"READ: got %+v, want %+v",
			stats.Read,
			expectedRead,
		)
	}

	if stats.Write != expectedWrite {
		t.Errorf(
			"WRITE: got %+v, want %+v",
			stats.Write,
			expectedWrite,
		)
	}
}
