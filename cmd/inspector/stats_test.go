package main

import "testing"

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
