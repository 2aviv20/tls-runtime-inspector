package main

import "fmt"

// OperationStats aggregates the calls of one TLS operation.
type OperationStats struct {
	Calls              uint64
	PositiveResults    uint64
	NonPositiveResults uint64

	RequestedBytes   uint64
	TransferredBytes uint64

	TotalDurationNS uint64
	MinDurationNS   uint64
	MaxDurationNS   uint64
}

// Statistics aggregates reads and writes separately.
type Statistics struct {
	Read  OperationStats
	Write OperationStats
}

// Update adds an event to its operation; unknown operations are ignored.
func (s *Statistics) Update(event Event) {
	switch event.Operation {
	case operationRead:
		s.Read.Update(event)
	case operationWrite:
		s.Write.Update(event)
	}
}

func (s *OperationStats) Update(event Event) {
	s.Calls++

	// Sizes and results are signed. Only positive values are added, since a
	// negative one would become a huge unsigned count.
	if event.RequestedBytes > 0 {
		s.RequestedBytes += uint64(event.RequestedBytes)
	}

	if event.Result > 0 {
		s.PositiveResults++
		s.TransferredBytes += uint64(event.Result)
	} else {
		s.NonPositiveResults++
	}

	s.TotalDurationNS += event.DurationNS

	if s.Calls == 1 || event.DurationNS < s.MinDurationNS {
		s.MinDurationNS = event.DurationNS
	}
	if event.DurationNS > s.MaxDurationNS {
		s.MaxDurationNS = event.DurationNS
	}
}

func (s OperationStats) AverageDurationNS() float64 {
	if s.Calls == 0 {
		return 0
	}
	return float64(s.TotalDurationNS) / float64(s.Calls)
}

func (s OperationStats) Print(name string) {
	fmt.Printf("\n--- %s ---\n", name)
	fmt.Printf("Calls: %d\n", s.Calls)
	fmt.Printf("Positive results: %d\n", s.PositiveResults)
	fmt.Printf("Nonpositive results: %d\n", s.NonPositiveResults)
	fmt.Printf("Requested bytes: %d\n", s.RequestedBytes)
	fmt.Printf("Transferred bytes: %d\n", s.TransferredBytes)

	if s.Calls == 0 {
		fmt.Println("No latency samples")
		return
	}

	fmt.Printf("Total duration: %d ns\n", s.TotalDurationNS)
	fmt.Printf("Min duration: %d ns\n", s.MinDurationNS)
	fmt.Printf("Max duration: %d ns\n", s.MaxDurationNS)
	fmt.Printf("Average duration: %.2f ns\n", s.AverageDurationNS())
}

func (s Statistics) Print() {
	fmt.Println("\n========== TLS Statistics ==========")
	fmt.Printf("Total calls: %d\n", s.Read.Calls+s.Write.Calls)
	fmt.Printf("Total transferred bytes: %d\n", s.Read.TransferredBytes+s.Write.TransferredBytes)

	s.Read.Print("SSL_READ")
	s.Write.Print("SSL_WRITE")

	fmt.Println("====================================")
}
