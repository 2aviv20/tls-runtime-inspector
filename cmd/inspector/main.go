package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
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

type NamespaceConfig struct {
	Dev uint64
	Ino uint64
}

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

type Statistics struct {
	Read  OperationStats
	Write OperationStats
}

func getNamespaceConfig(pid int) (NamespaceConfig, error) {
	path := fmt.Sprintf("/proc/%d/ns/pid", pid)

	var stat syscall.Stat_t

	if err := syscall.Stat(path, &stat); err != nil {
		return NamespaceConfig{}, fmt.Errorf(
			"stat namespace: %w", err,
		)
	}

	return NamespaceConfig{
		Dev: uint64(stat.Dev),
		Ino: uint64(stat.Ino),
	}, nil
}

func operationName(op uint32) string {
	switch op {
	case 1:
		return "READ"
	case 2:
		return "WRITE"
	default:
		return "UNKNOWN"
	}
}

func (s *Statistics) Update(event Event) {
	switch event.Operation {
	case 1:
		s.Read.Update(event)

	case 2:
		s.Write.Update(event)
	}
}

func (s *OperationStats) Update(event Event) {
	s.Calls++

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

	if s.Calls == 1 ||
		event.DurationNS < s.MinDurationNS {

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

	return float64(s.TotalDurationNS) /
		float64(s.Calls)
}

func (s OperationStats) Print(name string) {
	fmt.Printf("\n--- %s ---\n", name)

	fmt.Printf("Calls: %d\n", s.Calls)

	fmt.Printf("Positive results: %d\n",
		s.PositiveResults)

	fmt.Printf("Nonpositive results: %d\n",
		s.NonPositiveResults)

	fmt.Printf("Requested bytes: %d\n",
		s.RequestedBytes)

	fmt.Printf("Transferred bytes: %d\n",
		s.TransferredBytes)

	if s.Calls == 0 {
		fmt.Println("No latency samples")
		return
	}

	fmt.Printf("Total duration: %d ns\n",
		s.TotalDurationNS)

	fmt.Printf("Min duration: %d ns\n",
		s.MinDurationNS)

	fmt.Printf("Max duration: %d ns\n",
		s.MaxDurationNS)

	fmt.Printf("Average duration: %.2f ns\n",
		s.AverageDurationNS())
}

func (s Statistics) Print() {
	fmt.Println("\n========== TLS Statistics ==========")

	fmt.Printf("Total calls: %d\n",
		s.Read.Calls+s.Write.Calls)

	fmt.Printf("Total transferred bytes: %d\n",
		s.Read.TransferredBytes+
			s.Write.TransferredBytes)

	s.Read.Print("SSL_READ")
	s.Write.Print("SSL_WRITE")

	fmt.Println("====================================")
}

func run() error {
	targetPID := flag.Int(
		"pid",
		0,
		"Target process ID",
	)

	libraryPath := flag.String(
		"lib",
		"/usr/lib/x86_64-linux-gnu/libssl.so.3",
		"Path to OpenSSL library",
	)

	flag.Parse()

	if *targetPID <= 0 {
		return fmt.Errorf("a valid target PID is required")
	}

	spec, err := ebpf.LoadCollectionSpec(
		"bpf/tls.bpf.o",
	)

	if err != nil {
		return fmt.Errorf("load BPF spec: %w", err)
	}

	collection, err := ebpf.NewCollection(spec)

	if err != nil {
		return fmt.Errorf("load BPF collection: %w", err)
	}

	defer collection.Close()

	readEntry :=
		collection.Programs["handle_ssl_read_entry"]

	readReturn :=
		collection.Programs["handle_ssl_read_return"]

	writeEntry :=
		collection.Programs["handle_ssl_write_entry"]

	writeReturn :=
		collection.Programs["handle_ssl_write_return"]

	events := collection.Maps["events"]

	if readEntry == nil ||
		readReturn == nil ||
		writeEntry == nil ||
		writeReturn == nil ||
		events == nil {
		return fmt.Errorf("program or map not found")
	}

	reader, err := ringbuf.NewReader(events)
	if err != nil {
		return err
	}
	defer reader.Close()

	ex, err := link.OpenExecutable(*libraryPath)

	if err != nil {
		return fmt.Errorf("open libssl: %w", err)
	}

	options := &link.UprobeOptions{
		PID: *targetPID,
	}

	configMap := collection.Maps["config"]

	if configMap == nil {
		return fmt.Errorf("config map not found")
	}

	nsConfig, err := getNamespaceConfig(*targetPID)

	if err != nil {
		return err
	}

	var configKey uint32 = 0

	if err := configMap.Update(
		&configKey,
		&nsConfig,
		ebpf.UpdateAny,
	); err != nil {
		return fmt.Errorf("update namespace config: %w", err)
	}

	fmt.Printf(
		"Namespace configuration: Device=%d Inode=%d\n",
		nsConfig.Dev,
		nsConfig.Ino,
	)

	readRetLink, err := ex.Uretprobe(
		"SSL_read",
		readReturn,
		options,
	)

	if err != nil {
		return fmt.Errorf("attach SSL_read return: %w", err)
	}

	defer readRetLink.Close()

	writeRetLink, err := ex.Uretprobe(
		"SSL_write",
		writeReturn,
		options,
	)

	if err != nil {
		return fmt.Errorf("attach SSL_write return: %w", err)
	}

	defer writeRetLink.Close()

	readEntryLink, err := ex.Uprobe(
		"SSL_read",
		readEntry,
		options,
	)

	if err != nil {
		return fmt.Errorf("attach SSL_read entry: %w", err)
	}

	defer readEntryLink.Close()

	writeEntryLink, err := ex.Uprobe(
		"SSL_write",
		writeEntry,
		options,
	)

	if err != nil {
		return fmt.Errorf("attach SSL_write entry: %w", err)
	}

	defer writeEntryLink.Close()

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

	fmt.Printf(
		"Monitoring TLS operations for PID %d\n",
		*targetPID,
	)

	fmt.Println("All four probes attached.")

	var stats Statistics

	defer func() {
		stats.Print()
	}()

	for {
		record, err := reader.Read()

		if errors.Is(err, ringbuf.ErrClosed) {
			return nil
		}

		if err != nil {
			return err
		}

		var event Event

		if len(record.RawSample) != binary.Size(event) {
			return fmt.Errorf(
				"invalid event size: got %d, expected %d",
				len(record.RawSample),
				binary.Size(event),
			)
		}

		err = binary.Read(
			bytes.NewReader(record.RawSample),
			binary.LittleEndian,
			&event,
		)
		if err != nil {
			return err
		}

		stats.Update(event)

		fmt.Printf(
			"PID=%d TID=%d NS_PID=%d NS_TID=%d "+
				"OP=%s Requested=%d Result=%d Duration=%dns\n",
			event.PID,
			event.TID,
			event.NSPID,
			event.NSTID,
			operationName(event.Operation),
			event.RequestedBytes,
			event.Result,
			event.DurationNS,
		)
	}
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
