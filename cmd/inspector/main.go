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
	Operation      uint32
	RequestedBytes int32
	Result         int32
	Padding        uint32
	DurationNS     uint64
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

		fmt.Printf(
			"PID=%d TID=%d OP=%s Requested=%d Result=%d Duration=%dns\n",
			event.PID,
			event.TID,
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
