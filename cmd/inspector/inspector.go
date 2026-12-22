package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

// bpfObjectPath is relative to the repository root.
const bpfObjectPath = "bpf/tls.bpf.o"

// Inspector owns every BPF resource used to monitor one process.
// Close releases them all.
type Inspector struct {
	pid        int
	collection *ebpf.Collection
	reader     *ringbuf.Reader
	links      []link.Link // in attachment order
}

// NewInspector loads the BPF programs and attaches them to the OpenSSL library,
// limited to the given process. On failure it releases everything it acquired.
func NewInspector(pid int, libraryPath string) (*Inspector, error) {
	spec, err := ebpf.LoadCollectionSpec(bpfObjectPath)
	if err != nil {
		return nil, fmt.Errorf("load BPF spec: %w", err)
	}

	if isTestExecutable(pid) {
		capturePayload := spec.Variables["capture_payload"]
		if capturePayload == nil {
			return nil, fmt.Errorf("capture_payload variable not found")
		}
		if err := capturePayload.Set(uint32(1)); err != nil {
			return nil, fmt.Errorf("enable payload capture: %w", err)
		}
	}

	collection, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("load BPF collection: %w", err)
	}

	inspector := &Inspector{pid: pid, collection: collection}

	if err := inspector.start(libraryPath); err != nil {
		inspector.Close()
		return nil, err
	}

	return inspector, nil
}

// start acquires the remaining resources, storing each one in the Inspector as
// soon as it exists so that Close can release a partial initialization.
func (i *Inspector) start(libraryPath string) error {
	events := i.collection.Maps["events"]
	if events == nil {
		return fmt.Errorf("events map not found")
	}

	reader, err := ringbuf.NewReader(events)
	if err != nil {
		return fmt.Errorf("create ring buffer reader: %w", err)
	}
	i.reader = reader

	library, err := link.OpenExecutable(libraryPath)
	if err != nil {
		return fmt.Errorf("open libssl: %w", err)
	}

	// The return probes read the namespace configuration, so it must be in
	// place before any probe is attached.
	if err := i.configureNamespace(); err != nil {
		return err
	}

	return i.attachProbes(library)
}

func (i *Inspector) configureNamespace() error {
	configMap := i.collection.Maps["config"]
	if configMap == nil {
		return fmt.Errorf("config map not found")
	}

	config, err := getNamespaceConfig(i.pid)
	if err != nil {
		return err
	}

	var key uint32
	if err := configMap.Update(&key, &config, ebpf.UpdateAny); err != nil {
		return fmt.Errorf("update namespace config: %w", err)
	}

	fmt.Printf("Namespace configuration: Device=%d Inode=%d\n", config.Dev, config.Ino)
	return nil
}

func (i *Inspector) attachProbes(library *link.Executable) error {
	// Return probes are attached first. A return without a recorded entry is
	// ignored by the BPF program, whereas an entry without a return probe would
	// leave stale state in the inflight map.
	probes := []struct {
		symbol  string
		point   string
		program string
		attach  func(string, *ebpf.Program, *link.UprobeOptions) (link.Link, error)
	}{
		{"SSL_read", "return", "handle_ssl_read_return", library.Uretprobe},
		{"SSL_write", "return", "handle_ssl_write_return", library.Uretprobe},
		{"SSL_read", "entry", "handle_ssl_read_entry", library.Uprobe},
		{"SSL_write", "entry", "handle_ssl_write_entry", library.Uprobe},
	}

	options := &link.UprobeOptions{PID: i.pid}

	for _, probe := range probes {
		program := i.collection.Programs[probe.program]
		if program == nil {
			return fmt.Errorf("BPF program %s not found", probe.program)
		}

		attached, err := probe.attach(probe.symbol, program, options)
		if err != nil {
			return fmt.Errorf("attach %s %s: %w", probe.symbol, probe.point, err)
		}
		i.links = append(i.links, attached)
	}

	return nil
}

// Run prints events until ctx is cancelled, then prints the statistics.
// Events still queued in the ring buffer at cancellation may be discarded.
func (i *Inspector) Run(ctx context.Context) error {
	// Read blocks without observing ctx; closing the reader unblocks it.
	// Close may close the reader again, which ringbuf.Reader permits.
	stopWatching := context.AfterFunc(ctx, func() { i.reader.Close() })
	defer stopWatching()

	fmt.Printf("Monitoring TLS operations for PID %d\n", i.pid)
	fmt.Println("All four probes attached.")

	var stats Statistics
	defer func() { stats.Print() }()

	for {
		record, err := i.reader.Read()
		if errors.Is(err, ringbuf.ErrClosed) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read ring buffer: %w", err)
		}

		event, err := decodeEvent(record.RawSample)
		if err != nil {
			return err
		}

		stats.Update(event)
		fmt.Println(event)
	}
}

// Close releases resources in reverse order of acquisition: probes are detached
// before the ring buffer and programs they use go away.
func (i *Inspector) Close() {
	for n := len(i.links) - 1; n >= 0; n-- {
		i.links[n].Close()
	}
	if i.reader != nil {
		i.reader.Close()
	}
	i.collection.Close()
}
