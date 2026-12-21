package main

import (
	"fmt"
	"syscall"
)

// NamespaceConfig mirrors struct namespace_config in bpf/tls.bpf.c. The device
// and inode identify the PID namespace that the BPF program translates IDs into.
type NamespaceConfig struct {
	Dev uint64
	Ino uint64
}

// getNamespaceConfig identifies the PID namespace of the given process.
func getNamespaceConfig(pid int) (NamespaceConfig, error) {
	path := fmt.Sprintf("/proc/%d/ns/pid", pid)

	// Stat follows the link, returning the namespace's own device and inode.
	var stat syscall.Stat_t
	if err := syscall.Stat(path, &stat); err != nil {
		return NamespaceConfig{}, fmt.Errorf("stat namespace: %w", err)
	}

	return NamespaceConfig{Dev: uint64(stat.Dev), Ino: uint64(stat.Ino)}, nil
}
