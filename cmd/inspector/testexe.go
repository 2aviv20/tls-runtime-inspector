package main

import (
	"fmt"
	"os"
)

// testExecutables are the programs built from tests/tls, relative to the
// repository root. Payload is captured only from processes that run them.
var testExecutables = []string{"build/client", "build/multi_client", "build/server"}

// isTestExecutable reports whether the process runs one of testExecutables.
// It compares device and inode, so a different program with the same name does
// not match. Any error counts as no match, which leaves capture disabled.
func isTestExecutable(pid int) bool {
	target, err := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return false
	}

	for _, path := range testExecutables {
		if info, err := os.Stat(path); err == nil && os.SameFile(target, info) {
			return true
		}
	}

	return false
}
