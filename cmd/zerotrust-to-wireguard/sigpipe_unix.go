//go:build unix

package main

import (
	"os/signal"
	"syscall"
)

// ignoreSIGPIPE prevents Go's Unix runtime from terminating the process on broken
// stdout/stderr pipes, allowing io.WriteString to return EPIPE so remote device
// rollback executes cleanly.
func ignoreSIGPIPE() {
	signal.Ignore(syscall.SIGPIPE)
}
