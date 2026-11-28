//go:build windows

package main

import (
	"context"
	"os"
	"syscall"
)

var procCancelIoEx = syscall.NewLazyDLL("kernel32.dll").NewProc("CancelIoEx")

func waitFileReadable(ctx context.Context, f *os.File) (bool, error) {
	return false, errWaitUnsupported
}

// cancelPendingFileRead cancels any pending synchronous ReadFile on f via Windows CancelIoEx
// so the blocked reader goroutine unblocks and exits cleanly without closing the handle.
func cancelPendingFileRead(f *os.File) bool {
	if f == nil {
		return false
	}
	r1, _, _ := procCancelIoEx.Call(f.Fd(), 0)
	return r1 != 0
}
