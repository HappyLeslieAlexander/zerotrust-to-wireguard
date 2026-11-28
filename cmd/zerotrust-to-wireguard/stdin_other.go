//go:build !darwin && !linux && !windows

package main

import (
	"context"
	"os"
)

func waitFileReadable(ctx context.Context, f *os.File) (bool, error) {
	return false, errWaitUnsupported
}

func cancelPendingFileRead(f *os.File) bool {
	return false
}
