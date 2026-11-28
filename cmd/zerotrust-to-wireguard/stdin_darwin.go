//go:build darwin

package main

import (
	"context"
	"errors"
	"os"
	"syscall"
	"unsafe"
)

// waitFileReadable waits until f has data or EOF ready to read, or ctx is canceled.
// Returns (true, nil) when readable, (false, ctx.Err()) when canceled, or (false, errUnsupported)
// when fd is outside select's FD_SETSIZE range.
func waitFileReadable(ctx context.Context, f *os.File) (bool, error) {
	fd := int(f.Fd())
	if fd < 0 || fd >= 1024 {
		return false, errWaitUnsupported
	}
	bitsPerWord := int(unsafe.Sizeof(syscall.FdSet{}.Bits[0])) * 8
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		var rfds syscall.FdSet
		rfds.Bits[fd/bitsPerWord] |= 1 << (uint(fd) % uint(bitsPerWord))
		tv := syscall.Timeval{Usec: 50_000} // 50ms
		err := syscall.Select(fd+1, &rfds, nil, nil, &tv)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return false, err
		}
		if (rfds.Bits[fd/bitsPerWord] & (1 << (uint(fd) % uint(bitsPerWord)))) != 0 {
			return true, nil
		}
	}
}

func cancelPendingFileRead(f *os.File) bool {
	return false
}
