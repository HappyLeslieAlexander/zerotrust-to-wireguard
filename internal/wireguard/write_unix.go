//go:build !windows

package wireguard

import (
	"errors"
	"os"
	"syscall"
)

// publishExclusive atomically publishes a fully written temporary file at dst without
// overwriting an existing destination. Returns (true, nil) when published, (true, err)
// on a definitive error such as os.ErrExist, or (false, nil) when the filesystem does
// not support hard links so the caller can fall back to O_CREATE|O_EXCL.
func publishExclusive(tmpPath, dst string) (bool, error) {
	err := os.Link(tmpPath, dst)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrExist) {
		return true, err
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.EXDEV) {
		return false, nil
	}
	return true, err
}
