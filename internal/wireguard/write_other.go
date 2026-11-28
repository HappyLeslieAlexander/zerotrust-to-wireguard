//go:build windows

package wireguard

// publishExclusive is not used on Windows; WriteFile falls back to O_CREATE|O_EXCL.
func publishExclusive(tmpPath, dst string) (bool, error) {
	return false, nil
}
