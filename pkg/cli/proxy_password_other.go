//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly

package cli

func readHiddenLine() (string, error) {
	return readLineEOF()
}

func readProxyPassword() (string, error) {
	return readHiddenLine()
}
