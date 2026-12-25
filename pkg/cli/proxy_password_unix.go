//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package cli

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var onHiddenReadSignal = func(s os.Signal) {
	signal.Reset(s)
	if sysSig, ok := s.(syscall.Signal); ok {
		if err := syscall.Kill(os.Getpid(), sysSig); err == nil {
			time.Sleep(50 * time.Millisecond)
		}
		os.Exit(128 + int(sysSig))
	}
	os.Exit(130)
}

func isNotTTYErr(err error) bool {
	return errors.Is(err, unix.ENOTTY) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENODEV)
}

// readHiddenLine reads one line from reader, disabling terminal echo on TTYs
// and restoring termios immediately on return or SIGINT/SIGTERM.
func readHiddenLine() (string, error) {
	if reader != defaultReader {
		return readLineEOF()
	}
	return readHiddenLineFD(int(os.Stdin.Fd()), readLineEOF)
}

func readProxyPassword() (string, error) {
	return readHiddenLine()
}

func readHiddenLineFD(fd int, readFn func() (string, error)) (string, error) {
	original, err := unix.IoctlGetTermios(fd, termiosGetReq)
	if isNotTTYErr(err) {
		return readFn()
	}
	if err != nil {
		return "", err
	}
	hidden := *original
	hidden.Lflag &^= unix.ECHO | unix.ECHONL
	if err := unix.IoctlSetTermios(fd, termiosSetReq, &hidden); err != nil {
		return "", err
	}

	var restoreOnce sync.Once
	var restoreErr error
	restore := func() error {
		restoreOnce.Do(func() {
			restoreErr = unix.IoctlSetTermios(fd, termiosSetReq, original)
		})
		return restoreErr
	}
	defer restore()

	sigCh := make(chan os.Signal, 1)
	done := make(chan struct{})
	sigDone := make(chan struct{})
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		defer close(sigDone)
		select {
		case s := <-sigCh:
			_ = restore()
			_, _ = fmt.Fprintln(os.Stdout)
			onHiddenReadSignal(s)
		case <-done:
		}
	}()

	line, readErr := readFn()
	signal.Stop(sigCh)
	close(done)
	<-sigDone
	errRestore := restore()
	fmt.Println()
	return line, errors.Join(readErr, errRestore)
}
