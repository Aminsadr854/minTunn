package tunlisten

import (
	"net"
	"syscall"
)

func freebind(_, address string, c syscall.RawConn) error {
	host, _, splitErr := net.SplitHostPort(address)
	isLoopback := splitErr == nil && host == "127.0.0.1"
	var serr error
	err := c.Control(func(fd uintptr) {
		serr = syscall.SetsockoptInt(int(fd), syscall.SOL_IP, syscall.IP_FREEBIND, 1)
	})
	if err != nil {
		if isLoopback {
			return nil
		}
		return err
	}
	if serr != nil && isLoopback {
		return nil
	}
	return serr
}
