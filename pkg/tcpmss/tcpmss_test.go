package tcpmss

import (
	"context"
	"net"
	"sync"
	"testing"
)

func TestDefaultCongestionIsBBR(t *testing.T) {
	if TCPCongestion != "bbr" || GetTCPCongestion() != "bbr" {
		t.Fatalf("TCPCongestion = %q / %q, want bbr", TCPCongestion, GetTCPCongestion())
	}
}

func TestTCPCongestionConcurrentAccess(t *testing.T) {
	t.Cleanup(func() { SetTCPCongestion("bbr") })
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for range 50 {
				if id%2 == 0 {
					SetTCPCongestion("cubic")
				} else {
					SetTCPCongestion("bbr")
				}
				_ = GetTCPCongestion()
			}
		}(i)
	}
	wg.Wait()
	SetTCPCongestion("bbr")
	if got := GetTCPCongestion(); got != "bbr" {
		t.Fatalf("GetTCPCongestion = %q, want bbr", got)
	}
}

func TestListenAndDialWithControlBBR(t *testing.T) {
	ln, err := ListenBBR("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenBBR: %v", err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err == nil {
			ApplyBBR(c)
			_ = c.Close()
		}
	}()

	d := net.Dialer{Control: ControlBBR}
	c, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = c.Close()
	<-done
}
